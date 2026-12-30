"""Tests for persistent binary segment + SQLite Merkle storage and tamper forensics."""

from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from merklelog.auth import KeyRing
from merklelog.errors import StorageCorruptionError, StorageError
from merklelog.hash_tree import verify_consistency_proof, verify_inclusion_proof
from merklelog.storage import PersistentMerkleLog


class TestPersistentStorageAndAudit(unittest.TestCase):
    def _make_keyring(self) -> KeyRing:
        ring = KeyRing()
        ring.derive_and_add(b"persistent-test-master-secret", "k1")
        return ring

    def test_persistence_across_reopen_and_proof_generation(self) -> None:
        ring = self._make_keyring()
        with tempfile.TemporaryDirectory() as tmp:
            log_dir = Path(tmp) / "log"
            with PersistentMerkleLog.init(log_dir, log_id="build-events") as log:
                idx0, _, sth1 = log.append(b'{"step":0}', keyring=ring)
                self.assertEqual(idx0, 0)
                self.assertIsNotNone(sth1)

                batch, sth4 = log.append_batch(
                    [b'{"step":1}', b'{"step":2}', b'{"step":3}'],
                    keyring=ring,
                )
                self.assertEqual([idx for idx, _ in batch], [1, 2, 3])
                self.assertIsNotNone(sth4)
                root_at_4 = log.root_hash()

            with PersistentMerkleLog.open(log_dir) as reopened:
                self.assertEqual(reopened.size, 4)
                self.assertEqual(reopened.root_hash(), root_at_4)
                reopened.append_batch([b'{"step":4}', b'{"step":5}'], keyring=ring)
                self.assertEqual(reopened.size, 6)

                entry2 = reopened.read_entry(2)
                self.assertEqual(entry2.payload, b'{"step":2}')

                inc = reopened.inclusion_proof(2)
                self.assertTrue(verify_inclusion_proof(inc, reopened.root_hash(), b'{"step":2}'))

                cons = reopened.consistency_proof(4, 6)
                self.assertTrue(verify_consistency_proof(cons))

                report = reopened.audit(keyring=ring)
                self.assertTrue(report.ok, report.findings)
                self.assertEqual(report.verified_entries, 6)
                self.assertEqual(report.verified_checkpoints, 3)

    def test_failed_sqlite_commit_rolls_back_segment_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_dir = Path(tmp) / "rollback"
            with PersistentMerkleLog.init(log_dir, log_id="rb") as log:
                log.append(b"safe-entry-0")
                seg_size_before = (log_dir / "entries.log").stat().st_size

                with mock.patch.object(log._engine, "append_batch", side_effect=RuntimeError("boom")):
                    with self.assertRaises(RuntimeError):
                        log.append_batch([b"doomed-1", b"doomed-2"])

                self.assertEqual(log.size, 1)
                self.assertEqual((log_dir / "entries.log").stat().st_size, seg_size_before)
                self.assertTrue(log.audit().ok)

    def test_detects_payload_tamper_via_read_and_audit(self) -> None:
        ring = self._make_keyring()
        with tempfile.TemporaryDirectory() as tmp:
            log_dir = Path(tmp) / "tamper-payload"
            with PersistentMerkleLog.init(log_dir, log_id="tamper") as log:
                log.append_batch([b"tx-0", b"tx-1", b"tx-2", b"tx-3"], keyring=ring)
                log.simulate_tamper(1, mode="payload")

                with self.assertRaises(StorageCorruptionError):
                    log.read_entry(1)

                report = log.audit(keyring=ring)
                self.assertFalse(report.ok)
                locations = {f.location for f in report.findings}
                self.assertIn("nodes(0,1)", locations)
                self.assertIn("merkle.root", locations)

    def test_detects_sqlite_interior_node_and_checkpoint_tamper(self) -> None:
        ring = self._make_keyring()
        with tempfile.TemporaryDirectory() as tmp:
            log_dir = Path(tmp) / "tamper-db"
            with PersistentMerkleLog.init(log_dir, log_id="tamper-db") as log:
                log.append_batch([b"a", b"b", b"c", b"d"], keyring=ring)
                log.simulate_tamper(2, mode="node")
                report_leaf = log.audit(keyring=ring)
                self.assertFalse(report_leaf.ok)

            # Test tampering with a non-frontier interior node (level=1, idx=0) directly.
            log_dir_2 = Path(tmp) / "tamper-interior"
            with PersistentMerkleLog.init(log_dir_2, log_id="interior") as log2:
                log2.append_batch([b"a", b"b", b"c", b"d"], keyring=ring)

            conn = sqlite3.connect(str(log_dir_2 / "index.db"))
            try:
                conn.execute(
                    "UPDATE nodes SET digest = ? WHERE level = 1 AND idx = 0",
                    (sqlite3.Binary(b"\xff" * 32),),
                )
                conn.execute(
                    "UPDATE checkpoints SET signature = ? WHERE checkpoint_id = 1",
                    (sqlite3.Binary(b"\x00" * 32),),
                )
                conn.commit()
            finally:
                conn.close()

            with PersistentMerkleLog.open(log_dir_2) as log2:
                report = log2.audit(keyring=ring)
                self.assertFalse(report.ok)
                details = " ".join(f.detail for f in report.findings)
                self.assertIn("interior node", details)
                self.assertIn("invalid STH signature", details)

    def test_detects_segment_truncation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_dir = Path(tmp) / "trunc"
            with PersistentMerkleLog.init(log_dir, log_id="trunc") as log:
                log.append_batch([b"one", b"two", b"three"])

            seg_path = log_dir / "entries.log"
            raw = seg_path.read_bytes()
            seg_path.write_bytes(raw[:-5])

            with PersistentMerkleLog.open(log_dir) as log:
                report = log.audit()
                self.assertFalse(report.ok)
                self.assertTrue(any("truncated" in f.detail for f in report.findings))

    def test_open_missing_directory_raises_storage_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(StorageError):
                PersistentMerkleLog.open(Path(tmp) / "does-not-exist")


if __name__ == "__main__":
    unittest.main()
