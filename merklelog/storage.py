"""Crash-safe CRC32-framed binary log storage and SQLite Merkle index."""

from __future__ import annotations

import hmac
import os
import sqlite3
import struct
import time
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Sequence

from .auth import KeyRing, SignedTreeHead
from .errors import StorageCorruptionError, StorageError
from .hash_tree import (
    EMPTY_TREE_HASH,
    HASH_SIZE,
    ConsistencyProof,
    InclusionProof,
    MerkleTreeEngine,
    NodeStore,
    hash_children,
    hash_leaf,
)

SEGMENT_MAGIC = b"MERKLELOG-SEGv1\n"
RECORD_HEADER_STRUCT = struct.Struct(">QI")  # entry_index (8B), payload_len (4B)
CRC_STRUCT = struct.Struct(">I")  # CRC32 (4B)


@dataclass(frozen=True, slots=True)
class LogEntry:
    """Materialized log entry retrieved from binary storage."""

    index: int
    payload: bytes
    leaf_hash: bytes
    file_offset: int
    created_at_ns: int


@dataclass(frozen=True, slots=True)
class AuditFinding:
    """Single integrity discrepancy reported during a full forensic audit."""

    severity: str
    location: str
    detail: str

    def to_dict(self) -> dict[str, str]:
        return {
            "severity": self.severity,
            "location": self.location,
            "detail": self.detail,
        }


@dataclass(frozen=True, slots=True)
class AuditReport:
    """Structured result of scanning binary segments, SQLite nodes, and STH checkpoints."""

    ok: bool
    log_id: str
    tree_size: int
    verified_entries: int
    verified_checkpoints: int
    computed_root: bytes
    stored_root: bytes
    findings: tuple[AuditFinding, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "ok": self.ok,
            "log_id": self.log_id,
            "tree_size": self.tree_size,
            "verified_entries": self.verified_entries,
            "verified_checkpoints": self.verified_checkpoints,
            "computed_root": self.computed_root.hex(),
            "stored_root": self.stored_root.hex(),
            "findings": [f.to_dict() for f in self.findings],
        }


class SQLiteNodeStore(NodeStore):
    """NodeStore backed by an open SQLite connection."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def get_node(self, level: int, index: int) -> bytes | None:
        row = self._conn.execute(
            "SELECT digest FROM nodes WHERE level = ? AND idx = ?",
            (level, index),
        ).fetchone()
        return bytes(row[0]) if row is not None else None

    def put_nodes(self, nodes: Sequence[tuple[int, int, bytes]]) -> None:
        if not nodes:
            return
        self._conn.executemany(
            "INSERT OR REPLACE INTO nodes (level, idx, digest) VALUES (?, ?, ?)",
            [(level, index, sqlite3.Binary(digest)) for level, index, digest in nodes],
        )


def _frame_record(index: int, payload: bytes) -> bytes:
    header = RECORD_HEADER_STRUCT.pack(index, len(payload))
    body = header + payload
    crc = zlib.crc32(body) & 0xFFFFFFFF
    return body + CRC_STRUCT.pack(crc)


def _compute_root_streaming(leaf_hashes: Iterable[bytes]) -> bytes:
    """Fold a stream of leaf hashes into an RFC 6962 root in O(log N) memory."""
    frontier: dict[int, bytes] = {}
    count = 0
    for leaf_hash in leaf_hashes:
        level = 0
        node = leaf_hash
        while level in frontier:
            left = frontier.pop(level)
            node = hash_children(left, node)
            level += 1
        frontier[level] = node
        count += 1
    if count == 0:
        return EMPTY_TREE_HASH
    levels = sorted(frontier)
    acc = frontier[levels[0]]
    for lvl in levels[1:]:
        acc = hash_children(frontier[lvl], acc)
    return acc


class PersistentMerkleLog:
    """Persistent verifiable log combining CRC32 binary segments with a SQLite Merkle index."""

    def __init__(self, directory: str | Path, log_id: str | None = None) -> None:
        self._dir = Path(directory)
        self._segment_path = self._dir / "entries.log"
        self._db_path = self._dir / "index.db"
        self._closed = False

        if not self._dir.exists():
            raise StorageError(f"log directory does not exist: {self._dir}")

        self._conn = sqlite3.connect(str(self._db_path), isolation_level=None)
        try:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=FULL")
            self._init_schema()
            self._log_id = self._resolve_log_id(log_id)
            size = int(self._get_meta("tree_size") or "0")
            self._node_store = SQLiteNodeStore(self._conn)
            self._engine = MerkleTreeEngine(store=self._node_store, size=size)
        except Exception:
            self._conn.close()
            raise

    @classmethod
    def init(cls, directory: str | Path, log_id: str = "default-log") -> "PersistentMerkleLog":
        """Create a new log directory with empty segment file and SQLite schema."""
        target = Path(directory)
        if not log_id:
            raise StorageError("log_id must not be empty")
        target.mkdir(parents=True, exist_ok=True)
        seg_path = target / "entries.log"
        db_path = target / "index.db"
        if seg_path.exists() or db_path.exists():
            raise StorageError(f"log already initialized at {target}")
        with open(seg_path, "wb") as handle:
            handle.write(SEGMENT_MAGIC)
            handle.flush()
            os.fsync(handle.fileno())
        return cls(target, log_id=log_id)

    @classmethod
    def open(cls, directory: str | Path) -> "PersistentMerkleLog":
        """Open an existing initialized log directory."""
        target = Path(directory)
        if not (target / "entries.log").exists() or not (target / "index.db").exists():
            raise StorageError(f"no initialized merklelog found at {target}")
        return cls(target)

    def __enter__(self) -> "PersistentMerkleLog":
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def close(self) -> None:
        if not self._closed:
            self._conn.close()
            self._closed = True

    def _ensure_open(self) -> None:
        if self._closed:
            raise StorageError("PersistentMerkleLog is closed")

    def _init_schema(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS metadata (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS nodes (
                level INTEGER NOT NULL,
                idx INTEGER NOT NULL,
                digest BLOB NOT NULL,
                PRIMARY KEY (level, idx)
            );
            CREATE TABLE IF NOT EXISTS entries (
                entry_index INTEGER PRIMARY KEY,
                file_offset INTEGER NOT NULL,
                payload_len INTEGER NOT NULL,
                leaf_hash BLOB NOT NULL,
                created_at_ns INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS checkpoints (
                checkpoint_id INTEGER PRIMARY KEY AUTOINCREMENT,
                log_id TEXT NOT NULL,
                tree_size INTEGER NOT NULL,
                root_hash BLOB NOT NULL,
                timestamp_ns INTEGER NOT NULL,
                key_id TEXT NOT NULL,
                signature BLOB NOT NULL
            );
            """
        )

    def _get_meta(self, key: str) -> str | None:
        row = self._conn.execute("SELECT value FROM metadata WHERE key = ?", (key,)).fetchone()
        return str(row[0]) if row is not None else None

    def _set_meta(self, key: str, value: str) -> None:
        self._conn.execute(
            "INSERT OR REPLACE INTO metadata (key, value) VALUES (?, ?)",
            (key, value),
        )

    def _resolve_log_id(self, requested_log_id: str | None) -> str:
        existing = self._get_meta("log_id")
        if existing is not None:
            if requested_log_id is not None and requested_log_id != existing:
                raise StorageError(f"log_id mismatch: store has {existing!r}, got {requested_log_id!r}")
            return existing
        resolved = requested_log_id or "default-log"
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            self._set_meta("log_id", resolved)
            self._set_meta("tree_size", "0")
            self._set_meta("created_at_ns", str(time.time_ns()))
            self._conn.execute("COMMIT")
        except Exception:
            self._conn.execute("ROLLBACK")
            raise
        return resolved

    @property
    def directory(self) -> Path:
        return self._dir

    @property
    def log_id(self) -> str:
        return self._log_id

    @property
    def size(self) -> int:
        self._ensure_open()
        return self._engine.size

    @property
    def engine(self) -> MerkleTreeEngine:
        self._ensure_open()
        return self._engine

    def root_hash(self, tree_size: int | None = None) -> bytes:
        self._ensure_open()
        return self._engine.root_hash(tree_size)

    def append(
        self,
        data: bytes,
        keyring: KeyRing | None = None,
        timestamp_ns: int | None = None,
    ) -> tuple[int, bytes, SignedTreeHead | None]:
        """Append one entry and optionally record an authenticated STH checkpoint."""
        indices, sth = self.append_batch([data], keyring=keyring, timestamp_ns=timestamp_ns)
        idx, leaf_digest = indices[0]
        return idx, leaf_digest, sth

    def append_batch(
        self,
        items: Sequence[bytes],
        keyring: KeyRing | None = None,
        timestamp_ns: int | None = None,
    ) -> tuple[list[tuple[int, bytes]], SignedTreeHead | None]:
        """Atomically append a batch of raw entries to entries.log and SQLite."""
        self._ensure_open()
        if not items:
            return [], None

        for item in items:
            if not isinstance(item, (bytes, bytearray)):
                raise TypeError("each entry must be bytes-like")

        if not self._segment_path.exists():
            raise StorageCorruptionError("missing entries.log segment file")

        start_offset = self._segment_path.stat().st_size
        start_index = self._engine.size
        created_ns = time.time_ns() if timestamp_ns is None else timestamp_ns

        entry_rows: list[tuple[int, int, int, sqlite3.Binary, int]] = []
        encoded_frames = bytearray()
        cursor = start_offset
        for offset_i, item in enumerate(items):
            payload = bytes(item)
            entry_idx = start_index + offset_i
            frame = _frame_record(entry_idx, payload)
            leaf_digest = hash_leaf(payload)
            entry_rows.append(
                (entry_idx, cursor, len(payload), sqlite3.Binary(leaf_digest), created_ns)
            )
            encoded_frames.extend(frame)
            cursor += len(frame)

        with open(self._segment_path, "r+b") as seg:
            seg.seek(start_offset)
            seg.write(encoded_frames)
            seg.flush()
            os.fsync(seg.fileno())

        self._conn.execute("BEGIN IMMEDIATE")
        try:
            results = self._engine.append_batch(items)
            self._conn.executemany(
                "INSERT INTO entries (entry_index, file_offset, payload_len, leaf_hash, created_at_ns) "
                "VALUES (?, ?, ?, ?, ?)",
                entry_rows,
            )
            self._set_meta("tree_size", str(self._engine.size))

            sth: SignedTreeHead | None = None
            if keyring is not None:
                sth = keyring.sign_head(
                    log_id=self._log_id,
                    tree_size=self._engine.size,
                    root_hash=self._engine.root_hash(),
                    timestamp_ns=created_ns,
                )
                self._insert_checkpoint(sth)
            self._conn.execute("COMMIT")
            return results, sth
        except Exception:
            self._conn.execute("ROLLBACK")
            with open(self._segment_path, "r+b") as seg:
                seg.truncate(start_offset)
                seg.flush()
                os.fsync(seg.fileno())
            self._engine = MerkleTreeEngine(store=self._node_store, size=start_index)
            raise

    def _insert_checkpoint(self, sth: SignedTreeHead) -> None:
        self._conn.execute(
            "INSERT INTO checkpoints (log_id, tree_size, root_hash, timestamp_ns, key_id, signature) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (
                sth.log_id,
                sth.tree_size,
                sqlite3.Binary(sth.root_hash),
                sth.timestamp_ns,
                sth.key_id,
                sqlite3.Binary(sth.signature),
            ),
        )

    def sign_and_store_checkpoint(
        self,
        keyring: KeyRing,
        timestamp_ns: int | None = None,
    ) -> SignedTreeHead:
        """Sign the current root hash and persist a new checkpoint."""
        self._ensure_open()
        sth = keyring.sign_head(
            log_id=self._log_id,
            tree_size=self._engine.size,
            root_hash=self._engine.root_hash(),
            timestamp_ns=timestamp_ns,
        )
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            self._insert_checkpoint(sth)
            self._conn.execute("COMMIT")
        except Exception:
            self._conn.execute("ROLLBACK")
            raise
        return sth

    def list_checkpoints(self) -> list[SignedTreeHead]:
        """Return all persisted Signed Tree Head checkpoints in chronological order."""
        self._ensure_open()
        rows = self._conn.execute(
            "SELECT log_id, tree_size, root_hash, timestamp_ns, key_id, signature "
            "FROM checkpoints ORDER BY checkpoint_id ASC"
        ).fetchall()
        return [
            SignedTreeHead(
                log_id=str(r[0]),
                tree_size=int(r[1]),
                root_hash=bytes(r[2]),
                timestamp_ns=int(r[3]),
                key_id=str(r[4]),
                signature=bytes(r[5]),
            )
            for r in rows
        ]

    def read_entry(self, entry_index: int, verify_crc: bool = True) -> LogEntry:
        """Read and verify a single entry directly via its SQLite offset."""
        self._ensure_open()
        row = self._conn.execute(
            "SELECT file_offset, payload_len, leaf_hash, created_at_ns FROM entries WHERE entry_index = ?",
            (entry_index,),
        ).fetchone()
        if row is None:
            raise StorageError(f"entry index {entry_index} not found")
        offset, payload_len, stored_leaf_hash, created_at_ns = (
            int(row[0]),
            int(row[1]),
            bytes(row[2]),
            int(row[3]),
        )
        with open(self._segment_path, "rb") as seg:
            seg.seek(offset)
            raw = seg.read(RECORD_HEADER_STRUCT.size + payload_len + CRC_STRUCT.size)
        expected_frame_len = RECORD_HEADER_STRUCT.size + payload_len + CRC_STRUCT.size
        if len(raw) != expected_frame_len:
            raise StorageCorruptionError(
                f"truncated record at entry_index={entry_index}, offset={offset}"
            )
        rec_index, rec_len = RECORD_HEADER_STRUCT.unpack_from(raw, 0)
        if rec_index != entry_index or rec_len != payload_len:
            raise StorageCorruptionError(
                f"framing mismatch at entry_index={entry_index}: header=({rec_index}, {rec_len})"
            )
        payload = raw[RECORD_HEADER_STRUCT.size : RECORD_HEADER_STRUCT.size + payload_len]
        if verify_crc:
            (stored_crc,) = CRC_STRUCT.unpack_from(raw, RECORD_HEADER_STRUCT.size + payload_len)
            actual_crc = zlib.crc32(raw[: RECORD_HEADER_STRUCT.size + payload_len]) & 0xFFFFFFFF
            if actual_crc != stored_crc:
                raise StorageCorruptionError(
                    f"CRC32 mismatch at entry_index={entry_index}: "
                    f"expected {stored_crc:#010x}, got {actual_crc:#010x}"
                )
        computed_leaf = hash_leaf(payload)
        if not hmac.compare_digest(computed_leaf, stored_leaf_hash):
            raise StorageCorruptionError(
                f"leaf hash mismatch at entry_index={entry_index}"
            )
        return LogEntry(
            index=entry_index,
            payload=payload,
            leaf_hash=stored_leaf_hash,
            file_offset=offset,
            created_at_ns=created_at_ns,
        )

    def inclusion_proof(self, leaf_index: int, tree_size: int | None = None) -> InclusionProof:
        self._ensure_open()
        return self._engine.inclusion_proof(leaf_index, tree_size)

    def consistency_proof(self, first_size: int, second_size: int | None = None) -> ConsistencyProof:
        self._ensure_open()
        return self._engine.consistency_proof(first_size, second_size)

    def audit(self, keyring: KeyRing | None = None) -> AuditReport:
        """Perform a complete forensic scan of entries.log, SQLite index, Merkle nodes, and STHs."""
        self._ensure_open()
        findings: list[AuditFinding] = []
        tree_size = self._engine.size
        stored_root = self._engine.root_hash()
        verified_leaf_hashes: list[bytes] = []

        if not self._segment_path.exists():
            findings.append(
                AuditFinding("CRITICAL", "entries.log", "segment file is missing")
            )
            return AuditReport(
                ok=False,
                log_id=self._log_id,
                tree_size=tree_size,
                verified_entries=0,
                verified_checkpoints=0,
                computed_root=EMPTY_TREE_HASH,
                stored_root=stored_root,
                findings=tuple(findings),
            )

        with open(self._segment_path, "rb") as seg:
            magic = seg.read(len(SEGMENT_MAGIC))
            if magic != SEGMENT_MAGIC:
                findings.append(
                    AuditFinding("CRITICAL", "entries.log@0", "invalid segment magic header")
                )
            else:
                expected_idx = 0
                while True:
                    offset = seg.tell()
                    header_bytes = seg.read(RECORD_HEADER_STRUCT.size)
                    if not header_bytes:
                        break
                    if len(header_bytes) < RECORD_HEADER_STRUCT.size:
                        findings.append(
                            AuditFinding(
                                "CRITICAL",
                                f"entries.log@{offset}",
                                "truncated record header at end of segment",
                            )
                        )
                        break
                    rec_idx, payload_len = RECORD_HEADER_STRUCT.unpack(header_bytes)
                    if rec_idx != expected_idx:
                        findings.append(
                            AuditFinding(
                                "CRITICAL",
                                f"entry[{expected_idx}]@{offset}",
                                f"index sequence break: got record index {rec_idx}",
                            )
                        )
                        break
                    payload = seg.read(payload_len)
                    crc_bytes = seg.read(CRC_STRUCT.size)
                    if len(payload) != payload_len or len(crc_bytes) != CRC_STRUCT.size:
                        findings.append(
                            AuditFinding(
                                "CRITICAL",
                                f"entry[{rec_idx}]@{offset}",
                                "truncated record payload or CRC trailer",
                            )
                        )
                        break
                    (stored_crc,) = CRC_STRUCT.unpack(crc_bytes)
                    actual_crc = zlib.crc32(header_bytes + payload) & 0xFFFFFFFF
                    if actual_crc != stored_crc:
                        findings.append(
                            AuditFinding(
                                "CRITICAL",
                                f"entry[{rec_idx}]@{offset}",
                                f"CRC32 mismatch ({actual_crc:#010x} != {stored_crc:#010x})",
                            )
                        )
                    leaf_digest = hash_leaf(payload)
                    verified_leaf_hashes.append(leaf_digest)

                    node_digest = self._node_store.get_node(0, rec_idx)
                    if node_digest is None or not hmac.compare_digest(node_digest, leaf_digest):
                        findings.append(
                            AuditFinding(
                                "CRITICAL",
                                f"nodes(0,{rec_idx})",
                                "SQLite leaf node missing or mismatched against segment payload",
                            )
                        )
                    expected_idx += 1

        if len(verified_leaf_hashes) != tree_size:
            findings.append(
                AuditFinding(
                    "CRITICAL",
                    "metadata.tree_size",
                    f"segment contains {len(verified_leaf_hashes)} entries, SQLite expects {tree_size}",
                )
            )

        computed_root = _compute_root_streaming(verified_leaf_hashes)
        if not hmac.compare_digest(computed_root, stored_root):
            findings.append(
                AuditFinding(
                    "CRITICAL",
                    "merkle.root",
                    f"recomputed root {computed_root.hex()[:16]} != stored root {stored_root.hex()[:16]}",
                )
            )

        # Verify every finalized interior node persisted in SQLite.
        interior_frontier: dict[int, bytes] = {}
        for leaf_idx, leaf_digest in enumerate(verified_leaf_hashes):
            lvl = 0
            node = leaf_digest
            n_idx = leaf_idx
            while lvl in interior_frontier:
                left = interior_frontier.pop(lvl)
                node = hash_children(left, node)
                lvl += 1
                n_idx >>= 1
                stored_interior = self._node_store.get_node(lvl, n_idx)
                if stored_interior is None or not hmac.compare_digest(stored_interior, node):
                    findings.append(
                        AuditFinding(
                            "CRITICAL",
                            f"nodes({lvl},{n_idx})",
                            "SQLite interior node missing or mismatched against recomputed subtree hash",
                        )
                    )
            interior_frontier[lvl] = node

        checkpoints = self.list_checkpoints()
        verified_checkpoints = 0
        for idx, sth in enumerate(checkpoints):
            if sth.tree_size > tree_size:
                findings.append(
                    AuditFinding(
                        "CRITICAL",
                        f"checkpoint[{idx}]",
                        f"checkpoint size {sth.tree_size} exceeds log size {tree_size}",
                    )
                )
                continue
            expected_hist_root = _compute_root_streaming(verified_leaf_hashes[: sth.tree_size])
            if not hmac.compare_digest(sth.root_hash, expected_hist_root):
                findings.append(
                    AuditFinding(
                        "CRITICAL",
                        f"checkpoint[{idx}]",
                        f"checkpoint root at size={sth.tree_size} diverges from audited prefix",
                    )
                )
            if keyring is not None and not keyring.verify_head(sth):
                findings.append(
                    AuditFinding(
                        "CRITICAL",
                        f"checkpoint[{idx}]",
                        f"invalid STH signature for key_id={sth.key_id!r}",
                    )
                )
                continue
            verified_checkpoints += 1

        return AuditReport(
            ok=len(findings) == 0,
            log_id=self._log_id,
            tree_size=tree_size,
            verified_entries=len(verified_leaf_hashes),
            verified_checkpoints=verified_checkpoints,
            computed_root=computed_root,
            stored_root=stored_root,
            findings=tuple(findings),
        )

    def simulate_tamper(self, entry_index: int, mode: str = "payload") -> str:
        """Deliberately corrupt a stored entry or node for tamper-detection demos/tests."""
        self._ensure_open()
        row = self._conn.execute(
            "SELECT file_offset, payload_len FROM entries WHERE entry_index = ?",
            (entry_index,),
        ).fetchone()
        if row is None:
            raise StorageError(f"entry index {entry_index} not found")
        offset, payload_len = int(row[0]), int(row[1])

        if mode == "payload":
            if payload_len == 0:
                raise StorageError("cannot flip payload byte in empty entry")
            target_pos = offset + RECORD_HEADER_STRUCT.size
            with open(self._segment_path, "r+b") as seg:
                seg.seek(target_pos)
                original = seg.read(1)[0]
                seg.seek(target_pos)
                seg.write(bytes([original ^ 0xFF]))
                seg.flush()
                os.fsync(seg.fileno())
            return f"flipped 1 payload byte in entries.log at offset {target_pos} (entry {entry_index})"

        if mode == "node":
            digest = self._node_store.get_node(0, entry_index)
            if digest is None:
                raise StorageError(f"missing node(0, {entry_index})")
            mutated = bytes([digest[0] ^ 0x01]) + digest[1:]
            self._conn.execute("BEGIN IMMEDIATE")
            self._node_store.put_nodes([(0, entry_index, mutated)])
            self._conn.execute("COMMIT")
            self._engine = MerkleTreeEngine(store=self._node_store, size=self._engine.size)
            return f"flipped 1 bit in SQLite node(0, {entry_index})"

        raise StorageError(f"unknown tamper mode {mode!r}; expected 'payload' or 'node'")
