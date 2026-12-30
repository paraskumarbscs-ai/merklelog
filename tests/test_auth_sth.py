"""Tests for HKDF-SHA256 derivation, Signed Tree Heads, and split-view detection."""

from __future__ import annotations

import hashlib
import hmac
import unittest

from merklelog.auth import (
    KeyRing,
    SignedTreeHead,
    derive_subkey,
    hkdf_expand,
    hkdf_extract,
    verify_head_transition,
)
from merklelog.errors import EquivocationError, SignatureError
from merklelog.hash_tree import MerkleTreeEngine


class TestHKDFAndSignedTreeHead(unittest.TestCase):
    def test_hkdf_rfc5869_primitives_and_domain_separation(self) -> None:
        salt = b"test-salt"
        ikm = b"master-secret-material"
        prk = hkdf_extract(salt, ikm)
        self.assertEqual(prk, hmac.new(salt, ikm, hashlib.sha256).digest())
        out1 = hkdf_expand(prk, b"info-1", 32)
        out2 = hkdf_expand(prk, b"info-2", 32)
        self.assertEqual(len(out1), 32)
        self.assertNotEqual(out1, out2)

        k1 = derive_subkey(ikm, "k1")
        k2 = derive_subkey(ikm, "k2")
        self.assertEqual(k1, derive_subkey(ikm, "k1"))
        self.assertNotEqual(k1, k2)

        with self.assertRaises(ValueError):
            derive_subkey(b"", "k1")
        with self.assertRaises(ValueError):
            derive_subkey(ikm, "")

    def test_keyring_signing_verification_and_key_rotation(self) -> None:
        ring = KeyRing()
        master = b"0123456789abcdef0123456789abcdef"
        ring.derive_and_add(master, "k1")
        sth1 = ring.sign_head("prod-log", 4, b"\xaa" * 32, timestamp_ns=1_000_000)
        self.assertTrue(ring.verify_head(sth1))

        # Rotate to k2; older k1 STH must still verify.
        ring.derive_and_add(master, "k2", make_active=True)
        self.assertEqual(ring.active_key_id, "k2")
        sth2 = ring.sign_head("prod-log", 8, b"\xbb" * 32, timestamp_ns=2_000_000)
        self.assertEqual(sth2.key_id, "k2")
        self.assertTrue(ring.verify_head(sth1))
        self.assertTrue(ring.verify_head(sth2))

        roundtrip = SignedTreeHead.from_dict(sth2.to_dict())
        self.assertEqual(roundtrip, sth2)

        # Tampered root or wrong key fails verification.
        bad_sth = SignedTreeHead(
            log_id=sth2.log_id,
            tree_size=sth2.tree_size,
            root_hash=b"\xcc" * 32,
            timestamp_ns=sth2.timestamp_ns,
            key_id=sth2.key_id,
            signature=sth2.signature,
        )
        self.assertFalse(ring.verify_head(bad_sth))
        with self.assertRaises(SignatureError):
            ring.require_valid_head(bad_sth)

        unknown_key_sth = SignedTreeHead(
            log_id=sth2.log_id,
            tree_size=sth2.tree_size,
            root_hash=sth2.root_hash,
            timestamp_ns=sth2.timestamp_ns,
            key_id="k99",
            signature=sth2.signature,
        )
        self.assertFalse(ring.verify_head(unknown_key_sth))

    def test_transcript_length_prefix_prevents_delimiter_ambiguity(self) -> None:
        sth_a = SignedTreeHead("a:1", 1, b"\x11" * 32, 10, "b", b"\x00" * 32)
        sth_b = SignedTreeHead("a", 1, b"\x11" * 32, 10, "1:b", b"\x00" * 32)
        self.assertNotEqual(sth_a.transcript(), sth_b.transcript())

    def test_verify_head_transition_and_equivocation_detection(self) -> None:
        ring = KeyRing()
        ring.derive_and_add(b"super-secret-master-key-bytes", "k1")

        engine = MerkleTreeEngine()
        engine.append_batch([f"entry-{i}".encode() for i in range(3)])
        sth3 = ring.sign_head("audit", 3, engine.root_hash(), timestamp_ns=100)

        engine.append_batch([f"entry-{i}".encode() for i in range(3, 7)])
        sth7 = ring.sign_head("audit", 7, engine.root_hash(), timestamp_ns=200)
        cp = engine.consistency_proof(3, 7)

        # Valid transition passes cleanly.
        verify_head_transition(sth3, sth7, cp, keyring=ring)

        # Rollback detection (size 7 -> size 3).
        with self.assertRaises(EquivocationError):
            verify_head_transition(sth7, sth3, cp, keyring=ring)

        # Same-size split-view equivocation.
        forked = MerkleTreeEngine()
        forked.append_batch([b"entry-0", b"EVIL-1", b"entry-2"])
        sth3_evil = ring.sign_head("audit", 3, forked.root_hash(), timestamp_ns=105)
        with self.assertRaises(EquivocationError):
            verify_head_transition(sth3, sth3_evil, engine.consistency_proof(3, 3), keyring=ring)

        # Cross-size split-view equivocation: sth3_evil (size 3) vs sth7 (size 7).
        forked_to_7 = MerkleTreeEngine()
        forked_to_7.append_batch([b"entry-0", b"EVIL-1", b"entry-2", b"entry-3", b"entry-4", b"entry-5", b"entry-6"])
        forged_cp = forked_to_7.consistency_proof(3, 7)
        with self.assertRaises(EquivocationError):
            verify_head_transition(sth3_evil, sth7, forged_cp, keyring=ring)


if __name__ == "__main__":
    unittest.main()
