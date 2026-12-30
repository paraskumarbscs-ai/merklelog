"""Unit and exhaustive oracle tests for RFC 6962 Merkle Tree engine and proofs."""

from __future__ import annotations

import hashlib
import unittest

from merklelog.errors import ProofError
from merklelog.hash_tree import (
    EMPTY_TREE_HASH,
    ConsistencyProof,
    InclusionProof,
    InMemoryNodeStore,
    MerkleTreeEngine,
    hash_children,
    hash_leaf,
    largest_power_of_two_lt,
    render_merkle_ascii,
    verify_consistency,
    verify_consistency_proof,
    verify_inclusion,
    verify_inclusion_proof,
)


def reference_mth(entries: list[bytes]) -> bytes:
    """Direct recursive RFC 6962 Section 2.1 specification used as test oracle."""
    n = len(entries)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return hashlib.sha256(b"\x00" + entries[0]).digest()
    k = 1 << ((n - 1).bit_length() - 1)
    return hashlib.sha256(
        b"\x01" + reference_mth(entries[:k]) + reference_mth(entries[k:])
    ).digest()


class TestHashPrimitives(unittest.TestCase):
    def test_empty_tree_hash_matches_sha256_empty(self) -> None:
        self.assertEqual(EMPTY_TREE_HASH, hashlib.sha256(b"").digest())

    def test_domain_separation_prevents_second_preimage_collision(self) -> None:
        left = hash_leaf(b"alpha")
        right = hash_leaf(b"beta")
        interior = hash_children(left, right)
        forged_leaf = hash_leaf(left + right)
        self.assertNotEqual(interior, forged_leaf)

    def test_largest_power_of_two_lt(self) -> None:
        expected = {2: 1, 3: 2, 4: 2, 5: 4, 7: 4, 8: 4, 9: 8, 16: 8, 17: 16}
        for n, k in expected.items():
            self.assertEqual(largest_power_of_two_lt(n), k)
        with self.assertRaises(ValueError):
            largest_power_of_two_lt(1)


class TestMerkleTreeOracleAndProofs(unittest.TestCase):
    def test_incremental_and_historical_roots_match_reference_oracle(self) -> None:
        items = [f"event-{i:03d}".encode("utf-8") for i in range(35)]
        engine = MerkleTreeEngine()
        self.assertEqual(engine.root_hash(), reference_mth([]))

        for n, item in enumerate(items, start=1):
            idx, leaf_digest = engine.append_leaf(item)
            self.assertEqual(idx, n - 1)
            self.assertEqual(leaf_digest, hash_leaf(item))
            self.assertEqual(engine.size, n)
            self.assertEqual(engine.root_hash(), reference_mth(items[:n]))

        for hist_size in range(len(items) + 1):
            self.assertEqual(engine.root_hash(hist_size), reference_mth(items[:hist_size]))

    def test_frontier_rehydration_from_store(self) -> None:
        store = InMemoryNodeStore()
        engine = MerkleTreeEngine(store=store)
        items = [f"row-{i}".encode() for i in range(13)]
        engine.append_batch(items)

        reopened = MerkleTreeEngine(store=store, size=13)
        self.assertEqual(reopened.root_hash(), engine.root_hash())
        reopened.append_leaf(b"row-13")
        self.assertEqual(reopened.root_hash(), reference_mth(items + [b"row-13"]))

    def test_exhaustive_inclusion_proofs_sizes_1_to_20(self) -> None:
        items = [f"leaf-{i}".encode() for i in range(20)]
        engine = MerkleTreeEngine()
        engine.append_batch(items)

        for size in range(1, 21):
            root = engine.root_hash(size)
            for idx in range(size):
                proof = engine.inclusion_proof(idx, tree_size=size)
                self.assertTrue(
                    verify_inclusion_proof(proof, root, leaf_data=items[idx]),
                    f"failed for size={size}, idx={idx}",
                )
                roundtrip = InclusionProof.from_dict(proof.to_dict())
                self.assertEqual(roundtrip, proof)
                self.assertTrue(verify_inclusion_proof(roundtrip, root))

    def test_exhaustive_consistency_proofs_sizes_0_to_20(self) -> None:
        items = [f"entry-{i}".encode() for i in range(20)]
        engine = MerkleTreeEngine()
        engine.append_batch(items)

        for first in range(0, 21):
            for second in range(first, 21):
                proof = engine.consistency_proof(first, second)
                self.assertTrue(
                    verify_consistency_proof(proof),
                    f"failed for first={first}, second={second}",
                )
                roundtrip = ConsistencyProof.from_dict(proof.to_dict())
                self.assertEqual(roundtrip, proof)
                self.assertTrue(verify_consistency_proof(roundtrip))

    def test_inclusion_proof_rejects_tampering_and_malformed_inputs(self) -> None:
        items = [f"item-{i}".encode() for i in range(9)]
        engine = MerkleTreeEngine()
        engine.append_batch(items)
        root = engine.root_hash()
        proof = engine.inclusion_proof(5)

        self.assertFalse(verify_inclusion_proof(proof, root, leaf_data=b"item-4"))

        bad_root = bytes([root[0] ^ 0x01]) + root[1:]
        self.assertFalse(verify_inclusion_proof(proof, bad_root))

        bad_leaf = bytes([proof.leaf_hash[0] ^ 0x80]) + proof.leaf_hash[1:]
        self.assertFalse(verify_inclusion(bad_leaf, 5, 9, proof.audit_path, root))

        mutated_path = list(proof.audit_path)
        mutated_path[0] = bytes([mutated_path[0][0] ^ 0x04]) + mutated_path[0][1:]
        self.assertFalse(verify_inclusion(proof.leaf_hash, 5, 9, mutated_path, root))

        self.assertFalse(verify_inclusion(proof.leaf_hash, 5, 9, proof.audit_path[:-1], root))
        self.assertFalse(verify_inclusion(proof.leaf_hash, 5, 9, (*proof.audit_path, root), root))
        self.assertFalse(verify_inclusion(proof.leaf_hash, 5, 9, [], root))
        self.assertFalse(verify_inclusion(b"short", 5, 9, proof.audit_path, root))
        self.assertFalse(verify_inclusion(proof.leaf_hash, -1, 9, proof.audit_path, root))
        self.assertFalse(verify_inclusion(proof.leaf_hash, 9, 9, proof.audit_path, root))

        single = MerkleTreeEngine()
        single.append_leaf(b"only")
        p1 = single.inclusion_proof(0)
        self.assertTrue(verify_inclusion_proof(p1, single.root_hash(), b"only"))
        self.assertFalse(verify_inclusion(p1.leaf_hash, 0, 1, [p1.leaf_hash], single.root_hash()))

    def test_consistency_proof_rejects_forgeries(self) -> None:
        items = [f"v-{i}".encode() for i in range(11)]
        engine = MerkleTreeEngine()
        engine.append_batch(items)
        cp = engine.consistency_proof(5, 11)

        bad_first = bytes([cp.first_root[0] ^ 0x01]) + cp.first_root[1:]
        self.assertFalse(verify_consistency(5, 11, bad_first, cp.second_root, cp.proof_hashes))

        bad_second = bytes([cp.second_root[0] ^ 0x01]) + cp.second_root[1:]
        self.assertFalse(verify_consistency(5, 11, cp.first_root, bad_second, cp.proof_hashes))

        tampered = list(cp.proof_hashes)
        tampered[-1] = bytes([tampered[-1][0] ^ 0x20]) + tampered[-1][1:]
        self.assertFalse(verify_consistency(5, 11, cp.first_root, cp.second_root, tampered))

        self.assertFalse(verify_consistency(11, 5, cp.second_root, cp.first_root, cp.proof_hashes))
        self.assertFalse(verify_consistency(5, 11, cp.first_root, cp.second_root, []))
        self.assertFalse(verify_consistency(0, 5, b"\x00" * 32, cp.first_root, []))

    def test_ascii_renderer(self) -> None:
        engine = MerkleTreeEngine()
        self.assertIn("empty tree", render_merkle_ascii(engine))
        engine.append_batch([b"a", b"b", b"c", b"d", b"e"])
        ascii_tree = render_merkle_ascii(engine, highlight_index=3)
        self.assertIn("Leaf[3]", ascii_tree)
        self.assertIn("<-- TARGET LEAF", ascii_tree)
        self.assertIn("<-- PROOF", ascii_tree)
        with self.assertRaises(ProofError):
            render_merkle_ascii(engine, max_leaves=4)


if __name__ == "__main__":
    unittest.main()
