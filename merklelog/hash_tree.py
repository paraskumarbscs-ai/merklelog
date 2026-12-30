"""RFC 6962 Merkle History Tree engine, proof builders, and stateless verifiers."""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from typing import Iterable, Protocol, Sequence

from .errors import ProofError, StorageCorruptionError

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"
HASH_SIZE = 32
EMPTY_TREE_HASH = hashlib.sha256(b"").digest()


def _validate_digest(digest: bytes, label: str = "digest") -> bytes:
    if not isinstance(digest, (bytes, bytearray)) or len(digest) != HASH_SIZE:
        raise ProofError(f"{label} must be {HASH_SIZE} bytes")
    return bytes(digest)


def hash_leaf(data: bytes) -> bytes:
    """Compute domain-separated RFC 6962 leaf hash: SHA256(0x00 || data)."""
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("leaf data must be bytes-like")
    return hashlib.sha256(LEAF_PREFIX + data).digest()


def hash_children(left: bytes, right: bytes) -> bytes:
    """Compute domain-separated RFC 6962 interior node hash: SHA256(0x01 || left || right)."""
    left_b = _validate_digest(left, "left child hash")
    right_b = _validate_digest(right, "right child hash")
    return hashlib.sha256(NODE_PREFIX + left_b + right_b).digest()


def largest_power_of_two_lt(n: int) -> int:
    """Return the largest power of 2 strictly less than n (for n >= 2)."""
    if n < 2:
        raise ValueError(f"largest_power_of_two_lt requires n >= 2, got {n}")
    return 1 << ((n - 1).bit_length() - 1)


@dataclass(frozen=True, slots=True)
class InclusionProof:
    """Cryptographic proof that leaf_hash sits at leaf_index in a tree of tree_size."""

    leaf_index: int
    tree_size: int
    leaf_hash: bytes
    audit_path: tuple[bytes, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "leaf_index": self.leaf_index,
            "tree_size": self.tree_size,
            "leaf_hash": self.leaf_hash.hex(),
            "audit_path": [node.hex() for node in self.audit_path],
        }

    @classmethod
    def from_dict(cls, payload: dict[str, object]) -> "InclusionProof":
        return cls(
            leaf_index=int(payload["leaf_index"]),  # type: ignore[arg-type]
            tree_size=int(payload["tree_size"]),  # type: ignore[arg-type]
            leaf_hash=bytes.fromhex(str(payload["leaf_hash"])),
            audit_path=tuple(bytes.fromhex(str(h)) for h in payload["audit_path"]),  # type: ignore[union-attr]
        )


@dataclass(frozen=True, slots=True)
class ConsistencyProof:
    """Cryptographic proof that first_size/first_root is an append-only prefix of second_size/second_root."""

    first_size: int
    second_size: int
    first_root: bytes
    second_root: bytes
    proof_hashes: tuple[bytes, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "first_size": self.first_size,
            "second_size": self.second_size,
            "first_root": self.first_root.hex(),
            "second_root": self.second_root.hex(),
            "proof_hashes": [node.hex() for node in self.proof_hashes],
        }

    @classmethod
    def from_dict(cls, payload: dict[str, object]) -> "ConsistencyProof":
        return cls(
            first_size=int(payload["first_size"]),  # type: ignore[arg-type]
            second_size=int(payload["second_size"]),  # type: ignore[arg-type]
            first_root=bytes.fromhex(str(payload["first_root"])),
            second_root=bytes.fromhex(str(payload["second_root"])),
            proof_hashes=tuple(bytes.fromhex(str(h)) for h in payload["proof_hashes"]),  # type: ignore[union-attr]
        )


class NodeStore(Protocol):
    """Storage protocol for finalized power-of-two Merkle nodes indexed by (level, index)."""

    def get_node(self, level: int, index: int) -> bytes | None:
        """Return the 32-byte digest at (level, index), or None if absent."""

    def put_nodes(self, nodes: Sequence[tuple[int, int, bytes]]) -> None:
        """Persist a batch of finalized (level, index, digest) tuples."""


class InMemoryNodeStore:
    """Fast dictionary-backed NodeStore for ephemeral trees and unit tests."""

    def __init__(self) -> None:
        self._nodes: dict[tuple[int, int], bytes] = {}

    def get_node(self, level: int, index: int) -> bytes | None:
        return self._nodes.get((level, index))

    def put_nodes(self, nodes: Sequence[tuple[int, int, bytes]]) -> None:
        for level, index, digest in nodes:
            self._nodes[(level, index)] = digest

    def __len__(self) -> int:
        return len(self._nodes)


def frontier_coordinates(tree_size: int) -> list[tuple[int, int]]:
    """Return (level, index) pairs of finalized power-of-two subtrees forming tree_size."""
    if tree_size < 0:
        raise ValueError(f"tree_size must be non-negative, got {tree_size}")
    coords: list[tuple[int, int]] = []
    bit = 0
    remaining = tree_size
    while remaining:
        if remaining & 1:
            node_index = (tree_size >> (bit + 1)) << 1
            coords.append((bit, node_index))
        remaining >>= 1
        bit += 1
    return coords


class MerkleTreeEngine:
    """Incremental RFC 6962 Merkle History Tree with O(log N) append and O(log N) proofs."""

    def __init__(self, store: NodeStore | None = None, size: int = 0) -> None:
        if size < 0:
            raise ValueError(f"tree size cannot be negative, got {size}")
        self._store: NodeStore = store if store is not None else InMemoryNodeStore()
        self._size = size
        self._frontier: dict[int, bytes] = {}
        self._hydrate_frontier()

    def _hydrate_frontier(self) -> None:
        self._frontier.clear()
        for level, index in frontier_coordinates(self._size):
            digest = self._store.get_node(level, index)
            if digest is None or len(digest) != HASH_SIZE:
                raise StorageCorruptionError(
                    f"missing or corrupt frontier node at level={level}, index={index} for size={self._size}"
                )
            self._frontier[level] = digest

    @property
    def size(self) -> int:
        return self._size

    @property
    def store(self) -> NodeStore:
        return self._store

    def append_leaf(self, data: bytes) -> tuple[int, bytes]:
        """Append a single leaf entry and return (leaf_index, leaf_hash)."""
        indices = self.append_batch([data])
        return indices[0]

    def append_batch(self, items: Iterable[bytes]) -> list[tuple[int, bytes]]:
        """Append multiple entries in order, persisting finalized nodes in one store write."""
        results: list[tuple[int, bytes]] = []
        pending_nodes: list[tuple[int, int, bytes]] = []
        staged_frontier = dict(self._frontier)
        curr_size = self._size

        for item in items:
            leaf_digest = hash_leaf(item)
            leaf_idx = curr_size
            pending_nodes.append((0, leaf_idx, leaf_digest))

            level = 0
            node = leaf_digest
            node_idx = leaf_idx
            while level in staged_frontier:
                left = staged_frontier.pop(level)
                node = hash_children(left, node)
                level += 1
                node_idx >>= 1
                pending_nodes.append((level, node_idx, node))

            staged_frontier[level] = node
            results.append((leaf_idx, leaf_digest))
            curr_size += 1

        if pending_nodes:
            self._store.put_nodes(pending_nodes)
            self._frontier = staged_frontier
            self._size = curr_size

        return results

    def root_hash(self, tree_size: int | None = None) -> bytes:
        """Compute the root hash at current size or any historical prefix tree_size."""
        target = self._size if tree_size is None else tree_size
        if target < 0 or target > self._size:
            raise ProofError(f"tree_size {target} out of range [0, {self._size}]")
        if target == 0:
            return EMPTY_TREE_HASH
        if target == self._size:
            levels = sorted(self._frontier)
            acc = self._frontier[levels[0]]
            for lvl in levels[1:]:
                acc = hash_children(self._frontier[lvl], acc)
            return acc
        return self.subtree_hash(0, target)

    def subtree_hash(self, lo: int, hi: int) -> bytes:
        """Return MTH(D[lo:hi]) using only finalized power-of-two nodes in O(log N)."""
        if lo < 0 or hi > self._size or lo > hi:
            raise ProofError(f"invalid subtree range [{lo}, {hi}) for tree_size={self._size}")
        length = hi - lo
        if length == 0:
            return EMPTY_TREE_HASH
        if (length & (length - 1)) == 0 and (lo & (length - 1)) == 0:
            level = length.bit_length() - 1
            index = lo >> level
            digest = self._store.get_node(level, index)
            if digest is None or len(digest) != HASH_SIZE:
                raise StorageCorruptionError(
                    f"missing or corrupt node at level={level}, index={index} for range [{lo}, {hi})"
                )
            return digest
        split = largest_power_of_two_lt(length)
        left = self.subtree_hash(lo, lo + split)
        right = self.subtree_hash(lo + split, hi)
        return hash_children(left, right)

    def inclusion_proof(self, leaf_index: int, tree_size: int | None = None) -> InclusionProof:
        """Generate an RFC 6962 inclusion proof for leaf_index at tree_size."""
        target = self._size if tree_size is None else tree_size
        if target <= 0 or target > self._size:
            raise ProofError(f"tree_size {target} must be in [1, {self._size}]")
        if leaf_index < 0 or leaf_index >= target:
            raise ProofError(f"leaf_index {leaf_index} out of bounds for tree_size={target}")

        leaf_digest = self.subtree_hash(leaf_index, leaf_index + 1)
        path = self._build_inclusion_path(leaf_index, 0, target)
        return InclusionProof(
            leaf_index=leaf_index,
            tree_size=target,
            leaf_hash=leaf_digest,
            audit_path=tuple(path),
        )

    def _build_inclusion_path(self, rel_index: int, lo: int, hi: int) -> list[bytes]:
        length = hi - lo
        if length == 1:
            return []
        split = largest_power_of_two_lt(length)
        if rel_index < split:
            path = self._build_inclusion_path(rel_index, lo, lo + split)
            path.append(self.subtree_hash(lo + split, hi))
            return path
        path = self._build_inclusion_path(rel_index - split, lo + split, hi)
        path.append(self.subtree_hash(lo, lo + split))
        return path

    def consistency_proof(self, first_size: int, second_size: int | None = None) -> ConsistencyProof:
        """Generate an RFC 6962 consistency proof from first_size to second_size."""
        target = self._size if second_size is None else second_size
        if first_size < 0 or target < 0 or target > self._size or first_size > target:
            raise ProofError(
                f"invalid consistency range first_size={first_size}, second_size={target}, current_size={self._size}"
            )
        first_root = self.root_hash(first_size)
        second_root = self.root_hash(target)
        if first_size == 0 or first_size == target:
            hashes: list[bytes] = []
        else:
            hashes = self._build_consistency_subproof(first_size, 0, target, known_root=True)
        return ConsistencyProof(
            first_size=first_size,
            second_size=target,
            first_root=first_root,
            second_root=second_root,
            proof_hashes=tuple(hashes),
        )

    def _build_consistency_subproof(
        self,
        m: int,
        lo: int,
        hi: int,
        known_root: bool,
    ) -> list[bytes]:
        length = hi - lo
        if m == length:
            return [] if known_root else [self.subtree_hash(lo, hi)]
        split = largest_power_of_two_lt(length)
        if m <= split:
            hashes = self._build_consistency_subproof(m, lo, lo + split, known_root)
            hashes.append(self.subtree_hash(lo + split, hi))
            return hashes
        hashes = self._build_consistency_subproof(m - split, lo + split, hi, known_root=False)
        hashes.append(self.subtree_hash(lo, lo + split))
        return hashes


def _is_valid_digest(candidate: object) -> bool:
    return isinstance(candidate, (bytes, bytearray)) and len(candidate) == HASH_SIZE


def verify_inclusion(
    leaf_hash: bytes,
    leaf_index: int,
    tree_size: int,
    audit_path: Sequence[bytes],
    expected_root: bytes,
) -> bool:
    """Statelessly verify an RFC 6962 inclusion proof against expected_root."""
    if not _is_valid_digest(leaf_hash) or not _is_valid_digest(expected_root):
        return False
    if tree_size <= 0 or leaf_index < 0 or leaf_index >= tree_size:
        return False
    if tree_size == 1:
        return len(audit_path) == 0 and hmac.compare_digest(leaf_hash, expected_root)
    if not audit_path:
        return False

    fn = leaf_index
    sn = tree_size - 1
    acc = bytes(leaf_hash)

    for sibling in audit_path:
        if not _is_valid_digest(sibling) or sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            acc = hash_children(sibling, acc)
            if (fn & 1) == 0:
                while fn != 0 and (fn & 1) == 0:
                    fn >>= 1
                    sn >>= 1
        else:
            acc = hash_children(acc, sibling)
        fn >>= 1
        sn >>= 1

    return sn == 0 and hmac.compare_digest(acc, expected_root)


def verify_inclusion_proof(
    proof: InclusionProof,
    expected_root: bytes,
    leaf_data: bytes | None = None,
) -> bool:
    """Verify an InclusionProof object, optionally binding raw leaf_data to proof.leaf_hash."""
    if leaf_data is not None:
        if not _is_valid_digest(proof.leaf_hash):
            return False
        if not hmac.compare_digest(hash_leaf(leaf_data), proof.leaf_hash):
            return False
    return verify_inclusion(
        leaf_hash=proof.leaf_hash,
        leaf_index=proof.leaf_index,
        tree_size=proof.tree_size,
        audit_path=proof.audit_path,
        expected_root=expected_root,
    )


def verify_consistency(
    first_size: int,
    second_size: int,
    first_root: bytes,
    second_root: bytes,
    proof_hashes: Sequence[bytes],
) -> bool:
    """Statelessly verify an RFC 6962 append-only consistency proof."""
    if not _is_valid_digest(first_root) or not _is_valid_digest(second_root):
        return False
    if first_size < 0 or second_size < first_size:
        return False
    if first_size == 0:
        if len(proof_hashes) != 0 or not hmac.compare_digest(first_root, EMPTY_TREE_HASH):
            return False
        if second_size == 0:
            return hmac.compare_digest(second_root, EMPTY_TREE_HASH)
        return True
    if first_size == second_size:
        return len(proof_hashes) == 0 and hmac.compare_digest(first_root, second_root)
    if not proof_hashes:
        return False

    for item in proof_hashes:
        if not _is_valid_digest(item):
            return False

    fn = first_size - 1
    sn = second_size - 1
    while (fn & 1) == 1:
        fn >>= 1
        sn >>= 1

    if fn == 0:
        fr = bytes(first_root)
        sr = bytes(first_root)
        start_idx = 0
    else:
        fr = bytes(proof_hashes[0])
        sr = bytes(proof_hashes[0])
        start_idx = 1

    for sibling in proof_hashes[start_idx:]:
        if sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            fr = hash_children(sibling, fr)
            sr = hash_children(sibling, sr)
            if (fn & 1) == 0:
                while fn != 0 and (fn & 1) == 0:
                    fn >>= 1
                    sn >>= 1
        else:
            sr = hash_children(sr, sibling)
        fn >>= 1
        sn >>= 1

    return (
        sn == 0
        and hmac.compare_digest(fr, first_root)
        and hmac.compare_digest(sr, second_root)
    )


def verify_consistency_proof(proof: ConsistencyProof) -> bool:
    """Verify a ConsistencyProof dataclass."""
    return verify_consistency(
        first_size=proof.first_size,
        second_size=proof.second_size,
        first_root=proof.first_root,
        second_root=proof.second_root,
        proof_hashes=proof.proof_hashes,
    )


def render_merkle_ascii(
    engine: MerkleTreeEngine,
    tree_size: int | None = None,
    highlight_index: int | None = None,
    max_leaves: int = 32,
) -> str:
    """Render an ASCII top-down decomposition of RFC 6962 subtrees for small trees."""
    size = engine.size if tree_size is None else tree_size
    if size < 0 or size > engine.size:
        raise ProofError(f"tree_size {size} out of range [0, {engine.size}]")
    if size == 0:
        return f"<empty tree: {EMPTY_TREE_HASH.hex()[:12]}...>"
    if size > max_leaves:
        raise ProofError(f"ASCII rendering limited to <= {max_leaves} leaves (got {size})")

    audit_hashes: set[bytes] = set()
    if highlight_index is not None:
        proof = engine.inclusion_proof(highlight_index, size)
        audit_hashes = set(proof.audit_path)

    lines = [f"MerkleTree(size={size}, root={engine.root_hash(size).hex()[:12]}...)"]

    def _walk(lo: int, hi: int, prefix: str, is_last: bool, is_root: bool) -> None:
        digest = engine.subtree_hash(lo, hi)
        tag = ""
        if hi - lo == 1:
            if highlight_index == lo:
                tag = "  <-- TARGET LEAF"
            elif digest in audit_hashes:
                tag = "  <-- PROOF"
            label = f"Leaf[{lo}] {digest.hex()[:12]}...{tag}"
        else:
            if digest in audit_hashes:
                tag = "  <-- PROOF"
            label = f"Subtree[{lo}..{hi - 1}] {digest.hex()[:12]}...{tag}"

        if is_root:
            lines.append(label)
            child_prefix = ""
        else:
            connector = "`-- " if is_last else "|-- "
            lines.append(f"{prefix}{connector}{label}")
            child_prefix = prefix + ("    " if is_last else "|   ")

        length = hi - lo
        if length > 1:
            split = largest_power_of_two_lt(length)
            _walk(lo, lo + split, child_prefix, is_last=False, is_root=False)
            _walk(lo + split, hi, child_prefix, is_last=True, is_root=False)

    _walk(0, size, "", is_last=True, is_root=True)
    return "\n".join(lines)
