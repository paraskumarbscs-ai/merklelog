"""Zero-dependency RFC 6962 verifiable Merkle transparency log engine."""

from .auth import (
    KeyRing,
    SignedTreeHead,
    derive_subkey,
    hkdf_expand,
    hkdf_extract,
    verify_head_transition,
)
from .errors import (
    EquivocationError,
    MerkleLogError,
    ProofError,
    SignatureError,
    StorageCorruptionError,
    StorageError,
)
from .hash_tree import (
    EMPTY_TREE_HASH,
    ConsistencyProof,
    InclusionProof,
    InMemoryNodeStore,
    MerkleTreeEngine,
    NodeStore,
    frontier_coordinates,
    hash_children,
    hash_leaf,
    largest_power_of_two_lt,
    render_merkle_ascii,
    verify_consistency,
    verify_consistency_proof,
    verify_inclusion,
    verify_inclusion_proof,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "EMPTY_TREE_HASH",
    "ConsistencyProof",
    "EquivocationError",
    "InclusionProof",
    "InMemoryNodeStore",
    "KeyRing",
    "MerkleLogError",
    "MerkleTreeEngine",
    "NodeStore",
    "ProofError",
    "SignatureError",
    "SignedTreeHead",
    "StorageCorruptionError",
    "StorageError",
    "derive_subkey",
    "frontier_coordinates",
    "hash_children",
    "hash_leaf",
    "hkdf_expand",
    "hkdf_extract",
    "largest_power_of_two_lt",
    "render_merkle_ascii",
    "verify_consistency",
    "verify_consistency_proof",
    "verify_head_transition",
    "verify_inclusion",
    "verify_inclusion_proof",
]
