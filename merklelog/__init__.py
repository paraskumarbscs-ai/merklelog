"""Zero-dependency RFC 6962 verifiable Merkle transparency log engine."""

from .errors import (
    EquivocationError,
    MerkleLogError,
    ProofError,
    SignatureError,
    StorageCorruptionError,
    StorageError,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "EquivocationError",
    "MerkleLogError",
    "ProofError",
    "SignatureError",
    "StorageCorruptionError",
    "StorageError",
]
