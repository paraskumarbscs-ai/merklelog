"""Domain exceptions for merklelog."""


class MerkleLogError(Exception):
    """Base exception for all merklelog errors."""


class ProofError(MerkleLogError):
    """Raised when inclusion or consistency proof generation/verification fails."""


class StorageError(MerkleLogError):
    """Raised on invalid log storage configuration or I/O failure."""


class StorageCorruptionError(StorageError):
    """Raised when log framing, CRC32 checksums, or Merkle hashes fail integrity checks."""


class SignatureError(MerkleLogError):
    """Raised when a Signed Tree Head signature or key identifier is invalid."""


class EquivocationError(MerkleLogError):
    """Raised when two tree heads violate the append-only consistency invariant."""
