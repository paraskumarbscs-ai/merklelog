"""HKDF-SHA256 key derivation, Signed Tree Heads (STH), and split-view equivocation checks."""

from __future__ import annotations

import hashlib
import hmac
import struct
import time
from dataclasses import dataclass

from .errors import EquivocationError, SignatureError
from .hash_tree import ConsistencyProof, HASH_SIZE, verify_consistency_proof

STH_DOMAIN_TAG = b"MERKLELOG-STH-V1"
HKDF_INFO_PREFIX = "merklelog-sth-v1"


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    """RFC 5869 HKDF-Extract using HMAC-SHA256."""
    actual_salt = salt if salt else b"\x00" * HASH_SIZE
    return hmac.new(actual_salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int = HASH_SIZE) -> bytes:
    """RFC 5869 HKDF-Expand using HMAC-SHA256."""
    if length <= 0 or length > 255 * HASH_SIZE:
        raise ValueError(f"invalid HKDF output length: {length}")
    blocks: list[bytes] = []
    previous = b""
    counter = 1
    while sum(len(b) for b in blocks) < length:
        previous = hmac.new(prk, previous + info + bytes([counter]), hashlib.sha256).digest()
        blocks.append(previous)
        counter += 1
    return b"".join(blocks)[:length]


def derive_subkey(
    master_secret: bytes,
    key_id: str,
    purpose: str = HKDF_INFO_PREFIX,
    salt: bytes = b"",
) -> bytes:
    """Derive a domain-separated 256-bit HMAC signing key for key_id."""
    if not master_secret:
        raise ValueError("master_secret must not be empty")
    if not key_id:
        raise ValueError("key_id must not be empty")
    prk = hkdf_extract(salt, master_secret)
    info = f"{purpose}:{key_id}".encode("utf-8")
    return hkdf_expand(prk, info, HASH_SIZE)


def _encode_sth_transcript(
    log_id: str,
    tree_size: int,
    root_hash: bytes,
    timestamp_ns: int,
    key_id: str,
) -> bytes:
    if not log_id:
        raise SignatureError("log_id must not be empty")
    if not key_id:
        raise SignatureError("key_id must not be empty")
    if tree_size < 0 or timestamp_ns < 0:
        raise SignatureError("tree_size and timestamp_ns must be non-negative")
    if len(root_hash) != HASH_SIZE:
        raise SignatureError(f"root_hash must be {HASH_SIZE} bytes")

    log_bytes = log_id.encode("utf-8")
    key_bytes = key_id.encode("utf-8")
    return (
        STH_DOMAIN_TAG
        + struct.pack(">I", len(log_bytes))
        + log_bytes
        + struct.pack(">Q", tree_size)
        + root_hash
        + struct.pack(">Q", timestamp_ns)
        + struct.pack(">I", len(key_bytes))
        + key_bytes
    )


@dataclass(frozen=True, slots=True)
class SignedTreeHead:
    """Authenticated checkpoint binding a tree size and Merkle root via HMAC-SHA256."""

    log_id: str
    tree_size: int
    root_hash: bytes
    timestamp_ns: int
    key_id: str
    signature: bytes

    def transcript(self) -> bytes:
        return _encode_sth_transcript(
            log_id=self.log_id,
            tree_size=self.tree_size,
            root_hash=self.root_hash,
            timestamp_ns=self.timestamp_ns,
            key_id=self.key_id,
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "log_id": self.log_id,
            "tree_size": self.tree_size,
            "root_hash": self.root_hash.hex(),
            "timestamp_ns": self.timestamp_ns,
            "key_id": self.key_id,
            "signature": self.signature.hex(),
        }

    @classmethod
    def from_dict(cls, payload: dict[str, object]) -> "SignedTreeHead":
        return cls(
            log_id=str(payload["log_id"]),
            tree_size=int(payload["tree_size"]),  # type: ignore[arg-type]
            root_hash=bytes.fromhex(str(payload["root_hash"])),
            timestamp_ns=int(payload["timestamp_ns"]),  # type: ignore[arg-type]
            key_id=str(payload["key_id"]),
            signature=bytes.fromhex(str(payload["signature"])),
        )


class KeyRing:
    """Key manager supporting key rotation and constant-time STH signing/verification."""

    def __init__(self) -> None:
        self._keys: dict[str, bytes] = {}
        self._active_key_id: str | None = None

    @property
    def active_key_id(self) -> str | None:
        return self._active_key_id

    def key_ids(self) -> list[str]:
        return list(self._keys.keys())

    def add_key(self, key_id: str, key_bytes: bytes, make_active: bool = True) -> None:
        if not key_id:
            raise SignatureError("key_id must not be empty")
        if len(key_bytes) < 16:
            raise SignatureError("signing key must be at least 16 bytes")
        self._keys[key_id] = bytes(key_bytes)
        if make_active or self._active_key_id is None:
            self._active_key_id = key_id

    def derive_and_add(
        self,
        master_secret: bytes,
        key_id: str,
        make_active: bool = True,
        salt: bytes = b"",
    ) -> None:
        derived = derive_subkey(master_secret, key_id, salt=salt)
        self.add_key(key_id, derived, make_active=make_active)

    def set_active(self, key_id: str) -> None:
        if key_id not in self._keys:
            raise SignatureError(f"unknown key_id: {key_id}")
        self._active_key_id = key_id

    def sign_head(
        self,
        log_id: str,
        tree_size: int,
        root_hash: bytes,
        timestamp_ns: int | None = None,
        key_id: str | None = None,
    ) -> SignedTreeHead:
        target_key_id = key_id or self._active_key_id
        if target_key_id is None or target_key_id not in self._keys:
            raise SignatureError("no active signing key available")
        ts = time.time_ns() if timestamp_ns is None else timestamp_ns
        transcript = _encode_sth_transcript(log_id, tree_size, root_hash, ts, target_key_id)
        sig = hmac.new(self._keys[target_key_id], transcript, hashlib.sha256).digest()
        return SignedTreeHead(
            log_id=log_id,
            tree_size=tree_size,
            root_hash=bytes(root_hash),
            timestamp_ns=ts,
            key_id=target_key_id,
            signature=sig,
        )

    def verify_head(self, sth: SignedTreeHead) -> bool:
        key = self._keys.get(sth.key_id)
        if key is None or len(sth.signature) != HASH_SIZE:
            return False
        try:
            transcript = sth.transcript()
        except SignatureError:
            return False
        expected = hmac.new(key, transcript, hashlib.sha256).digest()
        return hmac.compare_digest(expected, sth.signature)

    def require_valid_head(self, sth: SignedTreeHead) -> None:
        if not self.verify_head(sth):
            raise SignatureError(
                f"invalid STH signature for log_id={sth.log_id!r}, size={sth.tree_size}, key_id={sth.key_id!r}"
            )


def verify_head_transition(
    older: SignedTreeHead,
    newer: SignedTreeHead,
    proof: ConsistencyProof,
    keyring: KeyRing | None = None,
) -> None:
    """Verify two Signed Tree Heads form a non-equivocating append-only progression."""
    if keyring is not None:
        keyring.require_valid_head(older)
        keyring.require_valid_head(newer)

    if older.log_id != newer.log_id:
        raise EquivocationError(
            f"log_id mismatch between tree heads: {older.log_id!r} != {newer.log_id!r}"
        )
    if newer.tree_size < older.tree_size:
        raise EquivocationError(
            f"log truncation / rollback detected: size {older.tree_size} -> {newer.tree_size}"
        )
    if newer.tree_size == older.tree_size:
        if not hmac.compare_digest(older.root_hash, newer.root_hash):
            raise EquivocationError(
                f"split-view equivocation at tree_size={older.tree_size}: "
                f"{older.root_hash.hex()} != {newer.root_hash.hex()}"
            )
    if proof.first_size != older.tree_size or proof.second_size != newer.tree_size:
        raise EquivocationError(
            f"consistency proof sizes ({proof.first_size}, {proof.second_size}) "
            f"do not match tree heads ({older.tree_size}, {newer.tree_size})"
        )
    if not hmac.compare_digest(proof.first_root, older.root_hash) or not hmac.compare_digest(
        proof.second_root, newer.root_hash
    ):
        raise EquivocationError("consistency proof root hashes do not match Signed Tree Heads")
    if not verify_consistency_proof(proof):
        raise EquivocationError(
            f"split-view / history rewrite detected between sizes {older.tree_size} and {newer.tree_size}"
        )
