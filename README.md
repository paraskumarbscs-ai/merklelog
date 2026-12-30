# merklelog

> **Zero-dependency RFC 6962 verifiable append-only Merkle transparency log, stateless proof engine, and forensic tamper auditor in pure Python 3.**

`merklelog` provides an immutable, cryptographically auditable append-only log backed by CRC32-framed binary segments (`entries.log`) and a WAL-mode SQLite Merkle index (`index.db`). Every write updates a compact $O(\log N)$ frontier, persists finalized power-of-two subtree hashes, and can emit HKDF-SHA256 / HMAC-SHA256 **Signed Tree Heads (STHs)** that allow independent auditors to detect silent history rewrites, rollbacks, and split-view equivocation attacks.

---

## Tree Topology & Audit Path Geometry

Unlike naive balanced trees that pad leaves with dummy nodes, `merklelog` follows **RFC 6962 Section 2.1**: an $N$-leaf tree splits at $k = 2^{\lfloor \log_2(N-1) \rfloor}$, the largest power of two strictly less than $N$.

```text
                    MTH(D[0..6])                       <-- Root Hash (size = 7)
                   /            \
            H(0..3)              H(4..6)
           /       \            /       \
       H(0..1)   H(2..3)    H(4..5)    L[6]
       /    \     /    \     /    \
     L[0]  L[1] L[2]  L[3] L[4]  L[5]

  Target leaf = L[5]   |   Audit path = [ L[4], L[6], H(0..3) ]
  Leaf hash   = SHA-256(0x00 || payload)
  Node hash   = SHA-256(0x01 || left_digest || right_digest)
```

* **Domain separation (`0x00` vs `0x01`)** prevents second-preimage attacks where an attacker submits a concatenated pair of 32-byte digests as a fake leaf payload.
* **Compact frontier**: only $\text{popcount}(N)$ subtree roots are needed to advance the tree on append, and any historical prefix root $0 \le M \le N$ is reconstructed from finalized power-of-two nodes in $O(\log N)$ lookups.

---

## Security Threat Model & Guarantees

| Threat Vector | Mitigation in `merklelog` | Module / Primitive |
| --- | --- | --- |
| **Second-preimage leaf forgery** | Distinct prefix tags `0x00` (leaf) and `0x01` (interior node) | `merklelog.hash_tree` |
| **Silent log entry modification** | Per-record CRC32 + leaf-hash check + Merkle root recomputation | `merklelog.storage` |
| **Log truncation or rollback** | Monotonic `tree_size` check + consistency verification against older STH | `merklelog.auth.verify_head_transition` |
| **Split-view equivocation** | RFC 6962 `ConsistencyProof` proving old root is an append-only prefix of new root | `merklelog.hash_tree.verify_consistency` |
| **Key reuse / delimiter spoofing** | RFC 5869 HKDF-SHA256 subkey derivation + length-prefixed STH transcript | `merklelog.auth.KeyRing` |
| **Partial write crash** | Write+`fsync` binary frames first, roll back/truncate if SQLite `BEGIN IMMEDIATE` fails | `PersistentMerkleLog.append_batch` |

---

## Storage Wire Format

`PersistentMerkleLog` pairs two files inside a log directory:

```text
entries.log:
  [ 16B magic: "MERKLELOG-SEGv1\n" ]
  [ uint64 BE entry_index | uint32 BE payload_len | payload bytes | uint32 BE crc32 ] * N

index.db (SQLite WAL):
  metadata(key, value)
  nodes(level, idx, digest)                       -- finalized 2^level subtree hashes
  entries(entry_index, file_offset, payload_len, leaf_hash, created_at_ns)
  checkpoints(checkpoint_id, log_id, tree_size, root_hash, timestamp_ns, key_id, signature)
```

---

## Quickstart: CLI Walkthrough

Run directly with `python -m merklelog` (or install in editable mode with `pip install -e .`):

```powershell
# 1. Initialize an append-only log directory
python -m merklelog init .\demo-log --log-id release-audit

# 2. Append entries and capture Signed Tree Heads (STHs)
$secret = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
python -m merklelog append .\demo-log "artifact:api-v1.0.0:sha256=ab12" --sign --secret-hex $secret --json > sth1.json
python -m merklelog append .\demo-log "artifact:api-v1.0.1:sha256=cd34"
python -m merklelog append .\demo-log "artifact:api-v1.0.2:sha256=ef56" --sign --secret-hex $secret --json > sth3.json

# 3. Generate and statelessly verify an inclusion proof (plus ASCII visualization)
python -m merklelog prove .\demo-log --index 1 --ascii
python -m merklelog prove .\demo-log --index 1 --out inc1.json
python -m merklelog verify-inclusion --proof inc1.json --data "artifact:api-v1.0.1:sha256=cd34"

# 4. Generate a consistency proof between sizes 1 and 3
python -m merklelog consistency .\demo-log --first 1 --second 3 --out cons_1_3.json
python -m merklelog verify-consistency --proof cons_1_3.json

# 5. Audit entire binary segment, SQLite tree nodes, and STH checkpoints
python -m merklelog audit .\demo-log --secret-hex $secret

# 6. Simulate a 1-byte tamper and watch forensic audit catch it (exit code 2)
python -m merklelog tamper .\demo-log --index 1 --mode payload
python -m merklelog audit .\demo-log --secret-hex $secret
```

---

## Python Library API

```python
from merklelog import (
    KeyRing,
    PersistentMerkleLog,
    verify_head_transition,
    verify_inclusion_proof,
)

ring = KeyRing()
ring.derive_and_add(b"my-high-entropy-master-secret", key_id="k1")

with PersistentMerkleLog.init("./my-log", log_id="ledger") as log:
    _, _, sth_1 = log.append(b"event-0", keyring=ring)
    log.append_batch([b"event-1", b"event-2", b"event-3"], keyring=ring)
    sth_4 = log.list_checkpoints()[-1]

    inc_proof = log.inclusion_proof(leaf_index=2)
    assert verify_inclusion_proof(inc_proof, log.root_hash(), leaf_data=b"event-2")

    cons_proof = log.consistency_proof(first_size=1, second_size=4)
    verify_head_transition(sth_1, sth_4, cons_proof, keyring=ring)

    report = log.audit(keyring=ring)
    assert report.ok
```

---

## Project Layout & Complexity

```text
merklelog/
├── __init__.py     # Public API exports
├── __main__.py     # `python -m merklelog` entrypoint
├── errors.py       # MerkleLogError, ProofError, StorageCorruptionError, SignatureError, EquivocationError
├── hash_tree.py    # RFC 6962 hashing, compact frontier, NodeStore, inclusion/consistency proofs, ASCII tree
├── auth.py         # RFC 5869 HKDF-SHA256, KeyRing, SignedTreeHead, verify_head_transition
├── storage.py      # CRC32 binary segment + SQLite WAL index + full forensic auditor
└── cli.py          # Subcommands: init, append, append-batch, head, prove, verify-*, audit, inspect, tamper
tests/
├── test_hash_tree.py           # Brute-force RFC 6962 oracle + exhaustive proof checks + adversarial mutations
├── test_auth_sth.py            # HKDF, key rotation, delimiter ambiguity, split-view equivocation
├── test_storage_and_tamper.py  # Crash rollback, byte/node corruption, segment truncation
└── test_cli.py                 # End-to-end CLI lifecycle and subprocess checks
```

| Operation | Time Complexity | Space / Proof Size | Notes |
| --- | --- | --- | --- |
| `append_leaf` | $O(\log N)$ amortized $O(1)$ hashes | $O(1)$ amortized stored nodes ($\le 2N - 1$ total) | Updates compact frontier + 1-2 nodes on average |
| `root_hash(M)` | $O(\log M)$ | $O(\log M)$ frontier lookups | Works for any historical prefix $0 \le M \le N$ |
| `inclusion_proof` / `verify_inclusion` | $O(\log N)$ | $\lceil \log_2 N \rceil$ digests | Stateless verification without tree access |
| `consistency_proof` / `verify_consistency` | $O(\log N)$ | $\le \lceil \log_2 N \rceil + 1$ digests | Proves append-only history preservation |
| `audit` | $O(N)$ | $O(\log N)$ streaming memory | Re-verifies CRC32, every leaf/interior node, and all STHs |

---

## Running Tests

```powershell
python -m unittest discover -s tests -t . -v
```

All 22 tests (exhaustive RFC 6962 oracle checks across sizes 0-35, HKDF/STH key rotation, split-view equivocation attacks, crash rollback, storage tamper detection, and CLI end-to-end flows) run exclusively on the Python 3 standard library.
