"""Command-line interface for creating, proving, verifying, and auditing Merkle logs."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Sequence

from .auth import KeyRing, SignedTreeHead, verify_head_transition
from .errors import MerkleLogError
from .hash_tree import (
    ConsistencyProof,
    InclusionProof,
    render_merkle_ascii,
    verify_consistency_proof,
    verify_inclusion_proof,
)
from .storage import PersistentMerkleLog


def _resolve_keyring(args: argparse.Namespace, required: bool = False) -> KeyRing | None:
    secret_hex = getattr(args, "secret_hex", None)
    secret_file = getattr(args, "secret_file", None)
    key_id = getattr(args, "key_id", None) or "k1"

    secret_bytes: bytes | None = None
    if secret_hex:
        try:
            secret_bytes = bytes.fromhex(secret_hex.strip())
        except ValueError as exc:
            raise MerkleLogError(f"invalid --secret-hex: {exc}") from exc
    elif secret_file:
        secret_bytes = Path(secret_file).read_bytes().strip()
    elif os.environ.get("MERKLELOG_SECRET"):
        secret_bytes = os.environ["MERKLELOG_SECRET"].encode("utf-8")

    if secret_bytes is None:
        if required:
            raise MerkleLogError(
                "signing/verification key required: pass --secret-hex, --secret-file, or MERKLELOG_SECRET"
            )
        return None

    ring = KeyRing()
    ring.derive_and_add(secret_bytes, key_id=key_id)
    return ring


def _add_secret_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--secret-hex", help="Hex-encoded master secret for HKDF STH signing/verification")
    parser.add_argument("--secret-file", help="Path to file containing master secret bytes")
    parser.add_argument("--key-id", default="k1", help="Key identifier for HKDF derivation (default: k1)")


def _write_json_or_print(payload: dict[str, object], out_path: str | None) -> None:
    rendered = json.dumps(payload, indent=2)
    if out_path:
        Path(out_path).write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)


def _cmd_init(args: argparse.Namespace) -> int:
    with PersistentMerkleLog.init(args.dir, log_id=args.log_id) as log:
        info = {
            "status": "initialized",
            "directory": str(log.directory),
            "log_id": log.log_id,
            "tree_size": log.size,
            "root_hash": log.root_hash().hex(),
        }
    if args.json:
        print(json.dumps(info, indent=2))
    else:
        print(f"Initialized MerkleLog '{info['log_id']}' at {info['directory']} (size=0)")
    return 0


def _read_single_payload(args: argparse.Namespace) -> bytes:
    if args.file:
        return Path(args.file).read_bytes()
    if args.stdin:
        return sys.stdin.buffer.read()
    if args.data is not None:
        return args.data.encode("utf-8")
    raise MerkleLogError("provide entry text, --file PATH, or --stdin")


def _cmd_append(args: argparse.Namespace) -> int:
    payload = _read_single_payload(args)
    keyring = _resolve_keyring(args, required=args.sign) if (args.sign or args.secret_hex or args.secret_file) else None
    with PersistentMerkleLog.open(args.dir) as log:
        idx, leaf_hash, sth = log.append(payload, keyring=keyring)
        out: dict[str, object] = {
            "leaf_index": idx,
            "tree_size": log.size,
            "leaf_hash": leaf_hash.hex(),
            "root_hash": log.root_hash().hex(),
        }
        if sth is not None:
            out["sth"] = sth.to_dict()
    if args.json:
        print(json.dumps(out, indent=2))
    else:
        print(f"Appended entry #{out['leaf_index']} -> size={out['tree_size']} root={str(out['root_hash'])[:16]}...")
    return 0


def _cmd_append_batch(args: argparse.Namespace) -> int:
    lines = Path(args.lines_file).read_text(encoding="utf-8").splitlines()
    items = [line.encode("utf-8") for line in lines if line != ""]
    if not items:
        raise MerkleLogError("no non-empty entries found in --lines-file")
    keyring = _resolve_keyring(args, required=args.sign) if (args.sign or args.secret_hex or args.secret_file) else None
    with PersistentMerkleLog.open(args.dir) as log:
        results, sth = log.append_batch(items, keyring=keyring)
        out: dict[str, object] = {
            "appended_count": len(results),
            "first_index": results[0][0],
            "last_index": results[-1][0],
            "tree_size": log.size,
            "root_hash": log.root_hash().hex(),
        }
        if sth is not None:
            out["sth"] = sth.to_dict()
    if args.json:
        print(json.dumps(out, indent=2))
    else:
        print(
            f"Appended {out['appended_count']} entries (#{out['first_index']}..#{out['last_index']}) "
            f"-> size={out['tree_size']} root={str(out['root_hash'])[:16]}..."
        )
    return 0


def _cmd_head(args: argparse.Namespace) -> int:
    with PersistentMerkleLog.open(args.dir) as log:
        if args.sign:
            keyring = _resolve_keyring(args, required=True)
            assert keyring is not None
            sth = log.sign_and_store_checkpoint(keyring)
            _write_json_or_print(sth.to_dict(), args.out)
            return 0
        if args.checkpoints:
            payload = {"checkpoints": [cp.to_dict() for cp in log.list_checkpoints()]}
            _write_json_or_print(payload, args.out)
            return 0
        summary = {
            "log_id": log.log_id,
            "tree_size": log.size,
            "root_hash": log.root_hash().hex(),
        }
        _write_json_or_print(summary, args.out)
    return 0


def _cmd_prove(args: argparse.Namespace) -> int:
    with PersistentMerkleLog.open(args.dir) as log:
        proof = log.inclusion_proof(args.index, args.tree_size)
        root = log.root_hash(proof.tree_size)
        payload = proof.to_dict()
        payload["root_hash"] = root.hex()
        if args.ascii:
            print(render_merkle_ascii(log.engine, proof.tree_size, highlight_index=args.index))
            if not args.out:
                return 0
        _write_json_or_print(payload, args.out)
    return 0


def _cmd_verify_inclusion(args: argparse.Namespace) -> int:
    raw = json.loads(Path(args.proof).read_text(encoding="utf-8"))
    proof = InclusionProof.from_dict(raw)
    root_hex = args.root or raw.get("root_hash")
    if not root_hex:
        raise MerkleLogError("expected root hash via --root or proof JSON 'root_hash'")
    expected_root = bytes.fromhex(str(root_hex))

    leaf_data: bytes | None = None
    if args.data_file:
        leaf_data = Path(args.data_file).read_bytes()
    elif args.data is not None:
        leaf_data = args.data.encode("utf-8")

    ok = verify_inclusion_proof(proof, expected_root=expected_root, leaf_data=leaf_data)
    result = {
        "valid": ok,
        "leaf_index": proof.leaf_index,
        "tree_size": proof.tree_size,
        "root_hash": expected_root.hex(),
    }
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print("VALID inclusion proof" if ok else "INVALID inclusion proof")
    return 0 if ok else 2


def _cmd_consistency(args: argparse.Namespace) -> int:
    with PersistentMerkleLog.open(args.dir) as log:
        proof = log.consistency_proof(args.first, args.second)
        _write_json_or_print(proof.to_dict(), args.out)
    return 0


def _cmd_verify_consistency(args: argparse.Namespace) -> int:
    raw = json.loads(Path(args.proof).read_text(encoding="utf-8"))
    proof = ConsistencyProof.from_dict(raw)
    ok = verify_consistency_proof(proof)
    result = {
        "valid": ok,
        "first_size": proof.first_size,
        "second_size": proof.second_size,
    }
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print("VALID consistency proof" if ok else "INVALID consistency proof")
    return 0 if ok else 2


def _cmd_verify_heads(args: argparse.Namespace) -> int:
    older = SignedTreeHead.from_dict(json.loads(Path(args.older).read_text(encoding="utf-8")))
    newer = SignedTreeHead.from_dict(json.loads(Path(args.newer).read_text(encoding="utf-8")))
    proof = ConsistencyProof.from_dict(json.loads(Path(args.proof).read_text(encoding="utf-8")))
    keyring = _resolve_keyring(args, required=False)
    verify_head_transition(older, newer, proof, keyring=keyring)
    result = {
        "valid": True,
        "log_id": older.log_id,
        "first_size": older.tree_size,
        "second_size": newer.tree_size,
    }
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"CONSISTENT progression: size {older.tree_size} -> {newer.tree_size} (no equivocation)")
    return 0


def _cmd_audit(args: argparse.Namespace) -> int:
    keyring = _resolve_keyring(args, required=False)
    with PersistentMerkleLog.open(args.dir) as log:
        report = log.audit(keyring=keyring)
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        status = "PASS" if report.ok else "FAIL"
        print(
            f"Audit {status}: log={report.log_id} size={report.tree_size} "
            f"entries={report.verified_entries} checkpoints={report.verified_checkpoints}"
        )
        for finding in report.findings:
            print(f"  [{finding.severity}] {finding.location}: {finding.detail}")
    return 0 if report.ok else 2


def _cmd_inspect(args: argparse.Namespace) -> int:
    with PersistentMerkleLog.open(args.dir) as log:
        if args.ascii:
            print(render_merkle_ascii(log.engine, args.tree_size, highlight_index=args.index))
            return 0
        payload: dict[str, object] = {
            "log_id": log.log_id,
            "tree_size": log.size,
            "root_hash": log.root_hash().hex(),
            "checkpoints": len(log.list_checkpoints()),
        }
        if args.index is not None:
            entry = log.read_entry(args.index)
            payload["entry"] = {
                "index": entry.index,
                "file_offset": entry.file_offset,
                "length": len(entry.payload),
                "leaf_hash": entry.leaf_hash.hex(),
                "payload_utf8": entry.payload.decode("utf-8", errors="replace"),
            }
        print(json.dumps(payload, indent=2))
    return 0


def _cmd_tamper(args: argparse.Namespace) -> int:
    with PersistentMerkleLog.open(args.dir) as log:
        detail = log.simulate_tamper(args.index, mode=args.mode)
    print(f"Simulated tamper: {detail}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="merklelog",
        description="RFC 6962 verifiable append-only Merkle transparency log & forensic CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Initialize a new persistent MerkleLog directory")
    p_init.add_argument("dir", help="Target directory for entries.log and index.db")
    p_init.add_argument("--log-id", default="default-log", help="Logical log identifier")
    p_init.add_argument("--json", action="store_true", help="Output JSON")
    p_init.set_defaults(func=_cmd_init)

    p_append = sub.add_parser("append", help="Append a single entry to the log")
    p_append.add_argument("dir", help="Initialized log directory")
    p_append.add_argument("data", nargs="?", help="UTF-8 payload string")
    p_append.add_argument("--file", help="Read raw entry bytes from file")
    p_append.add_argument("--stdin", action="store_true", help="Read raw entry bytes from stdin")
    p_append.add_argument("--sign", action="store_true", help="Sign and store an STH checkpoint")
    p_append.add_argument("--json", action="store_true", help="Output JSON")
    _add_secret_args(p_append)
    p_append.set_defaults(func=_cmd_append)

    p_batch = sub.add_parser("append-batch", help="Append lines from a file atomically")
    p_batch.add_argument("dir", help="Initialized log directory")
    p_batch.add_argument("--lines-file", required=True, help="UTF-8 file with one entry per line")
    p_batch.add_argument("--sign", action="store_true", help="Sign and store an STH checkpoint")
    p_batch.add_argument("--json", action="store_true", help="Output JSON")
    _add_secret_args(p_batch)
    p_batch.set_defaults(func=_cmd_append_batch)

    p_head = sub.add_parser("head", help="Print current root, or sign/list STH checkpoints")
    p_head.add_argument("dir", help="Initialized log directory")
    p_head.add_argument("--sign", action="store_true", help="Create and persist a Signed Tree Head")
    p_head.add_argument("--checkpoints", action="store_true", help="List persisted checkpoints")
    p_head.add_argument("--out", help="Write JSON output to file")
    _add_secret_args(p_head)
    p_head.set_defaults(func=_cmd_head)

    p_prove = sub.add_parser("prove", help="Generate an RFC 6962 inclusion proof")
    p_prove.add_argument("dir", help="Initialized log directory")
    p_prove.add_argument("--index", type=int, required=True, help="Zero-based leaf index")
    p_prove.add_argument("--tree-size", type=int, help="Historical snapshot tree size")
    p_prove.add_argument("--ascii", action="store_true", help="Render ASCII tree with proof path")
    p_prove.add_argument("--out", help="Write proof JSON to file")
    p_prove.set_defaults(func=_cmd_prove)

    p_vinc = sub.add_parser("verify-inclusion", help="Statelessly verify an inclusion proof JSON")
    p_vinc.add_argument("--proof", required=True, help="Path to inclusion proof JSON file")
    p_vinc.add_argument("--root", help="Expected 32-byte root hash in hex")
    p_vinc.add_argument("--data", help="Optional raw UTF-8 entry text to bind to leaf_hash")
    p_vinc.add_argument("--data-file", help="Optional raw entry file to bind to leaf_hash")
    p_vinc.add_argument("--json", action="store_true", help="Output JSON")
    p_vinc.set_defaults(func=_cmd_verify_inclusion)

    p_cons = sub.add_parser("consistency", help="Generate an RFC 6962 consistency proof")
    p_cons.add_argument("dir", help="Initialized log directory")
    p_cons.add_argument("--first", type=int, required=True, help="Earlier tree size")
    p_cons.add_argument("--second", type=int, help="Later tree size (default: current size)")
    p_cons.add_argument("--out", help="Write consistency proof JSON to file")
    p_cons.set_defaults(func=_cmd_consistency)

    p_vcons = sub.add_parser("verify-consistency", help="Statelessly verify a consistency proof JSON")
    p_vcons.add_argument("--proof", required=True, help="Path to consistency proof JSON file")
    p_vcons.add_argument("--json", action="store_true", help="Output JSON")
    p_vcons.set_defaults(func=_cmd_verify_consistency)

    p_vheads = sub.add_parser("verify-heads", help="Verify two STHs against a consistency proof")
    p_vheads.add_argument("--older", required=True, help="Path to older STH JSON")
    p_vheads.add_argument("--newer", required=True, help="Path to newer STH JSON")
    p_vheads.add_argument("--proof", required=True, help="Path to consistency proof JSON")
    p_vheads.add_argument("--json", action="store_true", help="Output JSON")
    _add_secret_args(p_vheads)
    p_vheads.set_defaults(func=_cmd_verify_heads)

    p_audit = sub.add_parser("audit", help="Forensically audit entries.log, SQLite nodes, and STHs")
    p_audit.add_argument("dir", help="Initialized log directory")
    p_audit.add_argument("--json", action="store_true", help="Output JSON")
    _add_secret_args(p_audit)
    p_audit.set_defaults(func=_cmd_audit)

    p_inspect = sub.add_parser("inspect", help="Inspect tree summary, an entry, or ASCII tree")
    p_inspect.add_argument("dir", help="Initialized log directory")
    p_inspect.add_argument("--index", type=int, help="Entry index to read or highlight")
    p_inspect.add_argument("--tree-size", type=int, help="Snapshot size for ASCII rendering")
    p_inspect.add_argument("--ascii", action="store_true", help="Render ASCII tree")
    p_inspect.set_defaults(func=_cmd_inspect)

    p_tamper = sub.add_parser("tamper", help="Simulate byte/node corruption for forensic testing")
    p_tamper.add_argument("dir", help="Initialized log directory")
    p_tamper.add_argument("--index", type=int, required=True, help="Target entry index")
    p_tamper.add_argument("--mode", choices=["payload", "node"], default="payload")
    p_tamper.set_defaults(func=_cmd_tamper)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except MerkleLogError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
