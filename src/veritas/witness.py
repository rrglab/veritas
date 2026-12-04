"""File-outcome witness: independently observe that a claimed file write happened.

A process that executed an effect cannot attest its own outcome. This witness
runs under its own identity (for example a separate OS user or root, never the
executing worker's user), holds its own key, and answers one question:

    Does the file at ``path`` on this machine now have the content digest that
    the claimed effect says was written?

It reads the file itself (no symlinks, confined to configured roots) and
returns a signed observation plus a signed binding to the requesting action:

    observation = {action_id, expected_digest, observed_digest, witness_id, sequence}
    binding     = {action_id, permit_ref, target, witness_id, sequence, observation_signature}

``expected_digest`` is SHA-256 over the canonical JSON of the claimed effect.
``observed_digest`` equals it only when the file content matches the claim;
otherwise it is the digest of what the witness actually saw. Signatures are
HMAC-SHA256 over canonical JSON with the witness key; the relying party holds
the same key to verify (symmetric: the relying party can verify but the
executing worker cannot sign, because it never holds the key).

The request names where in the claimed effect the file claim sits
(``claim_pointer``, a JSON pointer over object keys, ``""`` for the top level).
Claim fields used: ``path`` (absolute), ``content_sha256`` (hex), ``worker``
(machine name) and ``target`` (``file://<machine><path>``). The digest always
covers the whole claimed effect, so the signature binds the entire claim.
Sequence numbers are durable and strictly increasing per witness.
"""
from __future__ import annotations

import argparse
import fcntl
import hashlib
import hmac
import json
import os
import secrets
import stat
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key, load_pem_public_key
from typing import Any

MAX_BODY = 1_048_576
MAX_SKEW_SECONDS = 120
READ_CHUNK = 1 << 20


class WitnessError(ValueError):
    """A request the witness refuses to observe."""


def canonical(data: Any) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def sign(key: bytes | Ed25519PrivateKey, data: dict[str, Any]) -> str:
    if isinstance(key, Ed25519PrivateKey):
        return key.sign(canonical(data)).hex()
    return hmac.new(key, canonical(data), hashlib.sha256).hexdigest()


def digest(data: Any) -> str:
    return hashlib.sha256(canonical(data)).hexdigest()


def create_key(path: str | os.PathLike[str]) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as handle:
        handle.write(secrets.token_hex(32))
        handle.flush()
        os.fsync(handle.fileno())


def load_key(path: str | os.PathLike[str]) -> bytes | Ed25519PrivateKey:
    info = os.lstat(path)
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise WitnessError("witness key must be a regular file")
    if info.st_mode & 0o077:
        raise WitnessError("witness key must not be readable by group or others")
    raw = Path(path).read_bytes().strip()
    if b"BEGIN PRIVATE KEY" in raw or b"BEGIN ED25519 PRIVATE KEY" in raw:
        private = load_pem_private_key(raw, password=None)
        if not isinstance(private, Ed25519PrivateKey):
            raise WitnessError("witness private key must be Ed25519")
        return private
    if len(raw) < 32:
        raise WitnessError("witness key too short")
    return raw


def verify_observation(
    result: dict[str, Any], *, key: bytes | Ed25519PublicKey, action_id: str,
    permit_ref: str, target: str, expected_effect: dict[str, Any],
    witness_id: str, minimum_sequence: int = 1,
) -> bool:
    """Verify HMAC or Ed25519 witness signatures and bindings; no authority.

    Callers must independently provision the witness key and persist the last
    accepted sequence to prevent replay across process restarts.
    """
    if not isinstance(result, dict) or set(result) != {
        "observation", "binding", "observed_content_sha256", "matches"
    }:
        raise WitnessError("malformed witness result")
    obs, binding = result["observation"], result["binding"]
    if not isinstance(obs, dict) or not isinstance(binding, dict):
        raise WitnessError("malformed witness records")
    if set(obs) != {"action_id", "expected_digest", "observed_digest", "witness_id", "sequence", "signature"}:
        raise WitnessError("unexpected observation fields")
    if set(binding) != {"action_id", "permit_ref", "target", "witness_id", "sequence", "observation_signature", "signature"}:
        raise WitnessError("unexpected binding fields")
    seq = obs["sequence"]
    if type(seq) is not int or seq < minimum_sequence or seq < 1:
        raise WitnessError("invalid or replayed witness sequence")
    if (obs["action_id"], obs["witness_id"], obs["expected_digest"]) != (
        action_id, witness_id, digest(expected_effect)
    ):
        raise WitnessError("witness observation mismatch")
    if any(binding[k] != value for k, value in {
        "action_id": action_id, "permit_ref": permit_ref, "target": target,
        "witness_id": witness_id, "sequence": seq,
        "observation_signature": obs["signature"],
    }.items()):
        raise WitnessError("witness binding mismatch")
    for record in (obs, binding):
        signature = record["signature"]
        unsigned = {k: v for k, v in record.items() if k != "signature"}
        if not isinstance(signature, str):
            raise WitnessError("witness signature mismatch")
        if isinstance(key, Ed25519PublicKey):
            try:
                key.verify(bytes.fromhex(signature), canonical(unsigned))
            except (InvalidSignature, ValueError, TypeError) as exc:
                raise WitnessError("witness signature mismatch") from exc
        elif not hmac.compare_digest(signature, sign(key, unsigned)):
            raise WitnessError("witness signature mismatch")
    matches = obs["expected_digest"] == obs["observed_digest"]
    if type(result["matches"]) is not bool or result["matches"] != matches:
        raise WitnessError("witness outcome mismatch")
    return matches


class WitnessReplayGuard:
    """Durably accept each verified witness sequence at most once per witness.

    Caller supplies a private, persistent state file. Lock spans verification
    and fsync, so competing consumers cannot accept the same observation.
    """

    def __init__(self, path: str | os.PathLike[str]):
        self.path = Path(path)

    def accept(self, result: dict[str, Any], *, key: bytes | Ed25519PublicKey, action_id: str,
               permit_ref: str, target: str, expected_effect: dict[str, Any],
               witness_id: str) -> bool:
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise WitnessError("replay state is not a regular file")
            fcntl.flock(fd, fcntl.LOCK_EX)
            os.lseek(fd, 0, os.SEEK_SET)
            raw = os.read(fd, 1_048_577)
            if len(raw) > 1_048_576:
                raise WitnessError("replay state exceeds limit")
            try:
                state = json.loads(raw) if raw else {}
            except (ValueError, UnicodeDecodeError) as exc:
                raise WitnessError("invalid replay state") from exc
            if not isinstance(state, dict) or any(
                not isinstance(k, str) or type(v) is not int or v < 1
                for k, v in state.items()
            ):
                raise WitnessError("invalid replay state")
            outcome = verify_observation(
                result, key=key, action_id=action_id, permit_ref=permit_ref,
                target=target, expected_effect=expected_effect,
                witness_id=witness_id,
                minimum_sequence=state.get(witness_id, 0) + 1,
            )
            if not outcome:
                raise WitnessError("witness did not confirm claimed outcome")
            state[witness_id] = result["observation"]["sequence"]
            encoded = canonical(state)
            os.lseek(fd, 0, os.SEEK_SET)
            os.write(fd, encoded)
            os.ftruncate(fd, len(encoded))
            os.fsync(fd)
            return True
        finally:
            os.close(fd)


class SequenceFile:
    """Durable, strictly increasing counter (flock + fsync)."""

    def __init__(self, path: str | os.PathLike[str]):
        self.path = Path(path)

    def next(self) -> int:
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            raw = os.read(fd, 64).decode().strip()
            value = int(raw) + 1 if raw else 1
            os.lseek(fd, 0, os.SEEK_SET)
            os.ftruncate(fd, 0)
            os.write(fd, str(value).encode())
            os.fsync(fd)
            return value
        finally:
            os.close(fd)


def _canonical_path(value: Any) -> str:
    if not isinstance(value, str) or not value.startswith("/") or "\\" in value or "\x00" in value:
        raise WitnessError("path must be an absolute path")
    if any(part in ("", ".", "..") for part in value.split("/")[1:]):
        raise WitnessError("path must be canonical")
    return value


def _within(path: str, root: str) -> bool:
    root = root.rstrip("/") or "/"
    return path == root or path.startswith(root.rstrip("/") + "/")


def _resolve(document: dict[str, Any], pointer: Any) -> dict[str, Any]:
    if not isinstance(pointer, str) or (pointer and not pointer.startswith("/")):
        raise WitnessError("claim_pointer must be a JSON pointer")
    node: Any = document
    for token in pointer.split("/")[1:] if pointer else []:
        token = token.replace("~1", "/").replace("~0", "~")
        if not isinstance(node, dict) or token not in node:
            raise WitnessError("claim_pointer does not resolve")
        node = node[token]
    if not isinstance(node, dict):
        raise WitnessError("claim must be an object")
    return node


def file_digest(path: str) -> str | None:
    """SHA-256 of a regular file reached without following symlinks; None if absent."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NOCTTY", 0))
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise WitnessError(f"cannot observe path: {type(exc).__name__}") from exc
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise WitnessError("path is not a regular file")
        hasher = hashlib.sha256()
        while chunk := os.read(fd, READ_CHUNK):
            hasher.update(chunk)
        return hasher.hexdigest()
    finally:
        os.close(fd)


class FileOutcomeWitness:
    def __init__(self, *, witness_id: str, machine: str, roots: list[str],
                 key: bytes | Ed25519PrivateKey, sequence: SequenceFile,
                 clock=time.time, request_key: bytes | None = None,
                 request_public_key: Ed25519PublicKey | None = None):
        if not witness_id or not machine or not roots or (isinstance(key, bytes) and len(key) < 32):
            raise ValueError("witness_id, machine, roots and a key are required")
        if not isinstance(key, (bytes, Ed25519PrivateKey)):
            raise ValueError("witness signing key must be HMAC bytes or Ed25519")
        if request_key is not None and request_public_key is not None:
            raise ValueError("select exactly one request-authentication method")
        if isinstance(key, Ed25519PrivateKey) and request_key is None and request_public_key is None:
            raise ValueError("Ed25519 witness requires an independent requester verification key")
        self.witness_id = witness_id
        self.machine = machine
        self.roots = [_canonical_path(root) for root in roots]
        self.key = key
        self.request_key = request_key if request_key is not None else (key if isinstance(key, bytes) else None)
        self.request_public_key = request_public_key
        self.sequence = sequence
        self.clock = clock

    def _no_symlink_components(self, path: str) -> None:
        current = ""
        for part in path.split("/")[1:-1]:
            current += "/" + part
            try:
                if stat.S_ISLNK(os.lstat(current).st_mode):
                    raise WitnessError("path traverses a symlink")
            except FileNotFoundError:
                return

    def observe(self, envelope: Any) -> dict[str, Any]:
        if not isinstance(envelope, dict) or set(envelope) != {"request", "signature"}:
            raise WitnessError("envelope must contain request and signature")
        request, signature = envelope["request"], envelope["signature"]
        if not isinstance(request, dict) or not isinstance(signature, str):
            raise WitnessError("malformed envelope")
        if self.request_public_key is not None:
            try:
                self.request_public_key.verify(bytes.fromhex(signature), canonical(request))
            except (InvalidSignature, ValueError, TypeError) as exc:
                raise PermissionError("request signature invalid") from exc
        elif self.request_key is not None:
            if not hmac.compare_digest(signature, hmac.new(self.request_key, canonical(request), hashlib.sha256).hexdigest()):
                raise PermissionError("request signature invalid")
        else:
            raise PermissionError("request authentication unavailable")
        if set(request) != {"action_id", "permit_ref", "target", "expected_effect", "claim_pointer", "issued_at"}:
            raise WitnessError("request fields")
        issued = request["issued_at"]
        if not isinstance(issued, (int, float)) or abs(self.clock() - issued) > MAX_SKEW_SECONDS:
            raise PermissionError("request is stale")
        action_id, permit_ref, target = request["action_id"], request["permit_ref"], request["target"]
        effect = request["expected_effect"]
        if not all(isinstance(v, str) and v for v in (action_id, permit_ref, target)) or not isinstance(effect, dict):
            raise WitnessError("action_id, permit_ref, target and expected_effect are required")
        claim = _resolve(effect, request["claim_pointer"])
        scheme, _, rest = target.partition("://")
        machine, _, root = rest.partition("/")
        if scheme != "file" or machine != self.machine:
            raise WitnessError("target is not a file target on this machine")
        root = _canonical_path("/" + root)
        path = _canonical_path(claim.get("path"))
        expected_sha = claim.get("content_sha256")
        if not isinstance(expected_sha, str) or len(expected_sha) != 64:
            raise WitnessError("claimed effect has no content_sha256")
        if claim.get("worker") != self.machine or claim.get("target") != f"file://{self.machine}{path}":
            raise WitnessError("claimed effect is not bound to this machine and path")
        if not _within(path, root) or not any(_within(path, r) for r in self.roots):
            raise WitnessError("path outside witnessed roots")
        self._no_symlink_components(path)
        actual = file_digest(path)
        observed = effect if actual == expected_sha else {"path": path, "content_sha256": actual}
        sequence = self.sequence.next()
        unsigned = {"action_id": action_id, "expected_digest": digest(effect),
                    "observed_digest": digest(observed), "witness_id": self.witness_id,
                    "sequence": sequence}
        observation_signature = sign(self.key, unsigned)
        binding = {"action_id": action_id, "permit_ref": permit_ref, "target": target,
                   "witness_id": self.witness_id, "sequence": sequence,
                   "observation_signature": observation_signature}
        binding["signature"] = sign(self.key, binding)
        return {"observation": {**unsigned, "signature": observation_signature}, "binding": binding,
                "observed_content_sha256": actual, "matches": actual == expected_sha}


def create_server(witness: FileOutcomeWitness, host: str, port: int) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def _send(self, status: int, payload: dict[str, Any]) -> None:
            data = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.path == "/v1/health":
                return self._send(200, {"witness_id": witness.witness_id, "machine": witness.machine})
            self._send(404, {"error": "not_found"})

        def do_POST(self):
            if self.path != "/v1/observe":
                return self._send(404, {"error": "not_found"})
            length = int(self.headers.get("Content-Length") or 0)
            if not 0 < length <= MAX_BODY:
                return self._send(400, {"error": "bad_body"})
            try:
                result = witness.observe(json.loads(self.rfile.read(length)))
            except PermissionError:
                return self._send(403, {"error": "forbidden"})
            except (WitnessError, ValueError) as exc:
                return self._send(422, {"error": str(exc)})
            self._send(200, result)

    return ThreadingHTTPServer((host, port), Handler)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="veritas-witness")
    sub = parser.add_subparsers(dest="command", required=True)
    keygen = sub.add_parser("keygen")
    keygen.add_argument("--out", required=True)
    serve = sub.add_parser("serve")
    serve.add_argument("--witness-id", required=True)
    serve.add_argument("--machine", required=True)
    serve.add_argument("--root", action="append", required=True)
    serve.add_argument("--key", required=True)
    serve.add_argument("--request-public-key", help="independent requester Ed25519 PEM public key")
    serve.add_argument("--sequence-file", required=True)
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8793)
    args = parser.parse_args(argv)
    if args.command == "keygen":
        create_key(args.out)
        return 0
    requester = None
    if args.request_public_key:
        key_path = Path(args.request_public_key)
        if key_path.is_symlink() or not key_path.is_file():
            raise WitnessError("request verification key must be a regular file")
        requester = load_pem_public_key(key_path.read_bytes())
        if not isinstance(requester, Ed25519PublicKey):
            raise WitnessError("request verification key must be Ed25519")
    witness = FileOutcomeWitness(witness_id=args.witness_id, machine=args.machine, roots=args.root,
                                 key=load_key(args.key), sequence=SequenceFile(args.sequence_file),
                                 request_public_key=requester)
    server = create_server(witness, args.host, args.port)
    print(json.dumps({"listening": f"http://{args.host}:{args.port}", "witness_id": args.witness_id}), flush=True)
    try:
        server.serve_forever()
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
