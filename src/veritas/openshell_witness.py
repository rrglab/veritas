"""Independent, fixed-target OpenShell sandbox readback witness.

Read-only bridge for a separately hosted Veritas witness. The SSH identity
MUST be restricted on the OpenShell host using authorized_keys `restrict` and
a forced, fixed sha256sum command. A broker or agent may NOT choose the host,
sandbox, path or command. Observation is evidence, NEVER execution authority.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import stat
import subprocess
import sys
import time
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from veritas.witness import SequenceFile, canonical, load_key

MAX_BODY = 16384
MAX_SKEW = 120
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_SCHEMA = 'veritas.openshell-readback.v1'


class ReadbackError(ValueError):
    pass


class ReadbackUnavailable(RuntimeError):
    pass


def _load_public(path: str) -> Ed25519PublicKey:
    target = Path(path)
    if target.is_symlink() or not target.is_file():
        raise ReadbackError('requester verifier must be a regular file')
    candidate = load_pem_public_key(target.read_bytes())
    if not isinstance(candidate, Ed25519PublicKey):
        raise ReadbackError('requester verifier must be Ed25519')
    return candidate


class OpenShellReadbackWitness:
    """Sign an observed SHA-256 from a fixed read-only OpenShell query."""

    def __init__(self, *, witness_id: str, expected_target: str, proof_path: str,
                 ssh_user_host: str, ssh_private_key: str, signing_key: Ed25519PrivateKey,
                 requester_public_key: Ed25519PublicKey, sequence_file: str,
                 runner: Callable[..., Any] = subprocess.run, clock=time.time):
        if not all((witness_id, expected_target, proof_path, ssh_user_host, ssh_private_key)):
            raise ValueError('observer configuration is incomplete')
        if not isinstance(signing_key, Ed25519PrivateKey) or not isinstance(requester_public_key, Ed25519PublicKey):
            raise ValueError('separate Ed25519 witness and requester keys required')
        if not proof_path.startswith('/sandbox/') or not re.fullmatch(r'/[A-Za-z0-9._/-]+', proof_path):
            raise ValueError('proof path must be fixed, absolute and shell-safe')
        if '..' in proof_path.split('/') or '//' in proof_path:
            raise ValueError('proof path must be canonical')
        if not re.fullmatch(r'[A-Za-z0-9_.-]+@[A-Za-z0-9_.:-]+', ssh_user_host):
            raise ValueError('SSH host must be operator-pinned')
        if not expected_target.startswith('openshell://'):
            raise ValueError('OpenShell target must be operator-pinned')
        key_path = Path(ssh_private_key)
        if not key_path.is_absolute() or key_path.is_symlink() or not key_path.is_file():
            raise ValueError('SSH key must be a real operator-owned file')
        meta = key_path.stat()
        if not stat.S_ISREG(meta.st_mode) or meta.st_mode & 0o077 or meta.st_uid != os.geteuid():
            raise PermissionError('SSH key must be private to witness identity')
        self.witness_id = witness_id
        self.expected_target = expected_target
        self.proof_path = proof_path
        self.ssh_user_host = ssh_user_host
        self.ssh_private_key = str(key_path)
        self.signing_key = signing_key
        self.requester_public_key = requester_public_key
        self.sequence = SequenceFile(sequence_file)
        self._runner = runner
        self._clock = clock

    def observe(self, envelope: Any) -> dict[str, Any]:
        if not isinstance(envelope, dict) or set(envelope) != {'request', 'signature'}:
            raise ReadbackError('request envelope fields invalid')
        request, signature = envelope['request'], envelope['signature']
        if not isinstance(request, dict) or set(request) != {'action_ref', 'permit_ref', 'target', 'expected_sha256', 'issued_at'}:
            raise ReadbackError('signed request fields invalid')
        if not isinstance(signature, str):
            raise ReadbackError('request signature missing')
        try:
            self.requester_public_key.verify(bytes.fromhex(signature), canonical(request))
        except (InvalidSignature, ValueError, TypeError) as exc:
            raise PermissionError('signed observer request invalid') from exc
        if not isinstance(request['action_ref'], str) or not request['action_ref'] or not isinstance(request['permit_ref'], str) or not request['permit_ref']:
            raise ReadbackError('action/permit binding required')
        if request['target'] != self.expected_target:
            raise PermissionError('unapproved OpenShell target')
        if not isinstance(request['expected_sha256'], str) or not _HEX64.fullmatch(request['expected_sha256']):
            raise ReadbackError('expected SHA-256 must be lowercase hexadecimal')
        issued = request['issued_at']
        if type(issued) not in (int, float) or abs(self._clock() - issued) > MAX_SKEW:
            raise PermissionError('observer request expired')
        # Local command and remote executable are not derived from request.
        cmd = ['/usr/bin/ssh', '-i', self.ssh_private_key,
               '-o', 'IdentitiesOnly=yes', '-o', 'BatchMode=yes',
               '-o', 'StrictHostKeyChecking=yes', '-o', 'ConnectTimeout=5',
               self.ssh_user_host, 'veritas-openshell-readback']
        try:
            completed = self._runner(cmd, capture_output=True, text=True, timeout=20, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ReadbackUnavailable('read-only remote query unavailable') from exc
        if completed.returncode != 0:
            raise ReadbackUnavailable('OpenShell observer query failed')
        expected_line = rf'([0-9a-f]{{64}})  {re.escape(self.proof_path)}\n?'
        observed = re.fullmatch(expected_line, completed.stdout)
        if not observed:
            raise ReadbackUnavailable('unexpected sandbox readback format')
        sha = observed.group(1)
        unsigned = {
            'schema': _SCHEMA, 'witness_id': self.witness_id,
            'action_ref': request['action_ref'], 'permit_ref': request['permit_ref'],
            'target': self.expected_target, 'proof_path': self.proof_path,
            'expected_sha256': request['expected_sha256'], 'observed_sha256': sha,
            'matches': sha == request['expected_sha256'],
            'observed_at': datetime.now(UTC).isoformat(),
            'sequence': self.sequence.next(), 'authority_granted': False,
        }
        return {**unsigned, 'signature': self.signing_key.sign(canonical(unsigned)).hex()}


def verify_observation(observation: dict[str, Any], *, public_key: Ed25519PublicKey,
                       action_ref: str, permit_ref: str, target: str,
                       expected_sha256: str, witness_id: str,
                       minimum_sequence: int = 1) -> bool:
    if not isinstance(observation, dict) or set(observation) != {
        'schema', 'witness_id', 'action_ref', 'permit_ref', 'target', 'proof_path',
        'expected_sha256', 'observed_sha256', 'matches', 'observed_at',
        'sequence', 'authority_granted', 'signature',
    }:
        raise ReadbackError('witness evidence fields invalid')
    if (observation['schema'] != _SCHEMA or observation['witness_id'] != witness_id
            or observation['action_ref'] != action_ref
            or observation['permit_ref'] != permit_ref or observation['target'] != target
            or observation['expected_sha256'] != expected_sha256
            or observation['authority_granted'] is not False
            or type(observation['sequence']) is not int or observation['sequence'] < minimum_sequence):
        raise ReadbackError('witness evidence binding invalid')
    signature = observation['signature']
    if not isinstance(signature, str):
        raise ReadbackError('witness signature invalid')
    try:
        public_key.verify(bytes.fromhex(signature), canonical({k: v for k, v in observation.items() if k != 'signature'}))
    except (InvalidSignature, ValueError, TypeError) as exc:
        raise ReadbackError('witness signature invalid') from exc
    if not isinstance(observation['observed_sha256'], str) or not _HEX64.fullmatch(observation['observed_sha256']):
        raise ReadbackError('witness SHA-256 format invalid')
    if type(observation['matches']) is not bool or observation['matches'] != (observation['observed_sha256'] == expected_sha256):
        raise ReadbackError('witness result mismatch')
    return observation['matches']


def create_server(observer: OpenShellReadbackWitness, host: str, port: int) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def reply(self, code, payload):
            data = json.dumps(payload).encode()
            self.send_response(code)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.path == '/v1/health':
                self.reply(200, {'witness_id': observer.witness_id, 'mode': 'read-only-openshell'})
            else:
                self.reply(404, {'error': 'not_found'})

        def do_POST(self):
            if self.path != '/v1/observe-openshell':
                return self.reply(404, {'error': 'not_found'})
            try:
                size = int(self.headers.get('Content-Length') or 0)
            except ValueError:
                return self.reply(400, {'error': 'bad_body'})
            if not 0 < size <= MAX_BODY:
                return self.reply(400, {'error': 'bad_body'})
            try:
                result = observer.observe(json.loads(self.rfile.read(size)))
            except PermissionError:
                return self.reply(403, {'error': 'forbidden'})
            except (ReadbackError, ValueError, TypeError):
                return self.reply(422, {'error': 'invalid_request'})
            except ReadbackUnavailable:
                return self.reply(503, {'error': 'unavailable'})
            self.reply(200, result)

    return ThreadingHTTPServer((host, port), Handler)


def main(argv=None):
    parser = argparse.ArgumentParser(description='Veritas fixed OpenShell readback witness')
    parser.add_argument('operation', choices=['serve'])
    parser.add_argument('--witness-id', required=True)
    parser.add_argument('--target', required=True)
    parser.add_argument('--proof-path', required=True)
    parser.add_argument('--ssh-user-host', required=True)
    parser.add_argument('--ssh-key', required=True)
    parser.add_argument('--request-public-key', required=True)
    parser.add_argument('--witness-key', required=True)
    parser.add_argument('--sequence-file', required=True)
    parser.add_argument('--host', default='127.0.0.1')
    parser.add_argument('--port', type=int, default=8795)
    opts = parser.parse_args(argv)
    signing_key = load_key(opts.witness_key)
    if not isinstance(signing_key, Ed25519PrivateKey):
        parser.error('witness key must be Ed25519 PEM')
    observer = OpenShellReadbackWitness(
        witness_id=opts.witness_id, expected_target=opts.target, proof_path=opts.proof_path,
        ssh_user_host=opts.ssh_user_host, ssh_private_key=opts.ssh_key,
        signing_key=signing_key, requester_public_key=_load_public(opts.request_public_key),
        sequence_file=opts.sequence_file,
    )
    server = create_server(observer, opts.host, opts.port)
    print(json.dumps({'listening': f'http://{opts.host}:{opts.port}', 'witness_id': opts.witness_id}), flush=True)
    try:
        server.serve_forever()
    finally:
        server.server_close()
    return 0


if __name__ == '__main__':
    sys.exit(main())
