"""File-outcome witness: signed, bound observation of a claimed file write."""
from __future__ import annotations

import hashlib
import json
import os
import threading
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from veritas.witness import (
    FileOutcomeWitness,
    SequenceFile,
    WitnessError,
    create_key,
    create_server,
    digest,
    load_key,
    sign,
)

KEY = b"k" * 64


def make(tmp_path, clock=None):
    root = tmp_path / "home"
    root.mkdir()
    witness = FileOutcomeWitness(witness_id="w-fixture-worker-a", machine="fixture-worker-a", roots=[str(root)], key=KEY,
                                 sequence=SequenceFile(tmp_path / "seq"),
                                 clock=clock or (lambda: 1000.0))
    return witness, root


def effect_for(path, content):
    return {"capability": "machine.file.write", "worker": "fixture-worker-a", "target": f"file://fixture-worker-a{path}",
            "path": str(path), "content_sha256": hashlib.sha256(content).hexdigest(),
            "receiptId": "wc:fixture-worker-a:1", "permit_ref": "permit:1"}


def envelope(effect, target, key=KEY, issued=1000.0, **extra):
    request = {"action_id": "att-1", "permit_ref": "att-1", "target": target, "expected_effect": effect,
               "claim_pointer": "", "issued_at": issued, **extra}
    return {"request": request, "signature": sign(key, request)}


def test_matching_file_is_observed_and_signed(tmp_path):
    witness, root = make(tmp_path)
    path = root / "a.txt"
    path.write_bytes(b"hello")
    effect = effect_for(path, b"hello")
    result = witness.observe(envelope(effect, f"file://fixture-worker-a{root}"))
    obs = result["observation"]
    assert result["matches"] is True
    assert obs["expected_digest"] == obs["observed_digest"] == digest(effect)
    unsigned = {k: v for k, v in obs.items() if k != "signature"}
    assert obs["signature"] == sign(KEY, unsigned)
    binding = result["binding"]
    assert binding["observation_signature"] == obs["signature"]
    assert binding["signature"] == sign(KEY, {k: v for k, v in binding.items() if k != "signature"})
    assert binding["target"] == f"file://fixture-worker-a{root}" and binding["permit_ref"] == "att-1"


def test_different_content_is_a_conflict_not_a_confirmation(tmp_path):
    witness, root = make(tmp_path)
    path = root / "a.txt"
    path.write_bytes(b"tampered")
    result = witness.observe(envelope(effect_for(path, b"hello"), f"file://fixture-worker-a{root}"))
    obs = result["observation"]
    assert result["matches"] is False
    assert obs["observed_digest"] != obs["expected_digest"]
    assert result["observed_content_sha256"] == hashlib.sha256(b"tampered").hexdigest()


def test_missing_file_is_observed_as_absent(tmp_path):
    witness, root = make(tmp_path)
    result = witness.observe(envelope(effect_for(root / "none.txt", b"x"), f"file://fixture-worker-a{root}"))
    assert result["matches"] is False and result["observed_content_sha256"] is None


def test_sequence_is_strictly_increasing_and_durable(tmp_path):
    witness, root = make(tmp_path)
    path = root / "a.txt"
    path.write_bytes(b"x")
    seqs = [witness.observe(envelope(effect_for(path, b"x"), f"file://fixture-worker-a{root}"))["observation"]["sequence"]
            for _ in range(3)]
    assert seqs == [1, 2, 3]
    again, _ = FileOutcomeWitness(witness_id="w-fixture-worker-a", machine="fixture-worker-a", roots=[str(root)], key=KEY,
                                  sequence=SequenceFile(tmp_path / "seq"), clock=lambda: 1000.0), None
    assert again.observe(envelope(effect_for(path, b"x"), f"file://fixture-worker-a{root}"))["observation"]["sequence"] == 4


@pytest.mark.parametrize("mutate", [
    lambda e, r: e.update(worker="fixture-worker-b"),
    lambda e, r: e.update(target="file://fixture-worker-a/elsewhere"),
    lambda e, r: e.update(path=str(r) + "/../etc/passwd"),
    lambda e, r: e.pop("content_sha256"),
])
def test_claims_not_bound_to_this_machine_and_path_are_refused(tmp_path, mutate):
    witness, root = make(tmp_path)
    effect = effect_for(root / "a.txt", b"x")
    mutate(effect, root)
    with pytest.raises(WitnessError):
        witness.observe(envelope(effect, f"file://fixture-worker-a{root}"))


def test_paths_outside_roots_or_target_are_refused(tmp_path):
    witness, root = make(tmp_path)
    outside = tmp_path / "other.txt"
    outside.write_bytes(b"x")
    with pytest.raises(WitnessError):
        witness.observe(envelope(effect_for(outside, b"x"), f"file://fixture-worker-a{tmp_path}"))
    (root / "sub").mkdir()
    with pytest.raises(WitnessError):
        witness.observe(envelope(effect_for(root / "a.txt", b"x"), f"file://fixture-worker-a{root}/sub"))


def test_symlinks_are_not_followed(tmp_path):
    witness, root = make(tmp_path)
    secret = tmp_path / "secret"
    secret.write_bytes(b"s")
    (root / "link").symlink_to(secret)
    with pytest.raises(WitnessError):
        witness.observe(envelope(effect_for(root / "link", b"s"), f"file://fixture-worker-a{root}"))
    (root / "dirlink").symlink_to(tmp_path)
    with pytest.raises(WitnessError):
        witness.observe(envelope(effect_for(root / "dirlink" / "secret", b"s"), f"file://fixture-worker-a{root}"))


def test_unsigned_wrong_key_and_stale_requests_are_forbidden(tmp_path):
    witness, root = make(tmp_path)
    effect = effect_for(root / "a.txt", b"x")
    with pytest.raises(PermissionError):
        witness.observe(envelope(effect, f"file://fixture-worker-a{root}", key=b"z" * 64))
    with pytest.raises(PermissionError):
        witness.observe(envelope(effect, f"file://fixture-worker-a{root}", issued=0.0))
    bad = envelope(effect, f"file://fixture-worker-a{root}")
    bad["request"]["action_id"] = "other"
    with pytest.raises(PermissionError):
        witness.observe(bad)


def test_key_file_is_private(tmp_path):
    path = tmp_path / "key"
    create_key(path)
    assert len(load_key(path)) == 64
    os.chmod(path, 0o640)
    with pytest.raises(WitnessError):
        load_key(path)


def test_http_service(tmp_path):
    witness, root = make(tmp_path, clock=lambda: 1000.0)
    path = root / "a.txt"
    path.write_bytes(b"hello")
    server = create_server(witness, "127.0.0.1", 0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        def post(body):
            req = Request(base + "/v1/observe", data=json.dumps(body).encode(), method="POST",
                          headers={"Content-Type": "application/json"})
            with urlopen(req, timeout=5) as response:
                return response.status, json.loads(response.read())
        status, result = post(envelope(effect_for(path, b"hello"), f"file://fixture-worker-a{root}"))
        assert status == 200 and result["matches"] is True
        with pytest.raises(HTTPError) as error:
            post(envelope(effect_for(path, b"hello"), f"file://fixture-worker-a{root}", key=b"z" * 64))
        assert error.value.code == 403
    finally:
        server.shutdown()
        server.server_close()


def test_claim_can_sit_inside_a_wrapped_effect(tmp_path):
    witness, root = make(tmp_path)
    path = root / "a.txt"
    path.write_bytes(b"hello")
    wrapped = {"permit_ref": "p", "action_ref": "a", "result": effect_for(path, b"hello")}
    request = {"action_id": "att-1", "permit_ref": "att-1", "target": f"file://fixture-worker-a{root}",
               "expected_effect": wrapped, "claim_pointer": "/result", "issued_at": 1000.0}
    result = witness.observe({"request": request, "signature": sign(KEY, request)})
    assert result["matches"] is True
    assert result["observation"]["expected_digest"] == digest(wrapped)
    request["claim_pointer"] = "/missing"
    with pytest.raises(WitnessError):
        witness.observe({"request": request, "signature": sign(KEY, request)})


def test_witness_result_verification_and_replay(tmp_path):
    from veritas.witness import verify_observation
    witness, root = make(tmp_path)
    path = root / "result.txt"
    path.write_bytes(b"ok")
    effect = effect_for(path, b"ok")
    target = f"file://fixture-worker-a{root}"
    result = witness.observe(envelope(effect, target))
    params = dict(key=KEY, action_id="att-1", permit_ref="att-1", target=target,
                  expected_effect=effect, witness_id="w-fixture-worker-a")
    assert verify_observation(result, **params)
    with pytest.raises(WitnessError, match="replayed"):
        verify_observation(result, minimum_sequence=result["observation"]["sequence"] + 1, **params)
    with pytest.raises(WitnessError, match="binding"):
        verify_observation(result, **{**params, "permit_ref": "different"})
    result["matches"] = False
    with pytest.raises(WitnessError, match="outcome"):
        verify_observation(result, **params)


def test_replay_guard_survives_restart_and_rejects_failed_outcome(tmp_path):
    from veritas.witness import WitnessReplayGuard
    witness, root = make(tmp_path)
    path = root / "result.txt"
    path.write_bytes(b"ok")
    effect = effect_for(path, b"ok")
    target = f"file://fixture-worker-a{root}"
    params = dict(key=KEY, action_id="att-1", permit_ref="att-1", target=target,
                  expected_effect=effect, witness_id="w-fixture-worker-a")
    first = witness.observe(envelope(effect, target))
    guard = WitnessReplayGuard(tmp_path / "replay.json")
    assert guard.accept(first, **params)
    with pytest.raises(WitnessError, match="replayed"):
        WitnessReplayGuard(tmp_path / "replay.json").accept(first, **params)
    path.write_bytes(b"changed")
    second = witness.observe(envelope(effect, target))
    with pytest.raises(WitnessError, match="did not confirm"):
        guard.accept(second, **params)
    path.write_bytes(b"ok")
    third = witness.observe(envelope(effect, target))
    assert WitnessReplayGuard(tmp_path / "replay.json").accept(third, **params)


def test_ed25519_fails_closed_without_requester_verifier(tmp_path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    with pytest.raises(ValueError, match="independent requester"):
        FileOutcomeWitness(witness_id="w",machine="fixture-worker-a",roots=[str(tmp_path)],
                           key=Ed25519PrivateKey.generate(),sequence=SequenceFile(tmp_path / "seq"))


def test_ed25519_separate_requester_and_public_observation_verification(tmp_path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from veritas.witness import canonical, verify_observation, WitnessReplayGuard
    witness_key = Ed25519PrivateKey.generate()
    requester = Ed25519PrivateKey.generate()
    root=tmp_path / "home";root.mkdir()
    proof=root / "effect.txt";proof.write_bytes(b"verified effect")
    witness=FileOutcomeWitness(witness_id="w-ed",machine="fixture-worker-a",roots=[str(root)],
        key=witness_key,request_public_key=requester.public_key(),
        sequence=SequenceFile(tmp_path / "seq"),clock=lambda:1000.0)
    effect=effect_for(proof,b"verified effect")
    request={"action_id":"a","permit_ref":"p","target":f"file://fixture-worker-a{root}",
        "expected_effect":effect,"claim_pointer":"","issued_at":1000.0}
    with pytest.raises(PermissionError,match="signature invalid"):
        witness.observe({"request":request,"signature":"00"*64})
    assert not (tmp_path / "seq").exists()
    result=witness.observe({"request":request,"signature":requester.sign(canonical(request)).hex()})
    params=dict(key=witness_key.public_key(),action_id="a",permit_ref="p",target=f"file://fixture-worker-a{root}",
                expected_effect=effect,witness_id="w-ed")
    assert verify_observation(result,**params)
    assert WitnessReplayGuard(tmp_path/"replay").accept(result,**params)
    with pytest.raises(WitnessError,match="replayed"):
        WitnessReplayGuard(tmp_path/"replay").accept(result,**params)
    result["observation"]["signature"]="11"*64
    with pytest.raises(WitnessError):
        verify_observation(result,**params)
