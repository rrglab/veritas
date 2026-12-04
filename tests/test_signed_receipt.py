from __future__ import annotations

import copy
import json
from datetime import UTC, datetime, timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from veritas.cli import main
from veritas.signed_receipt import (
    GENESIS,
    AnchorSigner,
    Keyset,
    ReceiptSigner,
    SignedReceiptError,
    VerificationKey,
    build_bundle,
    receipt_digest,
    verify_bundle,
    verify_chain,
    verify_receipt,
)

T0 = datetime(2026, 10, 15, 12, 0, tzinfo=UTC)
ISSUER = "example-issuer"


def _key(key_id, private, not_before=T0 - timedelta(days=1), not_after=None):
    return VerificationKey(key_id, private.public_key(), not_before, not_after)


@pytest.fixture
def keys():
    return Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()


def _chain(signer, count, tenant="tenant-a", start=T0):
    receipts = []
    previous = GENESIS
    kinds = ["decision", "permit", "attempt", "effect", "outcome"]
    for index in range(count):
        receipt = signer.issue(
            tenant_id=tenant,
            receipt_id=f"r-{index + 1}",
            sequence=index + 1,
            kind=kinds[index % 5],
            body={"action": "github.merge", "step": index},
            previous_receipt_digest=previous,
            issued_at=start + timedelta(minutes=index),
        )
        receipts.append(receipt)
        previous = receipt_digest(receipt)
    return receipts


def _setup(keys, count=5):
    receipt_key, anchor_key = keys
    keyset = Keyset(ISSUER, [_key("k1", receipt_key)])
    anchor_keyset = Keyset(ISSUER, [_key("a1", anchor_key)])
    receipts = _chain(ReceiptSigner(ISSUER, "k1", receipt_key), count)
    anchor = AnchorSigner(ISSUER, "a1", anchor_key).anchor(
        tenant_id="tenant-a",
        sequence=count,
        head_digest=receipt_digest(receipts[-1]),
        anchored_at=T0 + timedelta(hours=1),
    )
    return keyset, anchor_keyset, receipts, anchor


def test_receipt_verifies_and_never_grants_authority(keys):
    keyset, _, receipts, _ = _setup(keys, 1)
    assert verify_receipt(receipts[0], keyset) == receipt_digest(receipts[0])
    assert receipts[0]["authority_granted"] is False


@pytest.mark.parametrize(
    ("path", "value"),
    [
        (("body", "action"), "github.delete_repo"),
        (("tenant_id",), "tenant-b"),
        (("kind",), "outcome"),
        (("issued_at",), "2026-10-15T13:00:00Z"),
        (("authority_granted",), True),
        (("body_digest",), "sha256:" + "1" * 64),
    ],
)
def test_any_field_change_is_detected(keys, path, value):
    keyset, _, receipts, _ = _setup(keys, 1)
    tampered = copy.deepcopy(receipts[0])
    target = tampered
    for name in path[:-1]:
        target = target[name]
    target[path[-1]] = value
    with pytest.raises(SignedReceiptError):
        verify_receipt(tampered, keyset)


def test_extra_or_missing_field_is_refused(keys):
    keyset, _, receipts, _ = _setup(keys, 1)
    extra = {**receipts[0], "note": "x"}
    missing = {k: v for k, v in receipts[0].items() if k != "body_digest"}
    for broken in (extra, missing):
        with pytest.raises(SignedReceiptError):
            verify_receipt(broken, keyset)


def test_signature_from_unlisted_key_is_refused(keys):
    keyset, _, _, _ = _setup(keys, 1)
    forged = _chain(ReceiptSigner(ISSUER, "k1", Ed25519PrivateKey.generate()), 1)
    with pytest.raises(SignedReceiptError, match="does not verify"):
        verify_receipt(forged[0], keyset)
    unknown = _chain(ReceiptSigner(ISSUER, "k9", keys[0]), 1)
    with pytest.raises(SignedReceiptError, match="unknown key_id"):
        verify_receipt(unknown[0], keyset)


def test_rotation_keeps_old_receipts_valid_and_bounds_the_retired_key(keys):
    old, new = keys
    rotated_at = T0 + timedelta(minutes=2, seconds=30)
    keyset = Keyset(
        ISSUER,
        [_key("k1", old, not_after=rotated_at), _key("k2", new, not_before=rotated_at)],
    )
    before = _chain(ReceiptSigner(ISSUER, "k1", old), 3)
    after = ReceiptSigner(ISSUER, "k2", new).issue(
        tenant_id="tenant-a",
        receipt_id="r-4",
        sequence=4,
        kind="effect",
        body={},
        previous_receipt_digest=receipt_digest(before[-1]),
        issued_at=T0 + timedelta(minutes=3),
    )
    assert len(verify_chain([*before, after], keyset)) == 4
    late = ReceiptSigner(ISSUER, "k1", old).issue(
        tenant_id="tenant-a",
        receipt_id="r-4",
        sequence=4,
        kind="effect",
        body={},
        previous_receipt_digest=receipt_digest(before[-1]),
        issued_at=T0 + timedelta(minutes=3),
    )
    with pytest.raises(SignedReceiptError, match="not valid"):
        verify_chain([*before, late], keyset)


def test_keyset_document_round_trip(keys):
    keyset, _, receipts, _ = _setup(keys, 2)
    restored = Keyset.from_document(json.loads(json.dumps(keyset.to_document())))
    assert len(verify_chain(receipts, restored)) == 2


@pytest.mark.parametrize("operation", ["remove", "reorder", "insert", "duplicate"])
def test_chain_breaks_are_detected(keys, operation):
    keyset, _, receipts, _ = _setup(keys, 4)
    if operation == "remove":
        broken = [receipts[0], receipts[2], receipts[3]]
    elif operation == "reorder":
        broken = [receipts[0], receipts[2], receipts[1], receipts[3]]
    elif operation == "insert":
        signer = ReceiptSigner(ISSUER, "k1", keys[0])
        extra = signer.issue(
            tenant_id="tenant-a",
            receipt_id="r-x",
            sequence=2,
            kind="permit",
            body={},
            previous_receipt_digest=receipt_digest(receipts[0]),
            issued_at=T0,
        )
        broken = [receipts[0], extra, *receipts[1:]]
    else:
        broken = [*receipts, receipts[-1]]
    with pytest.raises(SignedReceiptError):
        verify_chain(broken, keyset)


def test_chain_cannot_mix_tenants(keys):
    keyset, _, receipts, _ = _setup(keys, 2)
    signer = ReceiptSigner(ISSUER, "k1", keys[0])
    other = signer.issue(
        tenant_id="tenant-b",
        receipt_id="r-3",
        sequence=3,
        kind="attempt",
        body={},
        previous_receipt_digest=receipt_digest(receipts[-1]),
        issued_at=T0,
    )
    with pytest.raises(SignedReceiptError, match="mixes tenants"):
        verify_chain([*receipts, other], keyset)


def test_bundle_verifies_with_external_trust(keys):
    keyset, anchor_keyset, receipts, anchor = _setup(keys)
    bundle = build_bundle(
        receipts, [anchor], keyset=keyset, anchor_keyset=anchor_keyset
    )
    report = verify_bundle(json.loads(json.dumps(bundle)), keyset, anchor_keyset)
    assert (report.receipts, report.anchored_sequence, report.unanchored) == (5, 5, 0)


def test_rewritten_chain_with_valid_signatures_fails_against_the_anchor(keys):
    """Someone holding the signing key rewrites history; the published anchor catches it."""
    keyset, anchor_keyset, _, anchor = _setup(keys)
    rewritten = _chain(
        ReceiptSigner(ISSUER, "k1", keys[0]), 5, start=T0 + timedelta(seconds=1)
    )
    verify_chain(rewritten, keyset)
    with pytest.raises(SignedReceiptError, match="anchored head"):
        verify_bundle(build_bundle(rewritten, [anchor]), keyset, anchor_keyset)


def test_truncated_bundle_fails_against_the_anchor(keys):
    keyset, anchor_keyset, receipts, anchor = _setup(keys)
    with pytest.raises(SignedReceiptError, match="beyond the exported chain"):
        verify_bundle(build_bundle(receipts[:3], [anchor]), keyset, anchor_keyset)


def test_keys_inside_the_bundle_are_not_trusted(keys):
    keyset, anchor_keyset, _, _ = _setup(keys)
    attacker = Ed25519PrivateKey.generate()
    fake_keyset = Keyset(ISSUER, [_key("k1", attacker)])
    fake_receipts = _chain(ReceiptSigner(ISSUER, "k1", attacker), 2)
    bundle = build_bundle(
        fake_receipts, [], keyset=fake_keyset, anchor_keyset=fake_keyset
    )
    with pytest.raises(SignedReceiptError):
        verify_bundle(bundle, keyset, anchor_keyset, require_anchor=False)


def test_unanchored_tail_is_reported_and_missing_anchor_refused(keys):
    keyset, anchor_keyset, receipts, _ = _setup(keys)
    early = AnchorSigner(ISSUER, "a1", keys[1]).anchor(
        tenant_id="tenant-a",
        sequence=3,
        head_digest=receipt_digest(receipts[2]),
        anchored_at=T0,
    )
    report = verify_bundle(build_bundle(receipts, [early]), keyset, anchor_keyset)
    assert (report.anchored_sequence, report.unanchored) == (3, 2)
    with pytest.raises(SignedReceiptError, match="no anchor"):
        verify_bundle(build_bundle(receipts, []), keyset, anchor_keyset)


def test_anchor_signed_by_receipt_key_is_refused(keys):
    keyset, anchor_keyset, receipts, _ = _setup(keys)
    wrong = AnchorSigner(ISSUER, "a1", keys[0]).anchor(
        tenant_id="tenant-a",
        sequence=5,
        head_digest=receipt_digest(receipts[-1]),
        anchored_at=T0,
    )
    with pytest.raises(SignedReceiptError, match="does not verify"):
        verify_bundle(build_bundle(receipts, [wrong]), keyset, anchor_keyset)


def test_cli_verifies_bundle_and_reports_tampering(keys, tmp_path, capsys):
    keyset, anchor_keyset, receipts, anchor = _setup(keys)
    bundle_path = tmp_path / "bundle.json"
    keyset_path = tmp_path / "keyset.json"
    anchor_path = tmp_path / "anchor-keyset.json"
    bundle_path.write_text(json.dumps(build_bundle(receipts, [anchor])))
    keyset_path.write_text(json.dumps(keyset.to_document()))
    anchor_path.write_text(json.dumps(anchor_keyset.to_document()))
    argv = [
        str(bundle_path),
        "--bundle",
        "--keyset",
        str(keyset_path),
        "--anchor-keyset",
        str(anchor_path),
    ]
    assert main(argv) == 0
    assert "VERITAS OK" in capsys.readouterr().out

    tampered = build_bundle(receipts, [anchor])
    tampered["receipts"][1]["body"]["action"] = "github.force_push"
    bundle_path.write_text(json.dumps(tampered))
    assert main(argv) == 1
    assert "VERITAS FAILED" in capsys.readouterr().err

    assert main([str(bundle_path), "--bundle"]) == 2
