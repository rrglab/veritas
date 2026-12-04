from datetime import UTC, datetime, timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from veritas.service import VeritasChainError, VeritasChainService
from veritas.signed_receipt import AnchorSigner, Keyset, ReceiptSigner, VerificationKey, verify_bundle
from veritas.worm import WORMLog

T = datetime(2026, 11, 6, tzinfo=UTC)


def test_signed_worm_export_with_independently_trusted_keys():
    ledger = WORMLog()
    ledger.append("e1", {"tenant_id": "tenant-a", "status": "observed"})
    ledger.append("e2", {"tenant_id": "tenant-a", "status": "completed"})
    receipt_key, anchor_key = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    export = VeritasChainService(ledger).export_signed_worm_chain(
        tenant_id="tenant-a", receipt_signer=ReceiptSigner("issuer", "r1", receipt_key),
        anchor_signer=AnchorSigner("issuer", "a1", anchor_key), issued_at=T,
    )
    keys = Keyset("issuer", [VerificationKey("r1", receipt_key.public_key(), T-timedelta(days=1))])
    anchors = Keyset("issuer", [VerificationKey("a1", anchor_key.public_key(), T-timedelta(days=1))])
    report = verify_bundle(export, keys, anchors)
    assert report.unanchored == 0
    assert len(export["receipts"]) == 2
    assert export["receipts"][1]["body"]["worm_entry_hash"] == ledger.tail(1)[0]["hash"]


def test_cross_tenant_export_rejected():
    ledger = WORMLog()
    ledger.append("e1", {"tenant_id": "other"})
    key = Ed25519PrivateKey.generate()
    with pytest.raises(VeritasChainError, match="tenant"):
        VeritasChainService(ledger).export_signed_worm_chain(
            tenant_id="tenant-a", receipt_signer=ReceiptSigner("issuer", "r", key),
            anchor_signer=AnchorSigner("issuer", "a", key), issued_at=T,
        )


def test_export_verifier_rejects_rewritten_worm_and_wrong_tenant():
    ledger = WORMLog()
    ledger.append("e1", {"tenant_id": "tenant-a", "status": "observed"})
    key, anchor_key = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    signer, anchor_signer = ReceiptSigner("issuer", "r", key), AnchorSigner("issuer", "a", anchor_key)
    export = VeritasChainService(ledger).export_signed_worm_chain(
        tenant_id="tenant-a", receipt_signer=signer,
        anchor_signer=anchor_signer, issued_at=T,
    )
    keys = Keyset("issuer", [VerificationKey("r", key.public_key(), T-timedelta(days=1))])
    anchors = Keyset("issuer", [VerificationKey("a", anchor_key.public_key(), T-timedelta(days=1))])
    service = VeritasChainService(ledger)
    assert service.verify_signed_worm_export(export=export, tenant_id="tenant-a", receipt_keys=keys, anchor_keys=anchors)
    with pytest.raises(VeritasChainError, match="tenant"):
        service.verify_signed_worm_export(export=export, tenant_id="tenant-b", receipt_keys=keys, anchor_keys=anchors)
    ledger.append("e2", {"tenant_id": "tenant-a"})
    with pytest.raises(VeritasChainError, match="length"):
        service.verify_signed_worm_export(export=export, tenant_id="tenant-a", receipt_keys=keys, anchor_keys=anchors)


def test_cli_verifies_signed_bundle_against_worm(tmp_path):
    import json
    from veritas.cli import main

    path = tmp_path / "worm.jsonl"
    ledger = WORMLog(path)
    ledger.append("e1", {"tenant_id": "tenant-a"})
    ledger.persist()
    receipt_key, anchor_key = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    export = VeritasChainService(ledger).export_signed_worm_chain(
        tenant_id="tenant-a", receipt_signer=ReceiptSigner("issuer", "r", receipt_key),
        anchor_signer=AnchorSigner("issuer", "a", anchor_key), issued_at=T,
    )
    receipt_keys = Keyset("issuer", [VerificationKey("r", receipt_key.public_key(), T-timedelta(days=1))])
    anchor_keys = Keyset("issuer", [VerificationKey("a", anchor_key.public_key(), T-timedelta(days=1))])
    for filename, value in (("bundle.json", export), ("keys.json", receipt_keys.to_document()), ("anchors.json", anchor_keys.to_document())):
        (tmp_path / filename).write_text(json.dumps(value))
    args = [str(tmp_path / "bundle.json"), "--bundle", "--keyset", str(tmp_path / "keys.json"), "--anchor-keyset", str(tmp_path / "anchors.json"), "--worm", str(path)]
    assert main(args) == 0
    ledger.append("e2", {"tenant_id": "tenant-a"})
    ledger.persist()
    assert main(args) == 1
