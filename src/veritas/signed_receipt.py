"""Signed receipts, anchors and offline-verifiable bundles.

A signed receipt is one JSON object per governed step (decision, permit,
attempt, effect, outcome) in a tenant's chain:

- the body is canonicalised with RFC 8785 and bound by ``body_digest``;
- ``previous_receipt_digest`` links it to the tenant's previous receipt and
  ``sequence`` numbers the chain from 1, so a removed, reordered or inserted
  receipt breaks the chain;
- the issuer signs the RFC 8785 form of everything except ``signature`` with
  Ed25519 under a ``key_id`` taken from a published keyset.

An anchor is the issuer's Ed25519 signature, under a separate anchor key,
over a tenant's chain head (sequence and receipt digest) at a moment. It is
meant to be published outside the issuer's store, so a rewrite of the store after
publication is detected even by someone holding every signing key.

A bundle carries receipts and anchors. ``verify_bundle`` never trusts keys
found inside the bundle: the caller passes the receipt keyset and the anchor
keyset it obtained independently (pinned, or from the published location).

Veritas boundary: a receipt records what happened. ``authority_granted`` is
always ``False``; a receipt never grants clearance or execution authority.
"""

from __future__ import annotations

import base64
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Final

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from veritas.digest import CANONICALIZATION_ALGORITHM, canonical_digest, stable_json

RECEIPT_SCHEMA: Final = "veritas.signed-receipt.v1"
ANCHOR_SCHEMA: Final = "veritas.anchor.v1"
KEYSET_SCHEMA: Final = "veritas.keyset.v1"
BUNDLE_SCHEMA: Final = "veritas.bundle.v1"
ALGORITHM: Final = "Ed25519"
KINDS: Final = frozenset({"decision", "permit", "attempt", "effect", "outcome"})
GENESIS: Final = "sha256:" + "0" * 64

_RECEIPT_FIELDS: Final = frozenset(
    {
        "schema",
        "canonicalization",
        "issuer",
        "tenant_id",
        "receipt_id",
        "sequence",
        "kind",
        "issued_at",
        "body",
        "body_digest",
        "previous_receipt_digest",
        "authority_granted",
        "signature",
    }
)
_ANCHOR_FIELDS: Final = frozenset(
    {
        "schema",
        "issuer",
        "tenant_id",
        "sequence",
        "head_digest",
        "anchored_at",
        "signature",
    }
)


class SignedReceiptError(ValueError):
    """A receipt, anchor, keyset or bundle failed verification."""


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def format_time(moment: datetime) -> str:
    if moment.tzinfo is None:
        raise SignedReceiptError("timestamps must be timezone-aware")
    return moment.astimezone(UTC).isoformat().replace("+00:00", "Z")


def parse_time(value: Any, name: str) -> datetime:
    if not isinstance(value, str):
        raise SignedReceiptError(f"{name} must be an RFC 3339 string")
    try:
        moment = datetime.fromisoformat(value)
    except ValueError as exc:
        raise SignedReceiptError(f"{name} is not a timestamp") from exc
    if moment.tzinfo is None:
        raise SignedReceiptError(f"{name} has no time zone")
    return moment


def public_key_text(key: Ed25519PrivateKey | Ed25519PublicKey) -> str:
    public = key.public_key() if isinstance(key, Ed25519PrivateKey) else key
    return _b64(public.public_bytes(Encoding.Raw, PublicFormat.Raw))


@dataclass(frozen=True)
class VerificationKey:
    """A published public key and the window in which it may sign.

    ``not_after`` closes the window for new signatures; receipts signed
    inside the window keep verifying after it, which is what rotation needs.
    """

    key_id: str
    public_key: Ed25519PublicKey
    not_before: datetime
    not_after: datetime | None = None

    def valid_at(self, moment: datetime) -> bool:
        if moment < self.not_before:
            return False
        return self.not_after is None or moment < self.not_after


class Keyset:
    def __init__(self, issuer: str, keys: Iterable[VerificationKey]) -> None:
        if not issuer:
            raise SignedReceiptError("keyset issuer is required")
        self.issuer = issuer
        self._keys: dict[str, VerificationKey] = {}
        for key in keys:
            if key.key_id in self._keys:
                raise SignedReceiptError(f"duplicate key_id {key.key_id}")
            self._keys[key.key_id] = key

    def key(self, key_id: str) -> VerificationKey:
        try:
            return self._keys[key_id]
        except KeyError:
            raise SignedReceiptError(f"unknown key_id {key_id}") from None

    def to_document(self) -> dict[str, Any]:
        return {
            "schema": KEYSET_SCHEMA,
            "issuer": self.issuer,
            "keys": [
                {
                    "key_id": key.key_id,
                    "algorithm": ALGORITHM,
                    "public_key": public_key_text(key.public_key),
                    "not_before": format_time(key.not_before),
                    "not_after": None
                    if key.not_after is None
                    else format_time(key.not_after),
                }
                for key in self._keys.values()
            ],
        }

    @classmethod
    def from_document(cls, document: Mapping[str, Any]) -> Keyset:
        if document.get("schema") != KEYSET_SCHEMA:
            raise SignedReceiptError("not a Veritas keyset")
        keys = []
        for item in document.get("keys", []):
            if item.get("algorithm") != ALGORITHM:
                raise SignedReceiptError("keyset key must be Ed25519")
            try:
                public = Ed25519PublicKey.from_public_bytes(_unb64(item["public_key"]))
            except (KeyError, ValueError) as exc:
                raise SignedReceiptError(
                    "keyset key is not a valid Ed25519 key"
                ) from exc
            not_after = item.get("not_after")
            keys.append(
                VerificationKey(
                    key_id=item["key_id"],
                    public_key=public,
                    not_before=parse_time(item.get("not_before"), "not_before"),
                    not_after=None
                    if not_after is None
                    else parse_time(not_after, "not_after"),
                )
            )
        return cls(document.get("issuer", ""), keys)


def _sign(key: Ed25519PrivateKey, key_id: str, unsigned: Mapping[str, Any]) -> dict:
    return {
        "algorithm": ALGORITHM,
        "key_id": key_id,
        "value": _b64(key.sign(stable_json(dict(unsigned)))),
    }


def _check_signature(
    document: Mapping[str, Any], keyset: Keyset, issuer: str, moment: datetime
) -> None:
    signature = document.get("signature")
    if not isinstance(signature, Mapping) or signature.get("algorithm") != ALGORITHM:
        raise SignedReceiptError("signature must be Ed25519")
    if issuer != keyset.issuer:
        raise SignedReceiptError("issuer differs from the trusted keyset")
    key = keyset.key(str(signature.get("key_id", "")))
    if not key.valid_at(moment):
        raise SignedReceiptError(
            f"key {key.key_id} was not valid at {format_time(moment)}"
        )
    unsigned = {name: value for name, value in document.items() if name != "signature"}
    try:
        key.public_key.verify(
            _unb64(str(signature.get("value", ""))), stable_json(unsigned)
        )
    except (InvalidSignature, ValueError) as exc:
        raise SignedReceiptError("signature does not verify") from exc


def receipt_digest(receipt: Mapping[str, Any]) -> str:
    """Digest of the signed content; the next receipt links to this value."""
    return canonical_digest({k: v for k, v in receipt.items() if k != "signature"})


class ReceiptSigner:
    def __init__(
        self, issuer: str, key_id: str, private_key: Ed25519PrivateKey
    ) -> None:
        if not issuer or not key_id:
            raise SignedReceiptError("issuer and key_id are required")
        self.issuer = issuer
        self.key_id = key_id
        self._key = private_key

    def issue(
        self,
        *,
        tenant_id: str,
        receipt_id: str,
        sequence: int,
        kind: str,
        body: Mapping[str, Any],
        previous_receipt_digest: str,
        issued_at: datetime,
    ) -> dict[str, Any]:
        if kind not in KINDS:
            raise SignedReceiptError(f"kind must be one of {sorted(KINDS)}")
        if sequence < 1:
            raise SignedReceiptError("sequence starts at 1")
        if sequence == 1 and previous_receipt_digest != GENESIS:
            raise SignedReceiptError("the first receipt links to the genesis digest")
        unsigned = {
            "schema": RECEIPT_SCHEMA,
            "canonicalization": CANONICALIZATION_ALGORITHM,
            "issuer": self.issuer,
            "tenant_id": tenant_id,
            "receipt_id": receipt_id,
            "sequence": sequence,
            "kind": kind,
            "issued_at": format_time(issued_at),
            "body": dict(body),
            "body_digest": canonical_digest(dict(body)),
            "previous_receipt_digest": previous_receipt_digest,
            "authority_granted": False,
        }
        return {**unsigned, "signature": _sign(self._key, self.key_id, unsigned)}


class AnchorSigner:
    def __init__(
        self, issuer: str, key_id: str, private_key: Ed25519PrivateKey
    ) -> None:
        self.issuer = issuer
        self.key_id = key_id
        self._key = private_key

    def anchor(
        self, *, tenant_id: str, sequence: int, head_digest: str, anchored_at: datetime
    ) -> dict[str, Any]:
        unsigned = {
            "schema": ANCHOR_SCHEMA,
            "issuer": self.issuer,
            "tenant_id": tenant_id,
            "sequence": sequence,
            "head_digest": head_digest,
            "anchored_at": format_time(anchored_at),
        }
        return {**unsigned, "signature": _sign(self._key, self.key_id, unsigned)}


def verify_receipt(receipt: Mapping[str, Any], keyset: Keyset) -> str:
    """Verify one receipt on its own; return its digest."""
    if set(receipt) != _RECEIPT_FIELDS:
        raise SignedReceiptError("receipt fields differ from veritas.signed-receipt.v1")
    if receipt["schema"] != RECEIPT_SCHEMA:
        raise SignedReceiptError("not a Veritas signed receipt")
    if receipt["canonicalization"] != CANONICALIZATION_ALGORITHM:
        raise SignedReceiptError("unsupported canonicalization")
    if receipt["kind"] not in KINDS:
        raise SignedReceiptError("unknown receipt kind")
    if receipt["authority_granted"] is not False:
        raise SignedReceiptError("a receipt never grants authority")
    if not isinstance(receipt["sequence"], int) or receipt["sequence"] < 1:
        raise SignedReceiptError("sequence must be a positive integer")
    if canonical_digest(receipt["body"]) != receipt["body_digest"]:
        raise SignedReceiptError("body does not match body_digest")
    issued_at = parse_time(receipt["issued_at"], "issued_at")
    _check_signature(receipt, keyset, receipt["issuer"], issued_at)
    return receipt_digest(receipt)


def verify_chain(receipts: Sequence[Mapping[str, Any]], keyset: Keyset) -> list[str]:
    """Verify a tenant's complete chain from sequence 1; return every digest."""
    if not receipts:
        raise SignedReceiptError("empty chain")
    tenant = receipts[0].get("tenant_id")
    previous = GENESIS
    digests: list[str] = []
    seen: set[str] = set()
    for expected_sequence, receipt in enumerate(receipts, start=1):
        digest = verify_receipt(receipt, keyset)
        if receipt["tenant_id"] != tenant:
            raise SignedReceiptError("chain mixes tenants")
        if receipt["sequence"] != expected_sequence:
            raise SignedReceiptError(
                f"expected sequence {expected_sequence}, found {receipt['sequence']}"
            )
        if receipt["previous_receipt_digest"] != previous:
            raise SignedReceiptError(
                f"receipt {expected_sequence} does not link to its predecessor"
            )
        if receipt["receipt_id"] in seen:
            raise SignedReceiptError(f"duplicate receipt_id {receipt['receipt_id']}")
        seen.add(receipt["receipt_id"])
        digests.append(digest)
        previous = digest
    return digests


def verify_anchor(anchor: Mapping[str, Any], anchor_keyset: Keyset) -> None:
    if set(anchor) != _ANCHOR_FIELDS or anchor.get("schema") != ANCHOR_SCHEMA:
        raise SignedReceiptError("not a Veritas anchor")
    _check_signature(
        anchor,
        anchor_keyset,
        anchor["issuer"],
        parse_time(anchor["anchored_at"], "anchored_at"),
    )


@dataclass(frozen=True)
class BundleReport:
    tenant_id: str
    receipts: int
    head_digest: str
    anchored_sequence: int
    unanchored: int


def build_bundle(
    receipts: Sequence[Mapping[str, Any]],
    anchors: Sequence[Mapping[str, Any]],
    *,
    keyset: Keyset | None = None,
    anchor_keyset: Keyset | None = None,
) -> dict[str, Any]:
    """Package a chain for export. Embedded keysets are informational only."""
    bundle: dict[str, Any] = {
        "schema": BUNDLE_SCHEMA,
        "receipts": [dict(r) for r in receipts],
        "anchors": [dict(a) for a in anchors],
    }
    if keyset is not None:
        bundle["keyset"] = keyset.to_document()
    if anchor_keyset is not None:
        bundle["anchor_keyset"] = anchor_keyset.to_document()
    return bundle


def verify_bundle(
    bundle: Mapping[str, Any],
    keyset: Keyset,
    anchor_keyset: Keyset,
    *,
    require_anchor: bool = True,
) -> BundleReport:
    """Verify an exported chain against independently obtained keysets.

    Every anchor must match the chain at its sequence. With ``require_anchor``
    at least one anchor must exist; receipts after the latest anchor are
    reported as ``unanchored`` (their signatures and links still verify).
    """
    if bundle.get("schema") != BUNDLE_SCHEMA:
        raise SignedReceiptError("not a Veritas bundle")
    receipts = bundle.get("receipts") or []
    digests = verify_chain(receipts, keyset)
    tenant = receipts[0]["tenant_id"]
    anchored = 0
    for anchor in bundle.get("anchors") or []:
        verify_anchor(anchor, anchor_keyset)
        if anchor["tenant_id"] != tenant:
            raise SignedReceiptError("anchor names another tenant")
        position = anchor["sequence"]
        if not isinstance(position, int) or not 1 <= position <= len(digests):
            raise SignedReceiptError(
                f"anchor at sequence {position} is beyond the exported chain"
            )
        if digests[position - 1] != anchor["head_digest"]:
            raise SignedReceiptError(
                f"chain differs from the anchored head at sequence {position}"
            )
        anchored = max(anchored, position)
    if require_anchor and anchored == 0:
        raise SignedReceiptError("no anchor covers this chain")
    return BundleReport(
        tenant_id=tenant,
        receipts=len(digests),
        head_digest=digests[-1],
        anchored_sequence=anchored,
        unanchored=len(digests) - anchored,
    )
