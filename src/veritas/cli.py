"""CLI for Veritas receipt verification."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence

from veritas.signed_receipt import Keyset, SignedReceiptError, verify_bundle
from veritas.service import VeritasChainError, VeritasChainService
from veritas.worm import WORMIntegrityError, WORMLog


def _load_json(path: str) -> dict:
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def _verify_bundle(args: argparse.Namespace) -> int:
    if not args.keyset or not args.anchor_keyset:
        print("bundle verification needs --keyset and --anchor-keyset", file=sys.stderr)
        return 2
    try:
        bundle = _load_json(args.ledger)
        keyset = Keyset.from_document(_load_json(args.keyset))
        anchor_keyset = Keyset.from_document(_load_json(args.anchor_keyset))
    except FileNotFoundError as exc:
        print(f"file not found: {exc.filename}", file=sys.stderr)
        return 2
    except (json.JSONDecodeError, SignedReceiptError, KeyError, TypeError) as exc:
        print(f"VERITAS FAILED: unreadable input: {exc}", file=sys.stderr)
        return 1
    try:
        report = verify_bundle(
            bundle, keyset, anchor_keyset, require_anchor=not args.allow_unanchored
        )
    except (SignedReceiptError, KeyError, TypeError) as exc:
        print(f"VERITAS FAILED: {exc}", file=sys.stderr)
        return 1
    if args.worm:
        try:
            worm = WORMLog.load(args.worm)
            VeritasChainService(worm).verify_signed_worm_export(
                export=bundle, tenant_id=report.tenant_id,
                receipt_keys=keyset, anchor_keys=anchor_keyset,
            )
        except (FileNotFoundError, WORMIntegrityError, VeritasChainError) as exc:
            print(f"VERITAS FAILED: signed WORM binding: {exc}", file=sys.stderr)
            return 1
    print(
        f"VERITAS OK: tenant {report.tenant_id}, {report.receipts} receipts, "
        f"head {report.head_digest}, anchored to sequence {report.anchored_sequence}, "
        f"{report.unanchored} after the latest anchor."
    )
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="veritas-verify",
        description=(
            "Verify a Veritas WORM receipt ledger, or a signed receipt bundle "
            "against independently obtained keysets."
        ),
    )
    parser.add_argument(
        "ledger", help="Newline-delimited JSON ledger, or a bundle JSON with --bundle"
    )
    parser.add_argument(
        "--bundle", action="store_true", help="Verify a veritas.bundle.v1"
    )
    parser.add_argument("--worm", help="Also require exact binding to a local WORM ledger")
    parser.add_argument("--keyset", help="Trusted receipt keyset (veritas.keyset.v1)")
    parser.add_argument(
        "--anchor-keyset", help="Trusted anchor keyset (veritas.keyset.v1)"
    )
    parser.add_argument(
        "--allow-unanchored",
        action="store_true",
        help="Accept a bundle with no anchor (signatures and links still verified)",
    )
    args = parser.parse_args(argv)
    if args.worm and not args.bundle:
        parser.error("--worm requires --bundle")
    if args.bundle:
        return _verify_bundle(args)
    try:
        log = WORMLog.load(args.ledger)
    except FileNotFoundError:
        print(f"ledger not found: {args.ledger}", file=sys.stderr)
        return 2
    except WORMIntegrityError as exc:
        print(f"VERITAS FAILED: {exc}", file=sys.stderr)
        return 1
    print(f"VERITAS OK: {len(log.read_all())} entries, chain intact.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
