# Signed receipts, anchors and bundles

Module: `veritas.signed_receipt`. Verifier: `veritas-verify --bundle`.

## Receipt (`veritas.signed-receipt.v1`)

One JSON object per governed step. `kind` is one of `decision`, `permit`, `attempt`, `effect`, `outcome`.

| Field | Meaning |
|---|---|
| `issuer`, `tenant_id`, `receipt_id` | Who issued it, which tenant chain, unique id within the chain |
| `sequence` | Position in the tenant chain, starting at 1 |
| `issued_at` | RFC 3339 UTC |
| `body`, `body_digest` | Payload and its `sha256-rfc8785-json` digest |
| `previous_receipt_digest` | Digest of the previous receipt; the first receipt uses `sha256:` + 64 zeros |
| `authority_granted` | Always `false`; a receipt never grants authority |
| `signature` | `{algorithm: Ed25519, key_id, value}` over the RFC 8785 form of every other field |

The receipt digest (`receipt_digest`) is the `sha256-rfc8785-json` digest of every field except `signature`.

## Keyset (`veritas.keyset.v1`)

Published Ed25519 public keys with `not_before` and optional `not_after`. A key verifies receipts issued inside its window, so receipts signed before rotation keep verifying after the key is retired, and a retired key cannot sign new receipts.

## Anchor (`veritas.anchor.v1`)

An Ed25519 signature, under a separate anchor keyset, over `{issuer, tenant_id, sequence, head_digest, anchored_at}`. Anchors are published outside the issuer's store. A store rewritten after an anchor was published no longer matches it, even if the rewriter holds the receipt signing key.

## Bundle (`veritas.bundle.v1`)

`{receipts, anchors, keyset?, anchor_keyset?}`. Embedded keysets are informational. `verify_bundle` and the CLI take the trusted keysets from the caller and check:

1. every receipt signature, body digest and field set;
2. contiguous sequence from 1, predecessor links, one tenant, unique receipt ids;
3. every anchor signature, and that the chain digest at the anchored sequence equals the anchored head;
4. at least one anchor, unless `--allow-unanchored`. Receipts after the latest anchor are reported.

```
veritas-verify bundle.json --bundle --keyset keyset.json --anchor-keyset anchor-keyset.json
```

Exit codes: 0 verified, 1 verification failed, 2 missing input.
