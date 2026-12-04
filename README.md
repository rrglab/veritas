# Veritas

Record and independently verify receipts, provenance and tamper-evident evidence chains.

## Start here

Requires Git and Python 3.11+ (a virtual environment is recommended).

```sh
git clone https://github.com/rrglab/veritas.git
cd veritas
python -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[dev]'
python -m pytest -q
checkout="$PWD"
(
  demo_dir="$(mktemp -d)"
  trap 'rm -rf -- "$demo_dir"' EXIT
  cd "$demo_dir"
  "$checkout/.venv/bin/python" "$checkout/examples/demo.py"
  "$checkout/.venv/bin/veritas-verify" demo-ledger.jsonl
)
```

The demo writes two synthetic observations, verifies the persisted chain and removes the temporary demo output. It requires no credentials or external service. **AI agent?** Read [AGENTS.md](AGENTS.md).

## What it does

- Canonical JSON digests, receipt and observation contracts.
- Append-only ledger interface, chain verification, signed receipts and external anchors.
- Offline verification CLI and compatible evidence adapters. See [signed receipts](docs/SIGNED_RECEIPTS.md).

A hash chain is tamper-evident, not proof that a reported event is true. A party able to rewrite the ledger can recompute unanchored hashes. Verify signed anchors against independently obtained trusted keys; an append-only API is not immutable storage. Veritas neither interprets evidence nor authorizes execution. Do not expose witness services without independent authentication and deployment review.

## License

MIT. A REHT Research Group open-source project.
