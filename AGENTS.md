# Veritas agent entry point

Read [README.md](README.md). Veritas checks receipt integrity and provenance; it cannot authorize execution or establish that the reported event actually happened.

- `src/veritas/cli.py`: installed `veritas-verify` command.
- `src/veritas/worm.py`: append-only interface and chain verification.
- `src/veritas/contracts.py`: typed receipt and evidence contracts.
- `examples/demo.py`: synthetic two-entry ledger with no credentials or external service.

Use Python 3.11+. Follow the README to install in an isolated environment, run `python -m pytest -q`, generate the demo ledger, and verify it with `veritas-verify demo-ledger.jsonl`. Put test output outside the checkout. Report the tested revision and observed results. Use documentation-only addresses and fixture identities in tests, never local hostnames, actual paths, private URLs or signing material. Do not expose a witness service or deploy it as part of this workflow.
