from veritas import WORMLog
from pathlib import Path
p = Path("demo-ledger.jsonl")
if p.exists():
    raise SystemExit("Use a fresh directory or remove the old demo ledger first.")
ledger = WORMLog(p)
ledger.append("example-1", {"observation": "synthetic input"})
ledger.append("example-2", {"observation": "synthetic result"})
ledger.persist()
assert WORMLog.load(p).verify()
print("PASS: persisted synthetic receipt chain verified")
