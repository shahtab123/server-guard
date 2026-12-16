#!/usr/bin/env python3
import json
import sys
from pathlib import Path

p = Path(sys.argv[1])
text = p.with_suffix(".txt") if p.suffix == ".json" else p
js = p if p.suffix == ".json" else p.with_suffix(".json")
if text.exists():
    print(text.read_text(encoding="utf-8", errors="replace"))
    print("====")
d = json.loads(js.read_text(encoding="utf-8"))
print("score", d.get("score"))
print("things_to_fix", d.get("things_to_fix"))
print("findings", len(d.get("findings", [])))
brk = [f["id"] for f in d.get("findings", []) if f["id"].startswith("BRK")]
print("BRK in findings", brk)
print("breakin type", type(d.get("breakin")).__name__, "keys", list(d.get("breakin", {}) or {})[:20] if isinstance(d.get("breakin"), dict) else d.get("breakin"))
fails = [(f["id"], f["status"]) for f in d.get("findings", []) if f["status"] == "Fail"]
print("fails", fails)
for want in ("EXP-SECRET-001", "EXP-DB-001", "EXP-ADMIN-001", "EXP-KEV-001", "UPD-001", "SSH-002"):
    hit = next((f for f in d.get("findings", []) if f["id"] == want), None)
    if hit:
        print(want, hit["status"], (hit.get("why") or "")[:200])
