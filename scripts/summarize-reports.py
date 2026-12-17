#!/usr/bin/env python3
import json
from pathlib import Path

root = Path("/mnt/d/server-guard/tmp-reports")
for d in ["debian-12", "debian-13", "ubuntu-22.04", "ubuntu-24.04"]:
    p = root / d / "check1.json"
    if not p.exists():
        print(d, "MISSING")
        continue
    r = json.loads(p.read_text(encoding="utf-8"))
    brk = [f["id"] for f in r["findings"] if f["id"].startswith("BRK")]
    by = {f["id"]: f["status"] for f in r["findings"]}
    print("===", d, "===")
    print("score", r["score"])
    print("things_to_fix", r.get("things_to_fix"))
    print("BRK in findings", brk)
    for k in ("EXP-SECRET-001", "EXP-DB-001", "EXP-ADMIN-001", "EXP-KEV-001", "UPD-001", "SSH-002"):
        print(k, by.get(k, "absent"))
    print()
