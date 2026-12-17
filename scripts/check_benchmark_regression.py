#!/usr/bin/env python3
import json
import pathlib
import sys

root = pathlib.Path(__file__).resolve().parents[1]
baseline_path = root / "api" / "benches" / "baselines.json"
criterion_root = root / "api" / "target" / "criterion"
baselines = json.loads(baseline_path.read_text())
failed = []

for estimate in criterion_root.rglob("estimates.json"):
    try:
        data = json.loads(estimate.read_text())
        ns = data["mean"]["point_estimate"]
    except (json.JSONDecodeError, KeyError, OSError):
        continue
    parts = estimate.relative_to(criterion_root).parts
    name = "/".join(parts[:-2])
    if name in baselines:
        limit = baselines[name] * 1.10
        if ns > limit:
            failed.append(f"{name}: {ns:.0f} ns > {limit:.0f} ns (+10%)")

if failed:
    print("Criterion latency regression:")
    print("\n".join(failed))
    sys.exit(1)
print("Criterion baselines within 10% latency budget")
