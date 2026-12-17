#!/usr/bin/env python3
"""Check built Soroban WASM binaries against contracts/size_budget.json.

Usage:
    python3 scripts/check_wasm_size.py --dir target/wasm32-unknown-unknown/release \
        --budget contracts/size_budget.json [--json] [--contract asset-token]

Exit status is 1 when any binary exceeds its budget, 0 otherwise. With
``--json`` a single JSON object is printed to stdout for tooling to consume.
"""

import argparse
import json
import sys
from pathlib import Path


def load_budget(path: Path) -> dict:
    with path.open(encoding="utf-8") as handle:
        data = json.load(handle)
    return {
        "default": int(data.get("default", 131072)),
        "contracts": {
            str(name): int(limit) for name, limit in data.get("contracts", {}).items()
        },
    }


def contract_name(path: Path) -> str:
    name = path.stem
    for prefix in ("tessera_", "tessera-"):
        if name.startswith(prefix):
            name = name[len(prefix):]
    return name.replace("_", "-")


def check(directory: Path, budget: dict, only: str | None = None) -> list[dict]:
    findings: list[dict] = []
    for wasm in sorted(directory.rglob("*.wasm")):
        name = contract_name(wasm)
        if only and name != only:
            continue
        size = wasm.stat().st_size
        limit = budget["contracts"].get(name, budget["default"])
        if size > limit:
            findings.append(
                {
                    "contract": name,
                    "file": str(wasm),
                    "size_bytes": size,
                    "budget_bytes": limit,
                    "over_by": size - limit,
                }
            )
    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dir", type=Path, default=Path("contracts/target/wasm32-unknown-unknown/release"))
    parser.add_argument("--budget", type=Path, default=Path("contracts/size_budget.json"))
    parser.add_argument("--contract", help="Only check this contract name")
    parser.add_argument("--json", action="store_true", help="Emit a JSON report")
    args = parser.parse_args()

    if not args.budget.is_file():
        print(f"error: size budget not found: {args.budget}", file=sys.stderr)
        return 2

    budget = load_budget(args.budget)
    findings = check(args.dir, budget, args.contract) if args.dir.is_dir() else []
    report = {"ok": not findings, "findings": findings}

    if args.json:
        print(json.dumps(report, indent=2))
    elif findings:
        for finding in findings:
            print(
                f"{finding['contract']}: {finding['size_bytes']} bytes exceeds "
                f"budget {finding['budget_bytes']} by {finding['over_by']} bytes"
            )
    else:
        print("all WASM binaries within budget")

    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
