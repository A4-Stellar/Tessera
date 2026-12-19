"""Compare a gas profile report against contracts/gas_baseline.json.

Usage: python3 check_gas_baseline.py <baseline.json> <report.json>

Both files map "<contract>::<test>" to {"cpu": int, "mem": int}, under the
"contracts" key of the baseline and the "tests" key of the report. The report
is produced by a separate parser of SOROBAN_COST_PRINT output that is not part
of this script. Exits 1 if any measured value exceeds its baseline by more than
threshold_percent. Tests with no baseline entry are reported, not failed.
"""

import json
import sys


def load(path):
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def main(argv):
    if len(argv) != 3:
        print(__doc__.strip())
        return 2
    baseline = load(argv[1])
    report = load(argv[2])
    threshold = float(baseline.get("threshold_percent", 5))

    baseline_tests = {}
    for contract, tests in baseline.get("contracts", {}).items():
        for test, values in tests.items():
            baseline_tests[f"{contract}::{test}"] = values

    failures = []
    for name, measured in sorted(report.get("tests", {}).items()):
        expected = baseline_tests.get(name)
        if expected is None:
            print(f"NEW   {name}: no baseline entry")
            continue
        for metric in ("cpu", "mem"):
            base = expected.get(metric)
            value = measured.get(metric)
            if base is None or value is None or base <= 0:
                continue
            growth = (value - base) / base * 100.0
            if growth > threshold:
                failures.append(
                    f"{name} {metric}: {value} vs baseline {base} (+{growth:.2f}%)"
                )

    if failures:
        print(f"FAIL: {len(failures)} regression(s) above {threshold}%")
        for line in failures:
            print(f"  {line}")
        return 1
    print("OK: no test exceeds its gas baseline")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
