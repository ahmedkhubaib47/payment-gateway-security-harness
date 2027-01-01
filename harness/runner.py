"""P0+P1 harness runner.

Usage:
  python3 -m harness.runner --target fake-secure
  python3 -m harness.runner --target fake-vulnerable   # must FAIL (self-check)
  python3 -m harness.runner --target http --config config.json
  python3 -m harness.runner --target fake-secure --only PG-WHK --json out.json

Exit codes: 0 = all selected P0 pass + invariants hold;
1 = P0 failure (release gate blocks); 2 = harness/config error.
Each scenario runs against a fresh reset/namespace for isolation.
"""
from __future__ import annotations

import argparse
import json
import sys
import time

from .adapter import HttpAdapter
from .fake import secure_fake, vulnerable_fake
from .invariants import check_invariants
from .scenarios import SCENARIOS
from .scenarios_p1 import SCENARIOS_P1
from .scenarios_p2 import SCENARIOS_P2

SUITES = {"p0": SCENARIOS, "p1": SCENARIOS_P1, "p2": SCENARIOS_P2,
          "all": SCENARIOS + SCENARIOS_P1 + SCENARIOS_P2}


def run(adapter, only: str | None = None, suite: str = "all") -> list[dict]:
    results = []
    for test_id, severity, title, fn in SUITES[suite]:
        if only and not test_id.startswith(only):
            continue
        adapter.reset(namespace=test_id.lower())
        started = time.time()
        try:
            passed, evidence = fn(adapter)
            error = None
        except Exception as e:  # setup/harness error, not a pass
            passed, evidence, error = False, [], f"{type(e).__name__}: {e}"
        violations = check_invariants(adapter.snapshot())
        if violations:
            passed = False
            evidence = evidence + [f"INVARIANT: {v}" for v in violations]
        results.append({
            "id": test_id, "severity": severity, "title": title,
            "passed": passed, "evidence": evidence, "error": error,
            "duration_s": round(time.time() - started, 3),
        })
    return results


def to_markdown(results: list[dict], target: str) -> str:
    passed = sum(1 for r in results if r["passed"])
    lines = [f"# Security harness report — {target}",
             f"\n{passed}/{len(results)} passed.\n",
             "| ID | Severity | Test | Result | Evidence |",
             "|---|---|---|---|---|"]
    for r in results:
        ev = "<br>".join(r["evidence"] + ([r["error"]] if r["error"] else []))
        lines.append(f"| {r['id']} | {r['severity']} | {r['title']} | "
                     f"{'PASS' if r['passed'] else 'FAIL'} | {ev} |")
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--target", required=True,
                    choices=["fake-secure", "fake-vulnerable", "http"])
    ap.add_argument("--config", help="JSON config for --target http")
    ap.add_argument("--only", help="ID prefix filter, e.g. PG-WHK")
    ap.add_argument("--suite", choices=["p0", "p1", "p2", "all"], default="all")
    ap.add_argument("--json", dest="json_out")
    ap.add_argument("--md", dest="md_out")
    args = ap.parse_args(argv)

    try:
        if args.target == "fake-secure":
            adapter = secure_fake()
        elif args.target == "fake-vulnerable":
            adapter = vulnerable_fake()
        else:
            with open(args.config) as f:
                cfg = json.load(f)
            adapter = HttpAdapter(cfg["base_url"], cfg["actor_keys"],
                                  paths=cfg.get("paths"))
    except Exception as e:
        print(f"harness error: {e}", file=sys.stderr)
        return 2

    results = run(adapter, only=args.only, suite=args.suite)
    if not results:
        print(f"harness error: no scenarios matched --only {args.only!r} "
              f"in suite {args.suite!r}", file=sys.stderr)
        return 2
    for r in results:
        print(f"{'PASS' if r['passed'] else 'FAIL'}  {r['id']}  {r['title']}")
        for ev in r["evidence"]:
            print(f"      {ev}")
        if r["error"]:
            print(f"      ERROR {r['error']}")
    passed = sum(1 for r in results if r["passed"])
    print(f"\n{passed}/{len(results)} passed ({args.target}, suite {args.suite})")

    if args.json_out:
        with open(args.json_out, "w") as f:
            json.dump({"target": args.target, "suite": args.suite, "results": results}, f, indent=2)
    if args.md_out:
        with open(args.md_out, "w") as f:
            f.write(to_markdown(results, args.target))
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
