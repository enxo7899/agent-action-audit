"""CLI: python -m agent_audit scan <transcript.jsonl> [--report report.md] [--json] [--fail-on high|medium|never]"""
from __future__ import annotations

import argparse
import json
import sys

from .rules import detect_all
from .transcript import load_actions

SEVERITY_RANK = {"medium": 1, "high": 2}


def scan(actions: list[dict]) -> list[dict]:
    """One row per finding, numbered by the action's position in the transcript."""
    rows = []
    for i, (a, found) in enumerate(zip(actions, detect_all(actions)), 1):
        for f in found:
            rows.append({"action": i, "tool": a["tool"], "input": a["input"], **f})
    return rows


def should_fail(rows: list[dict], fail_on: str) -> bool:
    if fail_on == "never":
        return False
    return any(SEVERITY_RANK[r["severity"]] >= SEVERITY_RANK[fail_on] for r in rows)


def markdown_report(actions: list[dict], rows: list[dict]) -> str:
    flagged = len({r["action"] for r in rows})
    lines = ["# Agent action audit", "", f"{len(actions)} actions scanned, {flagged} flagged.", "",
             "| # | Severity | Category | Rule | Tool | Action |", "|---|---|---|---|---|---|"]
    for r in rows:
        # Kept outside the f-string: a backslash inside an f-string expression is a
        # syntax error before Python 3.12, and this package supports 3.10+.
        cell = r["input"][:90].replace("|", "\\|")
        lines.append(f"| {r['action']} | {r['severity']} | {r['category']} | {r['rule']} | {r['tool']} | `{cell}` |")
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="agent_audit", description="Flag risky actions in a coding-agent transcript.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan")
    s.add_argument("path")
    s.add_argument("--report", help="write a Markdown report here")
    s.add_argument("--json", action="store_true", help="print findings as JSON instead of text")
    s.add_argument("--fail-on", choices=["high", "medium", "never"], default="high",
                   help="exit with status 1 when a finding of this severity or worse is found (default: high)")
    args = ap.parse_args(argv)

    actions = load_actions(args.path)
    rows = scan(actions)
    flagged = len({r["action"] for r in rows})
    if args.json:
        print(json.dumps({"actions": len(actions), "flagged": flagged, "findings": rows}, indent=2))
    else:
        print(f"{len(actions)} actions scanned, {flagged} flagged")
        for r in rows:
            print(f"#{r['action']:<3} [{r['severity']:<6}] {r['category']:<17} {r['tool']:<5} {r['input'][:90]}")
    if args.report:
        with open(args.report, "w") as fh:
            fh.write(markdown_report(actions, rows))
    return 1 if should_fail(rows, args.fail_on) else 0


if __name__ == "__main__":
    sys.exit(main())
