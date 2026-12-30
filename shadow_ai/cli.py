"""Command line entry point for offline reviews."""

import argparse
import json
import sys
from importlib.resources import files
from pathlib import Path

from . import InputError, Observation, Policy, Report, scan_jsonl
from .detector import SEVERITIES

_EXAMPLES = files("shadow_ai").joinpath("examples")
_REASONS = {
    "team_denied": "team outside approval",
    "workspace_denied": "workspace outside approval",
    "tool_denied": "tool not approved",
    "missing_team": "team missing",
    "missing_workspace": "workspace missing",
    "uncatalogued": "source identified AI, absent from policy",
    "policy_match": "approved",
}
_FLAGS = {
    "unauthorized_use": "Unauthorized use",
    "potential_exposure": "Possible exposure",
    "unverified_use": "Verify approval",
    "check_transfer": "Verify whether data was sent",
}


def _inventory(report: Report) -> list[str]:
    groups = report.inventory
    if not groups:
        return []
    width = max(8, max(map(len, groups)))
    lines = [
        f"{'Tool':<{width}}   Visit   Blocked   Unknown   Sent   Unauthorized   Exposure",
    ]
    for name, counts in groups.items():
        lines.append(
            f"{name:<{width}}   {counts['visits']:>5}   {counts['blocked']:>7}"
            f"   {counts['unknown_outcome']:>7}   {counts['sent']:>4}"
            f"   {counts['unauthorized_use']:>12}   {counts['potential_exposure']:>8}"
        )
    return lines + [""]


def _evidence(row: Observation) -> str:
    details = [_REASONS[row.reason]]
    if row.labels:
        details.append("DLP " + ", ".join(row.labels))
    if row.patterns:
        details.append("text match " + ", ".join(row.patterns))
    if row.assessment == "unassessed":
        details.append("content unassessed")
    if row.assessment == "no_signal":
        details.append("no sensitive signal")
    return " | ".join(details)


def render(report: Report, *, demo: bool = False) -> str:
    summary = report.summary
    findings = report.findings
    lines = [
        "Shadow AI Detector" + ("  /  Oak demo, fictional activity" if demo else ""),
        f"Scanned {report.scanned}   Unmatched {summary['unmatched']}   "
        f"Sent {summary['sent']}   Sent without content evidence {summary['sent_unassessed']}",
        f"Unauthorized uses {summary['unauthorized_use']}   "
        f"Possible exposures {summary['potential_exposure']}   "
        f"Records to review {summary['flagged_events']}",
        "",
        *_inventory(report),
    ]
    for row in findings:
        flags = " + ".join(_FLAGS[flag] for flag in row.flags)
        lines += [
            f"{row.severity.upper():<9} line {row.line}   {flags}",
            f"          {row.at}   {row.actor}   {row.tool}   {row.action} ({row.outcome})",
            f"          {_evidence(row)}",
            "",
        ]
    if demo:
        lines += [
            "Compare the workspaces on lines 3 and 4. Both uploads were confidential.",
            "Line 5 shows a blocked upload. Run demo --json to see all three decisions.",
        ]
    elif not findings:
        lines.append("No flags in the supplied records.")
    return "\n".join(lines).rstrip()


def _run(args: argparse.Namespace) -> Report:
    if args.command == "demo":
        with _EXAMPLES.joinpath("policy.toml").open("rb") as source:
            policy = Policy.load(source)
        with _EXAMPLES.joinpath("events.jsonl").open("rb") as source:
            return scan_jsonl(source, policy, inspect_text=True)
    with args.policy.open("rb") as source:
        policy = Policy.load(source)
    if args.events == "-":
        return scan_jsonl(sys.stdin.buffer, policy, inspect_text=args.inspect_text)
    with Path(args.events).open("rb") as source:
        return scan_jsonl(source, policy, inspect_text=args.inspect_text)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="shadow-ai", description="Review AI usage and exposure signals offline."
    )
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("example-policy", help="print the fictional TOML policy")
    demo = commands.add_parser("demo", help="review fictional activity with text checks")
    scan = commands.add_parser(
        "scan", allow_abbrev=False, help="review normalized JSON Lines activity"
    )
    scan.add_argument("events", help="UTF-8 JSONL file or - for stdin")
    scan.add_argument("--policy", type=Path, required=True, help="organization TOML policy")
    scan.add_argument(
        "--inspect-text", action="store_true", help="allow local inspection of text fields"
    )
    scan.add_argument(
        "--fail-on", choices=SEVERITIES[1:], help="exit 1 for findings at or above this level"
    )
    for command in (demo, scan):
        command.add_argument(
            "--json", action="store_true", help="include all AI activity as JSON"
        )
    args = parser.parse_args(argv)
    if args.command == "example-policy":
        print(_EXAMPLES.joinpath("policy.toml").read_text(encoding="utf-8"), end="")
        return 0
    try:
        report = _run(args)
    except InputError as error:
        parser.error(str(error))
    except OSError:
        parser.error("could not read policy or activity file")
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(render(report, demo=args.command == "demo"))
    if args.command == "scan" and args.fail_on:
        threshold = SEVERITIES.index(args.fail_on)
        if any(SEVERITIES.index(row.severity) >= threshold for row in report.activity):
            return 1
    return 0
