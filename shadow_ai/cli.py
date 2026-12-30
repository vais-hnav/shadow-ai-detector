"""Run a live model demo or analyze exported AI activity locally."""

import argparse
import json
import sys
from pathlib import Path

from . import InputError, Observation, Policy, Report, scan_jsonl
from ._model import ModelError
from .demo import EXAMPLES, LiveReview, run_demo
from .detector import SEVERITIES
from .explanation import explain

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
    with args.policy.open("rb") as source:
        policy = Policy.load(source)
    if args.events == "-":
        return scan_jsonl(sys.stdin.buffer, policy, inspect_text=args.inspect_text)
    with Path(args.events).open("rb") as source:
        return scan_jsonl(source, policy, inspect_text=args.inspect_text)


def _render_live(review: LiveReview) -> str:
    call = review.call
    flags = " + ".join(_FLAGS[flag] for flag in call.flags) or "No flags"
    return "\n".join(
        [
            f"Live model reply  /  {review.provider}  /  advisory",
            review.explanation,
            "",
            f"Review of this API call under Oak's fictional policy  /  {call.at}",
            f"{call.severity.upper():<9} {flags}",
            f"          {_evidence(call)}",
            "",
            render(review.report, demo=True),
        ]
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="shadow-ai", description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    demo = commands.add_parser(
        "demo",
        allow_abbrev=False,
        help="call a live model and review that request against the sample policy",
        description=(
            "Make one live model request using four fictional counts. "
            "Configure AI_MODEL in the shell or .env. Hosted services may charge for use."
        ),
    )
    demo.add_argument("--live", action="store_true", help=argparse.SUPPRESS)
    commands.add_parser("example-policy", help="print the fictional TOML policy")
    analysis = commands.add_parser(
        "explain", allow_abbrev=False, help="model explanation of aggregate findings"
    )
    analysis.add_argument("--allow-hosted", action="store_true", help="send only counts")
    scan = commands.add_parser("scan", allow_abbrev=False, help="offline review")
    for command in (analysis, scan):
        command.add_argument("events", help="UTF-8 JSONL file or - for stdin")
        command.add_argument(
            "--policy", type=Path, required=True, help="organization TOML policy"
        )
        command.add_argument(
            "--inspect-text", action="store_true", help="allow local inspection of text fields"
        )
        command.add_argument(
            "--fail-on", choices=SEVERITIES[1:], help="exit 1 at or above this severity"
        )
    for command in (demo, scan, analysis):
        command.add_argument(
            "--json", action="store_true", help="include all AI activity as JSON"
        )
    args = parser.parse_args(argv)
    if args.command == "example-policy":
        print(EXAMPLES.joinpath("policy.toml").read_text(encoding="utf-8"), end="")
        return 0
    try:
        if args.command == "demo":
            review = run_demo()
            print(json.dumps(review.to_dict(), indent=2) if args.json else _render_live(review))
            return 0
        report = _run(args)
    except ModelError as error:
        parser.exit(1, f"Live demo failed. {error}\n")
    except InputError as error:
        parser.error(str(error))
    except OSError:
        parser.error("could not read policy or activity file")
    explanation = None
    if args.command == "explain":
        try:
            explanation = explain(report, allow_hosted=args.allow_hosted)
        except ModelError as error:
            parser.exit(1, f"{error}\n")
    if args.json:
        result = report.to_dict()
        if explanation:
            result["model_explanation"] = explanation
        print(json.dumps(result, indent=2))
    else:
        print(render(report))
        if explanation:
            print(f"\nModel explanation (advisory)\n{explanation}")
    if args.command in ("scan", "explain") and args.fail_on:
        threshold = SEVERITIES.index(args.fail_on)
        if any(SEVERITIES.index(row.severity) >= threshold for row in report.activity):
            return 1
    return 0
