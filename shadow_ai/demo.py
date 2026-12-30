"""Ask a model about a fictional export, then review the request itself."""

import json
from dataclasses import dataclass
from datetime import UTC, datetime
from importlib.resources import files

from . import InputError, Observation, Policy, Report, scan, scan_jsonl
from ._model import request_completion
from .policy import hostname

EXAMPLES = files("shadow_ai").joinpath("examples")


@dataclass(frozen=True)
class LiveReview:
    report: Report
    provider: str
    explanation: str
    call: Observation

    def to_dict(self) -> dict:
        return {
            **self.report.to_dict(),
            "model_explanation": self.explanation,
            "live_call": {"provider": self.provider, **self.call.to_dict()},
        }


def _prompt(report: Report) -> str:
    summary = report.summary
    counts = {k: summary[k] for k in ("sent", "unauthorized_use", "potential_exposure")}
    counts["both_flags"] = sum(
        "unauthorized_use" in row.flags and "potential_exposure" in row.flags
        for row in report.findings
    )
    return (
        "Summarize fictional employees' AI usage in two sentences for a reviewer. "
        "In the first sentence give the numbers of total submissions, "
        "unauthorized uses, possible exposures, and submissions in both categories. "
        "Use digits. In the second suggest a follow-up for the overlapping flags. "
        "A sensitive signal is only a possible exposure. Do not claim a leak "
        "or invent details. Counts: " + json.dumps(counts)
    )


def run_demo() -> LiveReview:
    # Only this fixed example may enter the model prompt. Never accept caller logs.
    with EXAMPLES.joinpath("policy.toml").open("rb") as source:
        policy = Policy.load(source)
    with EXAMPLES.joinpath("events.jsonl").open("rb") as source:
        report = scan_jsonl(source, policy, inspect_text=True)

    prompt = _prompt(report)
    started = datetime.now(UTC).isoformat().replace("+00:00", "Z")
    reply = request_completion(prompt, allow_hosted=True)
    try:
        host = hostname(reply.host)
    except InputError:
        # IP literals and single-label hosts have no DNS entry in Oak's catalog.
        host = "uncatalogued.invalid"
    event = {
        "id": "review",
        "at": started,
        "actor": "reviewer",
        "host": host,
        "ai": True,
        "action": "api_call",
        "outcome": "sent",
        "text": prompt,
    }
    (call,) = scan([event], policy, inspect_text=True).activity
    return LiveReview(report, reply.provider, reply.text, call)
