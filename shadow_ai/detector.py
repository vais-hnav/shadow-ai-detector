"""Evaluate activity without retaining prompts, filenames or source identities."""

from collections import Counter, defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import asdict, dataclass
from typing import BinaryIO

from . import signals
from .events import read_jsonl, validate
from .policy import InputError, Policy

SEVERITIES = ("none", "low", "medium", "high", "critical")


@dataclass(frozen=True)
class Observation:
    line: int
    at: str
    actor: str
    tool: str
    action: str
    outcome: str | None
    authorization: str
    reason: str
    labels: tuple[str, ...] | None
    patterns: tuple[str, ...] | None
    flags: tuple[str, ...]
    severity: str

    @property
    def assessment(self) -> str:
        if self.outcome is None:
            return "not_applicable"
        if self.labels or self.patterns:
            return "sensitive"
        if self.labels is None and self.patterns is None:
            return "unassessed"
        return "no_signal"

    def to_dict(self) -> dict:
        return {**asdict(self), "assessment": self.assessment}


@dataclass(frozen=True)
class Report:
    scanned: int
    activity: tuple[Observation, ...]

    @property
    def findings(self) -> tuple[Observation, ...]:
        """One finding per flagged event, highest priority first."""
        return tuple(
            sorted(
                (row for row in self.activity if row.flags),
                key=lambda row: SEVERITIES.index(row.severity),
                reverse=True,
            )
        )

    @property
    def summary(self) -> dict[str, int]:
        return {
            "scanned": self.scanned,
            "unmatched": self.scanned - len(self.activity),
            **_counts(self.activity),
        }

    @property
    def inventory(self) -> dict[str, dict[str, int]]:
        groups = defaultdict(list)
        for row in self.activity:
            groups[row.tool].append(row)
        return {name: _counts(rows) for name, rows in sorted(groups.items())}

    def to_dict(self) -> dict:
        return {
            "version": 1,
            "summary": self.summary,
            "inventory": self.inventory,
            "activity": [row.to_dict() for row in self.activity],
        }


def _counts(rows: Sequence[Observation]) -> dict[str, int]:
    flags = Counter(flag for row in rows for flag in row.flags)
    outcomes = Counter(row.outcome for row in rows)
    return {
        "visits": outcomes[None],
        "blocked": outcomes["blocked"],
        "unknown_outcome": outcomes["unknown"],
        "sent": outcomes["sent"],
        "sent_unassessed": sum(
            row.outcome == "sent" and row.assessment == "unassessed" for row in rows
        ),
        "flagged_events": sum(bool(row.flags) for row in rows),
        "unauthorized_use": flags["unauthorized_use"],
        "potential_exposure": flags["potential_exposure"],
        "unverified_use": flags["unverified_use"],
        "check_transfer": flags["check_transfer"],
    }


def _risk(
    outcome: str | None, authorization: str, sensitive: bool
) -> tuple[tuple[str, ...], str]:
    if outcome is None or outcome == "blocked":
        return (), "none"
    if outcome == "unknown":
        if sensitive or authorization != "approved":
            return ("check_transfer",), "medium" if sensitive else "low"
        return (), "none"

    flags = []
    severity = "none"
    if authorization == "unapproved":
        flags.append("unauthorized_use")
        severity = "medium"
    elif authorization == "unverified":
        flags.append("unverified_use")
        severity = "low"
    if sensitive:
        flags.append("potential_exposure")
        severity = "critical" if authorization == "unapproved" else "high"
    return tuple(flags), severity


def scan(events: Iterable[dict], policy: Policy, *, inspect_text: bool = False) -> Report:
    """Review one organization's batch. Reject invalid or repeated records."""
    if not isinstance(inspect_text, bool):
        raise InputError("inspect_text must be a boolean")
    seen: set[str] = set()
    actors: dict[str, str] = {}
    uncatalogued: dict[str, str] = {}
    activity = []
    for line, event in enumerate(events, 1):
        try:
            validate(event, inspect_text=inspect_text)
            host, tool = policy.resolve(event["host"])
            if event["id"] in seen:
                raise InputError("duplicate event ID")
        except InputError as error:
            raise InputError(f"line {line}: {error}") from None
        seen.add(event["id"])
        if tool is not None:
            name = tool.name
            authorization, reason = tool.authorize(event.get("team"), event.get("workspace"))
        elif event.get("ai"):
            name = uncatalogued.setdefault(host, f"AI-{len(uncatalogued) + 1}")
            authorization, reason = "unapproved", "uncatalogued"
        else:
            continue

        actor = actors.setdefault(event["actor"], f"U{len(actors) + 1:02}")
        labels = tuple(sorted(set(event["labels"]))) if "labels" in event else None
        patterns = signals.inspect(event["text"]) if "text" in event else None
        outcome = event.get("outcome")
        flags, severity = _risk(outcome, authorization, bool(labels or patterns))
        activity.append(
            Observation(
                line=line,
                at=event["at"],
                actor=actor,
                tool=name,
                action=event["action"],
                outcome=outcome,
                authorization=authorization,
                reason=reason,
                labels=labels,
                patterns=patterns,
                flags=flags,
                severity=severity,
            )
        )
    return Report(len(seen), tuple(activity))


def scan_jsonl(source: BinaryIO, policy: Policy, *, inspect_text: bool = False) -> Report:
    """Review a binary stream containing one UTF-8 JSON object per line."""
    return scan(read_jsonl(source), policy, inspect_text=inspect_text)
