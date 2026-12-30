"""Provide advice without disclosing events, actor aliases, labels or tool names."""

import json

from ._model import complete
from .detector import Report


def explain(report: Report, *, allow_hosted: bool = False) -> str:
    """Send only locally computed integer totals from a completed review."""
    if not report.activity:
        return "No matching activity."
    summary = report.summary
    counts = {
        key: summary[key]
        for key in (
            "sent",
            "blocked",
            "unknown_outcome",
            "unauthorized_use",
            "potential_exposure",
            "unverified_use",
            "sent_unassessed",
        )
    }
    counts["both_flags"] = sum(
        "unauthorized_use" in row.flags and "potential_exposure" in row.flags
        for row in report.findings
    )
    return complete(
        "Explain employee AI tool activity in three sentences. Counts may overlap. "
        "Unauthorized use is a policy violation. Potential exposure is a sensitive "
        "signal, not proof of a leak. Both flags means an event had both. Distinguish "
        "unverified approval from unknown transfer status. Suggest a follow-up without "
        "inventing details. Counts: " + json.dumps(counts),
        allow_hosted=allow_hosted,
    )
