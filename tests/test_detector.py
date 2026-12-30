import json
import unittest
from io import BytesIO
from itertools import product

from shadow_ai import InputError, Policy, scan, scan_jsonl

POLICY = """
version = 1
[tools.writer]
hosts = ["writer.example", "write.example"]
approved = true
teams = ["engineering", "support"]
workspaces = ["managed"]

[tools.search]
hosts = ["search.example"]
approved = true

[tools.chat]
hosts = ["chat.example"]
approved = false
"""


def event(**changes):
    return {
        "id": "evt001",
        "at": "2026-02-01T12:15:12.600Z",
        "action": "prompt",
        "actor": "robin@example.invalid",
        "host": "writer.example",
        "outcome": "sent",
        **changes,
    }


class Decisions(unittest.TestCase):
    def setUp(self):
        self.policy = Policy(POLICY)

    def test_outcome_and_scope_matrix(self):
        # Expected states are independent of the order the policy tests attributes.
        cases = [
            ({"host": "search.example"}, "approved"),
            ({"host": "chat.example"}, "unapproved"),
            ({"team": "support", "workspace": "managed"}, "approved"),
            ({"team": "engineering", "workspace": "personal"}, "unapproved"),
            ({"workspace": "personal"}, "unapproved"),
            ({"team": "sales"}, "unapproved"),
            ({"team": "support"}, "unverified"),
            ({"workspace": "managed"}, "unverified"),
            ({}, "unverified"),
            ({"host": "other.example", "ai": True}, "unapproved"),
        ]
        for (fields, status), action, outcome, labels in product(
            cases,
            ("prompt", "api_call", "upload"),
            ("sent", "unknown", "blocked"),
            (["confidential"], [], None),
        ):
            with self.subTest(fields=fields, action=action, outcome=outcome, labels=labels):
                item = event(**fields, action=action, outcome=outcome)
                if labels is not None:
                    item["labels"] = labels
                report = scan([item], self.policy)
                (row,) = report.activity
                self.assertEqual(row.authorization, status)
                expected = {
                    "unauthorized_use": outcome == "sent" and status == "unapproved",
                    "unverified_use": outcome == "sent" and status == "unverified",
                    "potential_exposure": outcome == "sent" and bool(labels),
                    "check_transfer": outcome == "unknown"
                    and (status != "approved" or bool(labels)),
                }
                self.assertEqual(set(row.flags), {k for k, v in expected.items() if v})
                self.assertEqual(len(report.findings), int(any(expected.values())))
                self.assertEqual(
                    report.summary["sent_unassessed"], int(outcome == "sent" and labels is None)
                )

    def test_known_visit_is_neither_a_submission_nor_a_finding(self):
        visit = event(action="visit", host="chat.example")
        del visit["outcome"]
        report = scan([visit], self.policy)
        self.assertEqual(report.summary["visits"], 1)
        self.assertEqual(report.summary["sent"], 0)
        self.assertEqual(report.activity[0].assessment, "not_applicable")
        self.assertFalse(report.findings)

    def test_exact_host_boundaries_and_discovery(self):
        hosts = [
            "writer.example.evil",
            "notwriter.example",
            "cdn.writer.example",
            "WRITER.EXAMPLE.",
            "write.example",
        ]
        records = [event(id=str(i), host=host) for i, host in enumerate(hosts)]
        records += [
            event(id="a", host="hidden.example", ai=True),
            event(id="b", host="HIDDEN.example.", ai=True),
            event(id="c", host="other.example", ai=True),
            event(id="d", host="chat.example", ai=False),
        ]
        report = scan(records, self.policy)
        self.assertEqual(report.summary["unmatched"], 3)
        self.assertEqual(
            [x.tool for x in report.activity],
            [
                "writer",
                "writer",
                "AI-1",
                "AI-1",
                "AI-2",
                "chat",
            ],
        )
        self.assertEqual(report.summary["unauthorized_use"], 4)
        self.assertNotIn("hidden.example", str(report))

    def test_severity_and_grouping(self):
        report = scan(
            [
                event(id="1", host="chat.example"),
                event(id="2", host="search.example", labels=["health"]),
                event(id="3", host="chat.example", labels=["credentials"]),
                event(id="4", host="writer.example"),
                event(id="5", host="search.example", labels=["source_code"]),
            ],
            self.policy,
        )
        self.assertEqual(
            [(r.line, r.severity) for r in report.findings],
            [
                (3, "critical"),
                (2, "high"),
                (5, "high"),
                (1, "medium"),
                (4, "low"),
            ],
        )
        self.assertEqual(report.summary["flagged_events"], 5)
        self.assertEqual(report.summary["unauthorized_use"], 2)
        self.assertEqual(report.summary["potential_exposure"], 3)

    def test_both_evidence_sources_without_content_or_identifiers(self):
        secret = "EXAMPLE_SENTINEL_0001"
        text = f"password={secret} and qa@example.invalid, or 4111-1111-1111-1111"
        item = event(
            text=text,
            labels=["financial", "credentials", "financial"],
            workspace="hidden-space",
            team="hidden-team",
        )
        data = json.dumps(item).encode()
        report = scan_jsonl(BytesIO(data), self.policy, inspect_text=True)
        self.assertEqual(report, scan([item], self.policy, inspect_text=True))
        (row,) = report.findings
        self.assertEqual(row.patterns, ("credential", "email", "payment_card"))
        self.assertEqual(row.labels, ("credentials", "financial"))
        for hidden in [
            secret,
            "qa@example",
            "4111",
            item["actor"],
            item["id"],
            item["workspace"],
            item["team"],
            item["host"],
        ]:
            self.assertNotIn(hidden, repr(report))
            self.assertNotIn(hidden, json.dumps(report.to_dict()))

    def test_pattern_checks(self):
        for text, expected in [
            ("key area -----BEGIN RSA PRIVATE KEY-----", "private_key_header"),
            ("Authorization: Bearer fictional-token", "credential"),
            ('{"api_key":"fictional-token"}', "credential"),
            ("Customer: sam+demo@example.org", "email"),
            ("Card 4111111111111111", "payment_card"),
            ("4111 1111 1111 1111 123", "payment_card"),
            ("123 4111 1111 1111 1111", "payment_card"),
            ("4111-1111-1111-1112", None),
            ("0000 0000 0000 0000", None),
            ("-----BEGIN PUBLIC KEY-----", None),
            ("Contact us at @support about password resets.", None),
        ]:
            with self.subTest(text=text):
                record = event(host="search.example", text=text)
                (row,) = scan([record], self.policy, inspect_text=True).activity
                self.assertEqual(row.patterns, (expected,) if expected else ())
                self.assertEqual(row.assessment, "sensitive" if expected else "no_signal")

    def test_opt_in_is_an_explicit_boolean(self):
        for opt_in in (False, None, "false", 1, []):
            with self.subTest(opt_in=opt_in), self.assertRaises(InputError):
                scan([event(text="private")], self.policy, inspect_text=opt_in)

    def test_aliases_are_local_to_each_report(self):
        first = scan([event(), event(id="b", actor="another"), event(id="c")], self.policy)
        second = scan([event(actor="another")], self.policy)
        self.assertEqual([row.actor for row in first.activity], ["U01", "U02", "U01"])
        self.assertEqual(second.activity[0].actor, "U01")
