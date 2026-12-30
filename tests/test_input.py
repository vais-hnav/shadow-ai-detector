import json
import unittest
from io import BytesIO

from shadow_ai import InputError, Policy, scan, scan_jsonl

VALID = """version = 1
[tools.assistant]
hosts = ["agent.example"]
approved = true
"""
ITEM = dict(
    id="r1",
    at="2026-07-01T00:00:00Z",
    actor="user1",
    host="agent.example",
    action="upload",
    outcome="sent",
)


class Inputs(unittest.TestCase):
    def setUp(self):
        self.policy = Policy(VALID)

    def test_bad_policies_never_broaden_approval(self):
        for config in [
            "",
            "version = 1",
            VALID.replace("1", "true"),
            VALID.replace("1", "1.0"),
            VALID.replace("1", "2"),
            VALID.replace("true", "1"),
            VALID.replace("true", '"yes"'),
            VALID.replace("approved", "allow"),
            VALID.replace("assistant", "a.b"),
            VALID.replace("agent.", "*."),
            VALID.replace("agent.", "www.."),
            VALID.replace('["agent.example"]', "[]"),
            VALID + "workspaces=[]",
            VALID + 'teams="marketing"',
            VALID + 'roles=["sales"]',
            VALID + 'teams=[""]',
            VALID.replace("true", "false") + 'teams=["support"]',
            VALID + '[tools.other]\nhosts=["AGENT.example."]\napproved=false',
            VALID + 'hosts=["other.example"]',
            VALID + "#" * 262145,
        ]:
            with self.subTest(configuration=config[:120]), self.assertRaises(InputError):
                Policy(config)

    def test_invalid_records_are_rejected_even_for_unmatched_hosts(self):
        cases = [
            {"id": 0},
            {"actor": None},
            {"actor": "foo\nbar"},
            {"team": ""},
            {"workspace": ["ok"]},
            {"action": "click"},
            {"action": "visit"},
            {"action": []},
            {"outcome": None},
            {"ai": 1},
            {"ai": "false"},
            {"at": "2026-02-31T12:23:15Z"},
            {"at": "2026-02-28T12:23:15"},
            {"labels": "financial"},
            {"labels": ["unmapped"]},
            {"labels": [{}]},
            {"host": "unmatched.example", "lables": ["health"]},
            {"text": ""},
            {"text": 1},
            {"filename": "private.csv"},
        ]
        for change in cases:
            with self.subTest(change=change), self.assertRaisesRegex(InputError, "line 1"):
                scan([ITEM | change], self.policy, inspect_text=True)
        for key in ITEM:
            with self.subTest(missing=key), self.assertRaises(InputError):
                scan([{k: v for k, v in ITEM.items() if k != key}], self.policy)

    def test_non_hosts_rejected_even_if_source_identifies_ai(self):
        for host in [
            None,
            ["a.b"],
            "",
            "a",
            "127.0.0.1",
            "agent.example:443",
            "user@agent.example",
            "https://agent.example",
            "agent.example/",
            ".agent.example",
            "agent.example..",
            "agent.例子",
            " agent.example",
            "agent.example\x00",
            "x" * 64 + ".example",
        ]:
            with self.subTest(host=host), self.assertRaises(InputError):
                scan([ITEM | {"host": host, "ai": True}], self.policy)

    def test_duplicate_ids_across_sources_stop_the_whole_batch(self):
        with self.assertRaisesRegex(InputError, "line 2: duplicate event ID"):
            scan([ITEM, ITEM | {"host": "other.example"}], self.policy)

    def test_invalid_json_never_quotes_payload(self):
        first = json.dumps(ITEM).encode() + b"\n"
        for raw in [
            b'{"sentinel":true,"sentinel":false}',
            b'{"actor":"sentinel"',
            b"\xffsentinel",
            b'{"sentinel":"bad"}',
            b"\n",
            b"null",
            b"[]",
            b"[" * 2000,
            b"x" * (1024 * 1024 + 1),
        ]:
            with self.subTest(record=raw[:32]), self.assertRaises(InputError) as caught:
                scan_jsonl(BytesIO(first + raw), self.policy)
            self.assertIn("line 2", str(caught.exception))
            self.assertNotIn("sentinel", str(caught.exception))

    def test_empty_batch_reports_no_coverage(self):
        report = scan_jsonl(BytesIO(), self.policy)
        self.assertEqual(report.scanned, 0)
        self.assertEqual(report.activity, ())
        self.assertFalse(any(report.summary.values()))
