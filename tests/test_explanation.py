import json
import unittest
from unittest.mock import patch

from shadow_ai import Policy, explain, scan


class Explanation(unittest.TestCase):
    @patch("shadow_ai.explanation.complete", return_value="Advice")
    def test_only_numeric_counts_leave_real_review(self, ask):
        policy = Policy('version=1\n[tools.hidden]\nhosts=["hide.test"]\napproved=false')
        event = {
            "id": "secret-event",
            "at": "2026-03-10T09:00:00Z",
            "actor": "private-user",
            "host": "hide.test",
            "action": "prompt",
            "outcome": "sent",
            "text": "classified@example.invalid",
        }
        report = scan([event], policy, inspect_text=True)
        before = report.to_dict()
        self.assertEqual(explain(report, allow_hosted=True), "Advice")
        prompt = ask.call_args.args[0]
        counts = json.loads(prompt.split("Counts: ")[1])
        self.assertEqual(counts["both_flags"], 1)
        self.assertTrue(all(type(v) is int for v in counts.values()))
        for value in ("hidden", "hide.test", "private-user", "secret-event", "classified@"):
            self.assertNotIn(value, prompt)
        self.assertEqual(report.to_dict(), before)

    @patch("shadow_ai.explanation.complete")
    def test_empty_batch_never_calls_model(self, ask):
        policy = Policy('version=1\n[tools.hidden]\nhosts=["hide.test"]\napproved=false')
        self.assertEqual(explain(scan([], policy)), "No matching activity.")
        ask.assert_not_called()
