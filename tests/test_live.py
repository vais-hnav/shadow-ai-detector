import io
import json
import os
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

from shadow_ai import Policy, cli, demo, scan_jsonl
from shadow_ai._model import Completion, ModelError


class LiveTest(unittest.TestCase):
    def test_demo_requires_one_live_response_and_preserves_every_local_decision(self):
        reply = Completion("gemini", "generativelanguage.googleapis.com", "No flags at all.")
        with patch.object(demo, "request_completion", return_value=reply) as ask:
            with redirect_stdout(io.StringIO()) as live:
                self.assertEqual(cli.main(["demo", "--json"]), 0)
        ask.assert_called_once()
        prompt = ask.call_args.args[0]
        self.assertEqual(
            json.loads(prompt.split("Counts: ")[1]),
            {"sent": 6, "unauthorized_use": 2, "potential_exposure": 3, "both_flags": 1},
        )
        for field in ("@", "U01", "chatgpt", "confidential", "workspace", "2026-03"):
            self.assertNotIn(field, prompt)
        result = json.loads(live.getvalue())
        self.assertEqual(result.pop("model_explanation"), "No flags at all.")
        call = result.pop("live_call")
        self.assertEqual(call["provider"], "gemini")
        self.assertEqual(call["tool"], "gemini-api")
        self.assertEqual(call["outcome"], "sent")
        self.assertEqual(call["flags"], ["unauthorized_use"])
        self.assertEqual(call["assessment"], "no_signal")
        with demo.EXAMPLES.joinpath("policy.toml").open("rb") as source:
            policy = Policy.load(source)
        with demo.EXAMPLES.joinpath("events.jsonl").open("rb") as source:
            baseline = scan_jsonl(source, policy, inspect_text=True)
        self.assertEqual(result, json.loads(json.dumps(baseline.to_dict())))

    def test_endpoint_and_absent_scope_change_the_live_finding(self):
        for host, reason in [
            ("api.openai.com", "missing_team"),
            ("127.0.0.1", "uncatalogued"),
            ("::1", "uncatalogued"),
            ("private.example", "uncatalogued"),
        ]:
            with self.subTest(host=host):
                reply = Completion("custom", host, "Check the overlap.")
                with patch.object(demo, "request_completion", return_value=reply):
                    review = demo.run_demo()
                self.assertEqual(review.call.reason, reason)
                self.assertNotIn(host, json.dumps(review.to_dict()))

    def test_legacy_live_flag_still_makes_one_call_and_leads_with_the_reply(self):
        reply = Completion("ollama", "localhost", "Inspect both.")
        with patch.object(demo, "request_completion", return_value=reply) as ask:
            with redirect_stdout(io.StringIO()) as out:
                self.assertEqual(cli.main(["demo", "--live"]), 0)
        ask.assert_called_once()
        self.assertLess(out.getvalue().index(reply.text), out.getvalue().index("line 3"))

    def test_model_failure_never_falls_back_to_recorded_output(self):
        with patch.object(demo, "request_completion", side_effect=ModelError("Unavailable")):
            with (
                redirect_stdout(io.StringIO()) as out,
                redirect_stderr(io.StringIO()) as err,
                self.assertRaises(SystemExit) as failure,
            ):
                cli.main(["demo", "--json"])
        self.assertEqual(failure.exception.code, 1)
        self.assertIn("Unavailable", err.getvalue())
        self.assertFalse(out.getvalue())

    def test_missing_model_has_setup_instructions(self):
        with (
            patch.dict(os.environ, {"AI_MODEL": ""}, clear=True),
            patch("shadow_ai._model.HTTPSConnection") as remote,
            redirect_stdout(io.StringIO()) as out,
            redirect_stderr(io.StringIO()) as err,
            self.assertRaises(SystemExit) as failure,
        ):
            cli.main(["demo"])
        remote.assert_not_called()
        self.assertEqual(failure.exception.code, 1)
        self.assertIn("AI_MODEL", err.getvalue())
        self.assertFalse(out.getvalue())

    def test_valid_scan_never_reads_model_configuration(self):
        args = [
            "scan",
            str(demo.EXAMPLES.joinpath("events.jsonl")),
            "--policy",
            str(demo.EXAMPLES.joinpath("policy.toml")),
            "--inspect-text",
            "--json",
        ]
        with (
            patch("shadow_ai._model._settings", side_effect=AssertionError) as settings,
            redirect_stdout(io.StringIO()) as out,
        ):
            self.assertEqual(cli.main(args), 0)
        settings.assert_not_called()
        result = json.loads(out.getvalue())
        self.assertNotIn("live_call", result)
        self.assertNotIn("model_explanation", result)
        self.assertEqual(result["summary"]["sent"], 6)

    def test_no_model_for_scan_and_no_user_logs_for_demo(self):
        for command in (
            ["scan", "-", "--policy", "example", "--live"],
            ["demo", "--li"],
            ["demo", "private.jsonl"],
            ["demo", "--policy", "private.toml"],
        ):
            with (
                patch.object(demo, "request_completion") as ask,
                redirect_stderr(io.StringIO()),
                self.assertRaises(SystemExit) as failure,
            ):
                cli.main(command)
            self.assertEqual(failure.exception.code, 2)
            ask.assert_not_called()
