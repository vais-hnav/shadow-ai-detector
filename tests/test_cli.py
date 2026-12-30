import json
import subprocess
import sys
import unittest
from importlib.resources import files
from pathlib import Path
from tempfile import TemporaryDirectory

EXAMPLES = files("shadow_ai").joinpath("examples")
POLICY = str(EXAMPLES.joinpath("policy.toml"))
EVENTS = str(EXAMPLES.joinpath("events.jsonl"))


def cli(*args, stdin=b""):
    return subprocess.run(
        [sys.executable, "-B", "-m", "shadow_ai", *args],
        input=stdin,
        capture_output=True,
        timeout=10,
    )


class Command(unittest.TestCase):
    def test_text_opt_in_cannot_be_abbreviated(self):
        run = cli("scan", EVENTS, "--policy", POLICY, "--i")
        self.assertEqual(run.returncode, 2)
        self.assertFalse(run.stdout)

    def test_demo_matches_a_file_scan_and_stdin(self):
        demo = cli("demo", "--json")
        self.assertEqual(demo.returncode, 0, demo.stderr)
        args = ["--json", "--policy", POLICY, "--inspect-text"]
        for result in [
            cli("scan", EVENTS, *args),
            cli("scan", "-", *args, stdin=Path(EVENTS).read_bytes()),
        ]:
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, demo.stdout)
        output = json.loads(demo.stdout)
        self.assertEqual(
            output["summary"],
            {
                "scanned": 10,
                "unmatched": 1,
                "visits": 1,
                "blocked": 1,
                "sent": 6,
                "unknown_outcome": 1,
                "sent_unassessed": 1,
                "flagged_events": 6,
                "unauthorized_use": 2,
                "potential_exposure": 3,
                "unverified_use": 1,
                "check_transfer": 1,
            },
        )
        inventory = output["inventory"]
        self.assertEqual(inventory["chatgpt"]["sent"], 4)
        self.assertEqual(inventory["chatgpt"]["unauthorized_use"], 1)
        self.assertEqual(inventory["chatgpt"]["potential_exposure"], 2)
        self.assertEqual(inventory["claude"]["blocked"], 1)
        for key, count in output["summary"].items():
            if key not in {"scanned", "unmatched"}:
                self.assertEqual(sum(tool[key] for tool in inventory.values()), count)
        rows = {r["line"]: r for r in output["activity"]}
        self.assertEqual(rows[3]["flags"], ["unauthorized_use", "potential_exposure"])
        self.assertEqual(rows[4]["flags"], ["potential_exposure"])
        self.assertEqual(rows[5]["flags"], [])
        self.assertEqual(rows[7]["patterns"], ["email"])
        self.assertNotIn(10, rows)
        self.assertNotIn(b"robin@", demo.stdout)
        self.assertEqual(cli("example-policy").stdout, Path(POLICY).read_bytes())

    def test_human_report_and_threshold(self):
        normal = cli("demo")
        self.assertEqual(normal.returncode, 0, normal.stderr)
        self.assertIn(b"line 3", normal.stdout)
        self.assertIn(b"workspace outside approval", normal.stdout)
        self.assertIn(b"text match email", normal.stdout)
        self.assertNotIn(b"robin@", normal.stdout)
        row = Path(EVENTS).read_bytes().splitlines()[3]
        for threshold, exit_code in [("medium", 1), ("high", 1), ("critical", 0)]:
            run = cli("scan", "-", "--policy", POLICY, "--fail-on", threshold, stdin=row)
            self.assertEqual(run.returncode, exit_code, run.stderr)
            self.assertIn(b"Possible exposure", run.stdout)

    def test_untrusted_fields_never_reach_either_stream(self):
        line = json.loads(Path(EVENTS).read_bytes().splitlines()[1])
        marker = "SENTINEL"
        line.update(id=marker, actor=marker, workspace=marker, text="api_key=" + marker)
        raw = json.dumps(line).encode()
        for options in [[], ["--json"]]:
            for args, content, status in [
                ([], raw, 2),
                (["--inspect-text"], raw, 0),
                (["--inspect-text"], raw + b'\n{"SENTINEL":', 2),
            ]:
                run = cli("scan", "-", "--policy", POLICY, *args, *options, stdin=content)
                self.assertEqual(run.returncode, status)
                self.assertNotIn(marker.encode(), run.stdout + run.stderr)
                if status:
                    self.assertFalse(run.stdout)
                    self.assertNotIn(b"Traceback", run.stderr)
                else:
                    self.assertIn(b"credential", run.stdout)

    def test_invalid_or_missing_policy_has_safe_errors(self):
        with TemporaryDirectory() as temp:
            path = Path(temp, "SENTINEL.toml")
            for raw in [None, b"\xff", b"secret = SENTINEL", b"x" * 262145]:
                if raw is not None:
                    path.write_bytes(raw)
                run = cli("scan", "-", "--policy", str(path))
                self.assertEqual(run.returncode, 2)
                self.assertFalse(run.stdout)
                self.assertNotIn(b"Traceback", run.stderr)
                self.assertNotIn(b"SENTINEL", run.stderr)
