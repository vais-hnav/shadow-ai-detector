# Shadow AI Detector

Sam uploads a confidential file to ChatGPT twice. The first upload goes to a personal workspace. The second goes to Oak's managed workspace. Both requests reach the same host. **Which upload broke the tool policy, and which might have exposed data?**

Shadow AI Detector is a Python library and command-line tool that reviews an organization's exported AI activity. It checks each submission against tool, team and workspace approvals. It separately looks for evidence of sensitive data, including on approved services.

[Try the demo](#try-the-demo) · [Review your logs](#review-your-logs) · [Use the library](#use-the-library) · [Input format and decisions](HOW_IT_WORKS.md)

## Try the demo

Run from the project directory with Python 3.12 or newer. The demo uses fictional records, the standard library and no network connection.

```sh
python3 -m shadow_ai demo
```

| Source line | Evidence | Review |
| --- | --- | --- |
| 3 | Sam sent a confidential upload to a personal workspace | Critical. Unauthorized use and possible exposure |
| 4 | Sam sent a confidential upload to the managed workspace | High. Possible exposure |
| 5 | The gateway blocked Jo's confidential upload | Recorded as blocked. No send counted |
| 6 | Jo sent a prompt to an unapproved tool. The classifier reported no sensitive labels | Medium. Unauthorized use |
| 7 | Local inspection found an email address in an approved API call | High. Possible exposure |
| 8 | The log omitted the workspace and content evidence | Verify approval. Sensitivity remains unknown |
| 9 | A gateway classified a new service as AI. The transfer outcome is unknown | Verify delivery before counting the submission |

Of **six recorded sends**, two were unauthorized and three had sensitive signals. Line 3 belongs to both counts. The review queue also includes unresolved cases. A visit on line 1 and the lookalike host on line 10 add no findings.

Read the [10 records](shadow_ai/examples/events.jsonl) and [Oak's policy](shadow_ai/examples/policy.toml). The following commands produce the same JSON report.

```sh
python3 -m shadow_ai demo --json
python3 -m shadow_ai scan shadow_ai/examples/events.jsonl \
  --policy shadow_ai/examples/policy.toml --inspect-text --json
```

## Review your logs

1. Save a working copy of the example policy in a private location. The bundled approvals are fictional. Replace the hosts and scopes with your own decisions, keeping entries for unapproved services you want to detect.
2. Export events for one organization and one policy period. Map trusted gateway, application or data loss prevention (DLP) records to [the event fields](HOW_IT_WORKS.md#prepare-the-events). Prefer classification labels. Only include text that you are authorized to inspect.
3. Review the highest severity rows first. Use the line number to look up the original evidence in the protected export.

```sh
python3 -m shadow_ai example-policy
python3 -m shadow_ai scan local/events.jsonl --policy local/policy.toml
python3 -m shadow_ai scan - --policy local/policy.toml --json --fail-on high < local/events.jsonl
```

The last two commands expect your prepared files. Use `--inspect-text` only when the input includes text for local inspection. Without the option, any text field stops the batch. No command writes a report to disk by default.

| Exit | Meaning |
| --- | --- |
| 0 | Scan completed and no requested threshold was reached. Findings may still exist |
| 1 | At least one finding met `--fail-on low`, `medium`, `high` or `critical` |
| 2 | Invalid invocation, policy or input. No partial report |

The detector reviews supplied records. It cannot observe unlogged activity, block transfers, infer a workspace from DNS, or prove that someone read or retained a file. An empty queue can reflect a gap in coverage. Check unmatched hosts and unassessed sends.

## Use the library

```python
from shadow_ai import Policy, scan

with open("shadow_ai/examples/policy.toml", "rb") as source:
    policy = Policy.load(source)

event = {
    "id": "case-1",
    "at": "2026-03-10T09:02:00Z",
    "actor": "user-7",
    "host": "chatgpt.com",
    "action": "upload",
    "outcome": "sent",
    "labels": ["confidential"],
}

for workspace in ("personal", "oak-managed"):
    report = scan([{**event, "workspace": workspace}], policy)
    (finding,) = report.findings
    print(workspace, finding.severity, finding.flags)
```

```text
personal critical ('unauthorized_use', 'potential_exposure')
oak-managed high ('potential_exposure',)
```

Use `Policy(toml_string)` for an in-memory policy or `scan_jsonl(binary_stream, policy)` for a file. Both scan functions accept `inspect_text=True`. Catch `shadow_ai.InputError` for validation errors. The [report guide](HOW_IT_WORKS.md#read-the-report) covers the evidence, aliases and limits.

## Install and test

Running from source requires no installation. In a virtual environment, `python3 -m pip install .` adds the `shadow-ai` command. Packaging uses setuptools. Runtime dependencies are all in Python's standard library.

```sh
python3 -m unittest discover -v
```

The tests exercise the authorization and transfer combinations, text checks, malformed input, privacy of both output streams and the equivalence of the demo, file and stdin paths.
