# Shadow AI Detector

## Explain findings from real activity

Use Python 3.12+. Copy [`.env.example`](.env.example) to `.env` if you don't have one yet. Set `GEMINI_API_KEY` for `AI_MODEL=gemini/gemini-3.5-flash-lite` or [choose another provider](#run-the-live-demo). Keep the key private.

Start with `python3 -m shadow_ai demo` to check the model connection using fictional counts. For your [own policy and normalized events](#review-your-logs), review the local findings first when deciding whether aggregate information can be shared.

```sh
python3 -m shadow_ai explain local/events.jsonl --policy local/policy.toml --json --allow-hosted
```

Only numerical counts for sends, blocks, unknown outcomes, approvals, potential exposures and overlaps go to the model. Event rows, prompts, tool names, actor aliases and policy details stay local. The JSON report adds `model_explanation`. Severity and exit thresholds come from local rules. Use `scan` for a fully offline review.

A Python host can call `shadow_ai.explain(report, allow_hosted=True)` after `scan` or `scan_jsonl`. Leave `allow_hosted` false for a trusted local endpoint. The model's advice cannot change the report.

## Review the model request itself

**Ask a model to review AI usage. Will the detector flag the reviewer itself?**

Run the live demo to make one real model request. The detector checks the outgoing prompt and the destination against a fictional company's policy. You see the reply, the decision about that call and the evidence behind the original report.

Shadow AI Detector is also a Python library and CLI for reviewing exported activity. It checks approvals by tool, team and workspace. It flags sensitive submissions even when someone used an approved tool.

[Run the live demo](#run-the-live-demo) · [Review your logs](#review-your-logs) · [Use the library](#use-the-library) · [Evidence and limits](HOW_IT_WORKS.md)

## Run the live demo

Use Python 3.12 or newer. Choose a running local model or a hosted provider. For example, with [Ollama](https://docs.ollama.com/api/openai-compatibility) running locally, the following commands use [Llama 3.2 1B](https://ollama.com/library/llama3.2:1b). Skip the download if you already have the model.

```sh
git clone https://github.com/vais-hnav/shadow-ai-detector.git
cd shadow-ai-detector
ollama pull llama3.2:1b
AI_MODEL=ollama/llama3.2:1b python3 -m shadow_ai demo
```

Already configured a model in your shell or a private `.env` file? Run `python3 -m shadow_ai demo`. Each invocation, including `demo --json`, makes a fresh request. **Hosted calls may cost money.** Missing configuration or a failed request stops the demo. There is no recorded fallback.

| Provider | `AI_MODEL` | Additional settings |
| --- | --- | --- |
| [Ollama](https://docs.ollama.com/api/openai-compatibility) | `ollama/MODEL_TAG` | Uses the local server on port 11434 |
| [Gemini](https://ai.google.dev/gemini-api/docs/openai) | `gemini/MODEL_ID` | `GEMINI_API_KEY` |
| [OpenAI](https://developers.openai.com/api/reference/resources/chat/subresources/completions/methods/create) | `openai/MODEL_ID` | `OPENAI_API_KEY` |
| Another Chat Completions server | `custom/MODEL_ID` | `AI_BASE_URL` ending in the API prefix such as `/v1`, and `AI_API_KEY` if required |

Replace `MODEL_ID` or `MODEL_TAG` with an available chat model. In a source checkout, use [`.env.example`](.env.example) as a template. Keep keys out of Git. Use shell variables for an installed package. The shell's model selection takes priority. For a custom endpoint keep its model, URL and key together in the same source. Only loopback endpoints can use plain HTTP. Older `DEMO_MODEL`, `DEMO_BASE_URL` and `DEMO_API_KEY` settings also work.

### What to look for

1. **The reply** comes from your model. The prompt contains fixed instructions and four counts from [ten fictional records](shadow_ai/examples/events.jsonl). No event rows or employee identifiers enter the prompt. The model's prose can be wrong. It cannot change any detector decision.
2. **The live call** gets a separate policy check. A local Ollama endpoint is absent from [Oak's catalog](shadow_ai/examples/policy.toml), so the detector reports unauthorized use under that fictional policy. OpenAI's API needs team and workspace evidence that the demo lacks, so approval is unverified. Replace Oak's sample approvals before assessing a real organization.
3. **The original report** stays at six recorded sends. Two were unauthorized, three carried sensitive signals, and one counted toward both. The new API call stays outside those totals.

Use `demo --json` for a machine-readable result. The live fields are `model_explanation` and `live_call`. The sample report's `activity`, `inventory` and `summary` match an independent local scan.

## Check the fictional evidence

Sam submitted a confidential file to ChatGPT twice. Only the first upload used a personal workspace. The same hostname tells you very little about which submission broke policy.

| Source line | Evidence | Review |
| --- | --- | --- |
| 3 | Sam sent a confidential upload to a personal workspace | Critical. Unauthorized use and possible exposure |
| 4 | Sam sent a confidential upload to the managed workspace | High. Possible exposure |
| 5 | The gateway blocked Jo's confidential upload | Recorded as blocked. No send counted |
| 6 | Jo sent a prompt to an unapproved tool. The classifier reported no sensitive labels | Medium. Unauthorized use |
| 7 | Local inspection found an email address in an approved API call | High. Possible exposure |
| 8 | The log omitted the workspace and content evidence | Verify approval. Sensitivity remains unknown |
| 9 | A gateway classified a new service as AI. The transfer outcome is unknown | Verify delivery before counting the submission |

To inspect just the bundled evidence locally, use the same command that processes your exports.

```sh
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
| 0 | Live demo completed, or scan completed below the requested threshold. Findings may still exist |
| 1 | The live model request failed or at least one finding met `--fail-on low`, `medium`, `high` or `critical` |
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

The tests run without keys. They use simulated model replies to check the request boundary and failures. They also compare the sample report with a local scan, check file and stdin equivalence, and test policy decisions, malformed records and output privacy. Run the live demo separately to verify your provider.
