# How Shadow AI Detector reaches a decision

A single event can raise two independent questions. Was the actor allowed to use the service in that workspace? Was there evidence of sensitive data in a submission? The first answer depends on policy. The second depends on the transfer record and its content evidence.

## What happens during a live run

The [demo](shadow_ai/demo.py) has no file or prompt arguments. It first runs the local detector over the bundled data. It sends fixed instructions and the four resulting totals to your configured model in a single Chat Completions request. The client adds your model ID and any required authorization header. A provider can retain the request under its own terms. The model cannot invoke tools or change the detector's decisions.

After a complete reply, the demo records the request start time in UTC and reviews that API call separately. It checks the destination host from the request configuration and inspects the exact outgoing prompt for sensitive patterns. The host supplied no verified team or workspace. The demo knows it contacted a model, so it marks the destination as AI even when the catalog has no match. Local IP addresses and single-label hosts use an unlisted placeholder because the catalog expects DNS names.

In JSON, `live_call` is a separate one-record review. Its line number and aliases are independent of the fictional batch. Only the provider type and catalog name or alias identify the destination. `model_explanation` is the model's own text. Treat it as untrusted advice. The model never scores the original evidence.

A failed request returns an error without a successful report. The provider might already have received the prompt, so the client never retries automatically. Running `scan` reads the specified policy and events locally and makes no model request.

## Prepare the events

Use UTF-8 JSON Lines with one object per line, no blank lines and at most 1 MiB per line including its terminator. A scan applies one policy to the whole batch. Split organizations and policy periods before scanning. Correlate duplicate observations from different systems upstream. Repeated IDs stop the scan.

```json
{"id":"gw-207","at":"2026-03-10T09:02:00Z","actor":"u7","host":"chatgpt.com","workspace":"personal","action":"upload","outcome":"sent","labels":["confidential"]}
```

| Field | Supply |
| --- | --- |
| `id` | Unique event identifier within this batch |
| `at` | UTC timestamp like `2026-03-10T09:02:00Z`, optionally with 1 to 6 fractional digits before `Z` |
| `actor` | Stable identifier within the batch. Prefer a pseudonymous ID |
| `host` | ASCII DNS hostname. Remove scheme, port, path, query and fragment upstream |
| `action` | `visit` for contact with a site, or `prompt`, `upload` or `api_call` for an outbound submission |
| `outcome` | Required for submissions. Use `sent`, `blocked` or `unknown`. Omit for visits |
| `team`, `workspace` | Optional verified scope IDs. Omit missing facts |
| `ai` | Optional boolean. Use `true` when a trusted source independently identifies the destination as AI |
| `labels` | Optional array of sensitive categories reported for the outbound content. Omit for visits |
| `text` | Optional nonblank outbound text, accepted with explicit inspection enabled. Omit for visits |

Identifiers start with an ASCII letter or digit. They can contain letters, digits, `.`, `_`, `:`, `@` and `-`, up to 128 characters. Unknown fields, duplicate JSON keys, nulls and unsupported label names cause an error. For a Python iterable, pass a dictionary per event. The in-memory text limit is 1,048,576 characters.

### Choose the action from the evidence

- A DNS observation or page view supports `visit` at most. A background connection can have the same appearance. Keep an ordinary request for a list of models out of `api_call`.
- For `sent`, require a record that the outbound submission left the controlled boundary. A response error alone cannot tell you whether the request body was transmitted.
- Use `blocked` when the control prevented transmission. Use `unknown` when you can identify an attempted submission but cannot establish delivery.
- Join labels and identity evidence to the exact event. If a team or workspace cannot be verified, omit it. A user-supplied workspace name can mislead the detector.

## Set the policy

The [example policy](shadow_ai/examples/policy.toml) doubles as an editable catalog. Keep denied tools in the catalog. Removing a tool also removes its host matches.

```toml
version = 1

[tools.assistant]
hosts = ["writer.example", "write.example"]
approved = true
teams = ["engineering", "support"]
workspaces = ["managed"]

[tools.search]
hosts = ["search.example"]
approved = false
```

Use at most 256 KiB of UTF-8 TOML. Each tool name is a lowercase ASCII letter followed by up to 31 lowercase letters, digits, underscores or hyphens. Tool names appear in reports. Each tool needs a nonempty `hosts` array and a boolean `approved` value.

1. Match the entire hostname after lowercasing and removing one final dot. Each host belongs to one tool. Wildcards are rejected. Add subdomains individually. A matching catalog entry wins even if `ai` is false.
2. If a host is absent and `ai` is true, treat it as unapproved. Group repeated occurrences under a report-local alias such as `AI-1`. Other absent hosts only increment `unmatched`. Use the source line to investigate a new service before adding it.
3. For an approved tool, each supplied restriction must match. A match to any listed team and any listed workspace qualifies. Comparisons are case-sensitive. Omit a restriction to allow every value in that dimension. Empty arrays are invalid. A denied tool cannot have scopes.
4. Any known mismatch means `unapproved`, even when another fact is missing. Otherwise missing required evidence means `unverified`. Only a complete match means `approved`.

The sample separates web and API approvals. Check the hosts against your own traffic as services change. Useful references include [ChatGPT](https://help.openai.com/en/articles/9125172-the-chatgpt-home-page) and the [OpenAI API](https://developers.openai.com/api/docs), [Claude](https://support.claude.com/en/articles/8114487-what-interfaces-can-i-use-to-access-claude) and its [Messages API](https://platform.claude.com/docs/en/build-with-claude/working-with-messages), [Gemini](https://support.google.com/gemini/answer/14886647) and its [API examples](https://ai.google.dev/gemini-api/docs/safety-settings), [Perplexity](https://www.perplexity.ai/) and its [API overview](https://docs.perplexity.ai/docs/getting-started/overview), and [Microsoft Copilot](https://support.microsoft.com/en-us/microsoft-365-copilot/troubleshoot-content-copilot-app). The sample covers selected hosts only. Shared infrastructure, private relays and offline models can escape a host catalog.

## Assess the submission

Map upstream results to one or more of `confidential`, `credentials`, `financial`, `health`, `personal_data` and `source_code`. An empty array records a completed check with no sensitive label. An absent field means the upstream result is unavailable.

If you enable `--inspect-text`, the detector looks for email-like addresses, credential assignments or bearer values, PEM private key headers and plausible payment card numbers. The card check accepts 13 to 19 consecutive digits or common 4-4-4-4 and 4-6-5 groupings with spaces or hyphens. It checks the Luhn checksum and rejects repeated single digits. All matches are heuristics. A sample credential can trigger one, while proprietary source code, obfuscation or a photograph can evade them. The detector never opens an uploaded file. Supply its classification or authorized extracted text.

A signal from either source sets `assessment` to `sensitive`. The other states are `no_signal` when checks found nothing, `unassessed` when neither source was available, and `not_applicable` for visits. An empty list in `labels` or `patterns` means that check ran. JSON `null` means it did not run.

## Read the report

`report.activity` holds AI observations in input order. `report.findings` selects flagged observations, highest severity first and in source order for ties. Each observation contains a one-based source line, timestamp, actor alias, tool, action, outcome, authorization, policy reason, evidence categories, assessment, flags and severity. A visit has a null outcome. Its policy status describes the destination and available scope facts.

| Transfer | Approval | Sensitive signal | Flags | Priority |
| --- | --- | --- | --- | --- |
| Sent | Unapproved | Yes | `unauthorized_use` and `potential_exposure` | Critical |
| Sent | Approved | Yes | `potential_exposure` | High |
| Sent | Unverified | Yes | `unverified_use` and `potential_exposure` | High |
| Sent | Unapproved | No or unavailable | `unauthorized_use` | Medium |
| Sent | Unverified | No or unavailable | `unverified_use` | Low |
| Unknown | Any | Yes | `check_transfer` | Medium |
| Unknown | Unapproved or unverified | No or unavailable | `check_transfer` | Low |
| Blocked, visit or remaining cases | Any | As recorded | None | None |

`--json` serializes `report.to_dict()`. Version 1 includes `summary`, `inventory` by tool and `activity`. Filter activity on nonempty `flags` for review. Each flagged event counts once in `flagged_events`. A single event can contribute to multiple flag totals. The sum of visits, blocked, sent, unknown outcomes and unmatched records equals the input count. `sent_unassessed` is a subset of sent.

For follow-up, verify the scope in the identity system and the transfer outcome in the gateway or application log. Check the classification against your data-handling rules. A possible exposure is a reason to investigate. The detector has no evidence of subsequent access or retention.

## Data handling and limits

The report uses actor aliases in order of first AI activity, starting with `U01` for every scan. It omits original actor and event IDs, raw hosts, teams, workspaces, text and matched values. Timestamps, tool names, categories and line numbers can still be identifying. Limit access to the report and the original export. Source data passes through process memory and remains wherever the caller stored it.

The scanner reads JSONL one line at a time and retains IDs, alias mappings and AI observations for the batch. Memory grows with the batch. Bound the number of records upstream. Input errors stop the batch before report output. Correct the source mapping and rerun. No cross-batch deduplication, live monitoring or policy enforcement occurs.
