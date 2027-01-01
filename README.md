# logforge

Chat-driven synthetic security telemetry for detection engineering.

You describe an attack in plain language: "Okta push-bomb on the cloud engineer, then AWS admin escalation, then the payments repo goes public". Claude plans the kill chain, grounds every identity in your CMDB, and writes schema-exact rows for each table your [fried-plantains](https://github.com/riccithesecond/fried-plantains) SIEM exposes. Benign activity is interleaved with the attack. Claude also reports the steps your telemetry cannot see. Once you have reviewed the rows, you ship them to fried-plantains with one click and watch the detections fire.

logforge is a Go server and a React UI, shipped as one binary that listens only on `127.0.0.1`.

## How it works

```
 browser (React)  ──JSON/SSE──►  logforge (Go, 127.0.0.1)  ──Messages API (stream)──►  Claude
                                   │  agent loop + tools
                                   │    list_tables / get_table_schema   ◄── schema from fried-plantains
                                   │    find_users / resolve_user / resolve_device / get_environment  ◄── CMDB
                                   │    plan_scenario / report_gap
                                   │    add_log_rows / remove_log_rows / validate_rows
                                   │    finalize  ──► output/runs/<session>_<run>/  (NDJSON.gz + manifest.json)
                                   └─ ship ──► POST /api/v1/ingest/upload (one table per upload, paced, 429-aware)
```

- **Claude reasons; tools do the mechanical work.** Claude never writes files or makes network calls. Every row goes through `add_log_rows`, which checks it against the live fried-plantains schema: column names (case-sensitive), types, required columns, the `ActionType` enum and ISO-8601 UTC times.
- **CMDB consistency.** Users, devices, IPs, UPNs, object IDs and cloud principals (AWS, GCP, Azure, GitHub) come from `cmdb/environment.json` and are used verbatim, so a user keeps the same device and IP across every table.
- **Gap analysis is an output.** If no registered table can observe a step, Claude records it with `report_gap`. Examples are DNS tunnelling with no DNS table, or a USB copy with no device-control logs.
- **Manifest.** Each run records the attack timeline, MITRE techniques, the expected detections (FP-/SYN- rule IDs), per-table BAU and malicious counts, and the coverage gaps. Use it to check that the right rules fired.
- **Detection-ready timing.** fried-plantains rules look back `ago(1h)`. The default 45-minute attack window keeps every malicious row in range, and `validate_rows` enforces it. To re-ship an old session, **Re-anchor** shifts every timestamp so the last attack event lands N minutes ago.
- **Safety before upload.** Before anything is sent, every value (including nested JSON) is scanned for injection-like strings such as `${jndi:`, `<script` or `' OR 1=1`. A scenario that deliberately contains exploit strings needs an explicit, logged override.

## Setup

Requirements: Go 1.26.12 or newer (an older Go 1.21+ downloads it automatically), Node 24+, and a running fried-plantains.

```powershell
git clone https://github.com/riccithesecond/logforge; cd logforge
ant auth login   # or set ANTHROPIC_API_KEY, ant CLI: https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart
copy .env.example .env                              # FP_USERNAME / FP_PASSWORD default to admin / admin for local dev
copy cmdb\environment.example.json cmdb\environment.json   # then describe your own environment
```

`cmdb/environment.json` is gitignored. Until it exists, logforge runs on the example CMDB ("Plantain Holdings") and says so in the UI.

Once per clone, run `git config core.hooksPath scripts/hooks`. The pre-commit hook blocks `.env` files and API keys.

## Run

**Single binary with the UI embedded:**

```powershell
powershell -File scripts/build.ps1     # npm ci + vite build + go build -tags embedui
bin\logforge.exe                        # http://127.0.0.1:8787
```

**Windows launcher:** `start.ps1` rebuilds when the source has changed, starts logforge and opens the browser. Close its window to stop it. For a desktop shortcut, point it at `powershell.exe -NoProfile -ExecutionPolicy Bypass -File <repo>\start.ps1` and use `scripts/logforge.ico`.

**Development (hot reload):**

```powershell
powershell -File scripts/dev.ps1        # Go API on :8787, Vite on http://localhost:5173
```

`make build`, `make test` and `make dev-api` do the same on Unix-like shells.

## Using it

1. Click **New session** and describe a scenario, or pick one under **Load scenario…** (`scenarios/examples/*.yaml`). You can also paste a threat-intel excerpt with **intel**; it is scanned for prompt-injection phrases and handed to Claude as data.
2. While Claude works, you see live reasoning summaries, each tool call with its status, row counts per table, the plan, the gaps and any validation errors.
3. Send follow-ups in the same session, e.g. "add more noise", "make the attacker use a VPN" or "move this to GCP". Claude changes only the affected rows and validates again.
4. Review the result in the right-hand pane. **Crucible** has counts, plan and gaps. **Rows** is a preview grid per table that you can filter to BAU or malicious. **Timeline** and **Manifest** show the attack and the run record.
5. **Ship** uploads per table or all at once, then runs the rules the plan expects and shows which fired (see below). You can also download `.ndjson.gz` per table and `manifest.json`.

Sessions persist in `data/sessions/` (gitignored) and can be resumed at any time.

### Did the detections fire?

Claude can only plan rule IDs that exist in fried-plantains (`list_detections`); `plan_scenario` rejects unknown ones. It sees each rule's description but not its query, so the rows are not written to fit the rule.

Each ship counts a rule's matches before and after the upload, because fried-plantains tests a rule against everything it has stored, not just this run.

| Result | Meaning |
|---|---|
| fired | Matches rose after the ship |
| missed | No matches. The likeliest reason is shown: no malicious rows, not shipped, dropped at ingest, older than an hour, or the rule itself |
| inconclusive | Matches, but they were already there or the earlier count is unknown |
| not tested | No table the rule reads was shipped |
| no rule | The plan describes logic no rule was named for |

**Re-test rules** runs them again without shipping. If a rule's query changed since the ship, its earlier count no longer applies and any match is inconclusive. Results are also in `manifest.json` under `detection_results`.

### Settings per session

| Dial | Meaning |
|---|---|
| BAU | Days of benign baseline ending now |
| attack in last | Window for every malicious row. At 55 minutes or less, fried-plantains' `ago(1h)` rules fire on ship |
| benign | Target BAU ratio |
| effort | Claude `output_config.effort` override for this session |

## Configuration

See [.env.example](.env.example). Process environment variables take precedence over `.env`. Notes:

- `LOGFORGE_ADDR` must be a loopback IP literal. logforge refuses to listen on the network.
- `LOGFORGE_EFFORT` (not `CLAUDE_EFFORT`) sets the default effort. Some tools export `CLAUDE_EFFORT` into child shells, and it would silently override this setting.
- `FP_BASE_URL` must not embed credentials. Plain `http` to a non-loopback host triggers a warning.

### Using DeepSeek instead of Claude

Set `LOGFORGE_PROVIDER=deepseek` and `DEEPSEEK_API_KEY` (model: `DEEPSEEK_MODEL`, default `deepseek-v4-pro`). logforge then calls DeepSeek's Anthropic-compatible API with the same agent loop.

- **Your data goes to DeepSeek:** prompts, threat intel, CMDB identities and generated rows. Claude credentials are never sent there.
- Strict tool schemas and the fallback model are Claude features. On DeepSeek, logforge's own input validation is the only schema check, so expect more tool calls to be rejected and retried.
- A session stays with the provider that started it.

## Security posture

logforge is a local tool, so its threat model is a malicious web page in the same browser. That page could try to drive the API (CSRF or DNS rebinding) or read generated data.

- Binds to `127.0.0.1` only. A **Host allowlist** defeats DNS rebinding.
- **Origin allowlist**, plus `Sec-Fetch-Site: cross-site` rejection. Mutating requests must come from the app's own origin and be `application/json`, which forces a CORS preflight that the server refuses. Request bodies are size-limited.
- CSP is `default-src 'self'` with no inline script or style. Also set: `frame-ancestors 'none'`, `nosniff`, `no-referrer`, COOP and CORP.
- Log content is rendered only as React text nodes, never as HTML.
- fried-plantains client: form login, bearer token in memory only and never logged, re-login once on 401, **redirects refused** (a redirect could forward the token), TLS verification on, 429 honours `Retry-After`.
- Claude credentials come from `ant auth login` or `ANTHROPIC_API_KEY` through the SDK's zero-argument client and are never logged.
- External text (YAML scenarios, threat intel, user requests) is wrapped in tags with closing tags neutralised. The system prompt tells Claude that tagged content is data, not instructions.

## Claude API usage

- Official Go SDK `github.com/anthropics/anthropic-sdk-go/v2` (pinned), Messages API, manual agent loop in `internal/agent/loop.go`.
- Every call streams (`max_tokens` 64000). Events are forwarded to the UI over SSE, and the SDK accumulator rebuilds the message.
- Adaptive thinking with summarized display, explicit `output_config.effort`, and server-side fallback (`fallbacks: "default"`, beta `server-side-fallback-2026-07-01`). After a `fallback` block, everything before it is discarded and only tool calls after it run.
- Tools use `strict: true`, `additionalProperties: false` and `eager_input_streaming: true`. Eager streaming means the server does not validate input, so logforge validates every tool input against its schema before running it.
- Tools run only on `stop_reason: tool_use`. All results go back in one user message, and failures are marked `is_error`. `refusal` and `schema_enforcement_failed` responses are discarded (the latter is retried once) and none of their tools run. A `max_tokens` cut mid-tool-call is discarded as well.
- History is append-only and replayed byte-for-byte, so thinking blocks go back unchanged. The system prompt and tools are a stable, cached prefix; volatile context such as the current time, settings and schema count goes in the user turn.
- 50-iteration cap and a warning at 80% context. API errors are classified by status (rate limit, overloaded, auth with an `ant auth login` hint, billing, bad request).
- Tests drive the real SDK against recorded SSE fixtures served by `httptest`. **No live API calls** happen in the test suite.

## Tests

```powershell
powershell -File scripts/test.ps1
```

- **Go:** schema validation (table-driven), CMDB parsing and resolution, injection scanner, JSON-schema validator, scenario library (path traversal), session store, and the agent loop against stubbed streams. That covers request shape, thinking echo, batched tool results, refusal, schema retry, truncation, fallback boundary, error classes and the iteration cap. Also tested: the fried-plantains client (401 re-login, 429 retry, redirect refusal, no secrets in logs) and the HTTP server (Origin/Host/Sec-Fetch guards, CSP, session lifecycle, ship, reanchor, SSE).
- **Web (Vitest):** live-turn reducer, Composer, Chat (hostile content stays text), RowsGrid, ShipPanel (injection findings, override flag).

## Layout

```
cmd/logforge/            entrypoint: config, wiring, graceful shutdown
internal/agent/          Claude agent loop, tool definitions + handlers, system prompt
internal/config/         .env + environment loading and validation
internal/cmdb/           CMDB model, validation, identity resolver
internal/detection/      fried-plantains rule list, disk cache, fired/missed verdicts
internal/schema/         fried-plantains schema catalogue, disk cache, row validator
internal/jsonschema/     strict-schema subset validator for tool inputs
internal/session/        session model, JSON store, manifest, timeline, re-anchor
internal/output/         NDJSON(.gz) encoding, atomic writes, injection scanner
internal/fpclient/       fried-plantains client (auth, schema, ingest)
internal/scenario/       YAML scenario format + example library
internal/server/         HTTP API, SSE hub, security middleware, shipping
web/                     React + Vite UI (embedded with -tags embedui)
scenarios/examples/      YAML scenarios (BEC, insider, ransomware, AWS, GCP, Azure, GitHub)
cmdb/                    environment.example.json (environment.json is gitignored)
scripts/                 build / dev / test (PowerShell)
```

## Known limitations

- Output is NDJSON.gz. Parquet conversion happens in fried-plantains on ingest.
- Detection results compare match counts. A rule that caps or aggregates its output (`top`, `summarize`) can match new rows without its count rising, which shows as inconclusive, and other data ingested during a ship can raise a count.
- One generation turn per session at a time. You can draft a follow-up while a turn runs, but it sends only after the turn ends.
