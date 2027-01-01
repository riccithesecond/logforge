# logforge — CLAUDE.md

logforge is a chat-driven synthetic security-log generator. A Go server (`cmd/logforge`, `internal/...`) runs a Claude agent loop and serves a React + Vite + strict TypeScript UI (`web/`). The output feeds the fried-plantains SIEM (`../fried-plantains`, API at `FP_BASE_URL` + `/api/v1`). Read README.md for architecture and usage.

## Stack (locked)

| Layer | Technology |
|---|---|
| Server | Go 1.26 stdlib `net/http` (no web framework) |
| Claude | `github.com/anthropics/anthropic-sdk-go/v2` (pinned), Beta Messages API, manual loop |
| YAML | `go.yaml.in/yaml/v3` |
| UI | React 19 + Vite + TypeScript (strict), plain CSS, @fontsource fonts |
| Tests | `go test` (table-driven, httptest), Vitest + Testing Library |

## Non-negotiables

- **Listen on loopback only.** Keep the Host allowlist, Origin allowlist, Sec-Fetch-Site check, JSON-only mutations and the CSP in `internal/server/middleware.go`. New endpoints go through `guard()`.
- **No live Claude calls in tests.** Use the SSE fixtures in `internal/agent/loop_test.go` (`option.WithBaseURL` + `httptest`).
- **Claude API rules** (see `internal/agent/loop.go`):
  - Stream every call. Run tools only on `tool_use` and send all results in one user message; failures get `is_error`.
  - Discard `refusal`, `schema_enforcement_failed` and truncated tool calls.
  - Use adaptive thinking (summarized) and an explicit effort setting.
  - Never set `budget_tokens`, `temperature`, a forced `tool_choice` or prefill.
  - History is append-only and replayed byte-for-byte.
  - Server-side fallback stays on, and blocks before a `fallback` block are dropped.
- **DeepSeek is an explicit option** (`LOGFORGE_PROVIDER=deepseek`, `internal/agent/deepseek.go`). Keep its differences in that file, build its client with `WithoutEnvironmentDefaults` so Claude credentials never reach it, and never select it from the presence of a key.
- **Tools.** Use `strict: true`, `additionalProperties: false` and eager input streaming. Every property is required; optional ones are typed `[T, "null"]`. Dynamic objects travel as JSON strings, because strict mode forbids open objects. Every input is validated with `internal/jsonschema` before its handler runs.
- **Schema is fried-plantains'.** Never hardcode table columns. Use `schema.Catalog` (live `GET /api/v1/schema/tables`, cached to `data/schema-cache.json`). Column names are case-sensitive.
- **Detection rules are fried-plantains'.** Never hardcode rule IDs; use `detection.Store`. Never show rule queries to Claude. Credit a ship with a detection only when matches rise above the pre-ship baseline.
- **CMDB first.** Internal identities come from `cmdb.Resolver`. `cmdb/environment.json` is gitignored; only the example is committed.
- **fried-plantains client.** Form login, token never logged, re-login once on 401, refuse redirects, keep TLS verification, pace uploads, honour 429 `Retry-After`.
- **Run the injection scan before any upload.** The override is explicit and recorded in the transcript.
- **Times are UTC** in ISO-8601 with a `Z` suffix. Malicious rows must fall inside the attack window; the default of 45 minutes keeps fried-plantains `ago(1h)` rules firing.
- **UI safety.** Render log content as React text only, with no `dangerouslySetInnerHTML`. All network calls go through `web/src/api/client.ts`. Interfaces are prefixed `I` and types `T`; no `any`.
- **Secrets.** Keep them in `.env` (gitignored) or come from `ant auth login`. Never log keys, tokens or passwords.

## Commands

```powershell
powershell -File scripts/test.ps1     # vet, go test, typecheck, vitest, audits
powershell -File scripts/dev.ps1      # API :8787 + Vite :5173
powershell -File scripts/build.ps1    # single binary with embedded UI -> bin/
```

Before adding a dependency, run `npm audit` / `govulncheck ./...` and pin exact versions.
