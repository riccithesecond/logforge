# logforge — next steps

Paused on 2026-12-31 after the Go + TypeScript rebuild. Builds and offline tests
pass; the items below are what is still open, roughly in order.

## 1. Verify against the real world (nothing here has run live yet)
- [ ] **Live Claude call.** The agent loop has only run against recorded
      responses. Needs credentials on this machine: `ant auth login`
      (Windows: `ant.exe` from github.com/anthropics/anthropic-cli/releases)
      or `ANTHROPIC_API_KEY`. Then run one small scenario end to end.
- [ ] **Real ship to fried-plantains.** One two-row table shipped to a
      scratch copy on 2026-12-31; not yet with a Claude-generated session.
      fried-plantains side is confirmed: `POST /api/v1/ingest/upload?table=<T>&source=mde_native`
      with an `.ndjson.gz` body works for Sentinel tables; max upload 500 MB;
      gzip detected by magic bytes. Check
      that the Ship tab's expected detections match what fried-plantains shows.
- [ ] Run the Go tests with the race detector (`go test -race ./...`).

## 2. Hardening
- [ ] Upgrade Go to >= 1.26.12 — govulncheck reports 23 standard-library
      findings on 1.26.4.
- [x] Check expected-detection IDs against the live rule list, and test them
      after each ship (`internal/server/verify.go`). Checked on
      2026-12-31 against a scratch fried-plantains with hand-written rows.
- [ ] Remember `LOGFORGE_EFFORT` (not `CLAUDE_EFFORT`, which this machine
      already sets to `medium`).

## 3. Detection validation loop (fried-plantains side already exists)
fried-plantains now has `detections/tests/{RULE_ID}/attack.json|benign.json`
fixtures, a harness (`backend/engine/detection_validator.py`) and a report
(`scripts/validate_detections.py`). logforge's part:
- [ ] **Fixture export.** From a session, export an attack + benign-lookalike
      pair in the fixture format (raw source shape preferred over mde_native,
      so fried-plantains' parsers get exercised). 33 rules still lack fixtures.
- [ ] **Nightly full check.** Ship tagged events (unique ID per test event)
      through the real ingest API, poll until the alert appears or a timeout,
      and report which stage lost the event: never generated, never ingested,
      parsed wrong, or rule missed.

## Optional
- [ ] Parquet output (dropped in the rebuild; fried-plantains converts NDJSON on ingest).
