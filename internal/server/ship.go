package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/riccithesecond/logforge/internal/agent"
	"github.com/riccithesecond/logforge/internal/fpclient"
	"github.com/riccithesecond/logforge/internal/output"
	"github.com/riccithesecond/logforge/internal/session"
)

// maxRowsPerUpload keeps each multipart body well under fried-plantains'
// upload cap and bounds the cost of a 429 retry.
const maxRowsPerUpload = 20_000

type shipResult struct {
	Table    string           `json:"table"`
	Rows     int              `json:"rows"`
	Written  int              `json:"written"`
	OK       bool             `json:"ok"`
	Error    string           `json:"error,omitempty"`
	Findings []output.Finding `json:"findings,omitempty"`
}

// handleShip uploads tables to fried-plantains, one table per upload (the
// ingest contract), scanning rows for injection-like strings first.
func (s *Server) handleShip(w http.ResponseWriter, r *http.Request) {
	sess := s.session(w, r)
	if sess == nil {
		return
	}
	if !s.fp.Configured() {
		writeErr(w, http.StatusPreconditionFailed, fpclient.ErrNotConfigured.Error())
		return
	}
	if s.isRunning(sess.ID) {
		writeErr(w, http.StatusConflict, "wait for generation to finish before shipping")
		return
	}
	var body struct {
		Tables []string `json:"tables"`
		// SkipInjectionScan is for scenarios that intentionally contain
		// exploit strings (e.g. a web-shell command line). The UI requires an
		// explicit confirmation and the override is recorded in the transcript.
		SkipInjectionScan bool `json:"skip_injection_scan"`
		// AllowUnvalidated ships tables that have not passed validate_rows.
		AllowUnvalidated bool `json:"allow_unvalidated"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !s.beginFP(sess.ID) {
		writeErr(w, http.StatusConflict, "a ship or detection test is already running for this session")
		return
	}
	defer s.endFP(sess.ID)
	for _, t := range body.Tables {
		if !validTable(w, t) {
			return
		}
	}

	cat := s.schemas.Current()
	type job struct {
		table string
		rows  []map[string]any
	}
	var jobs []job
	sess.Lock()
	tables := body.Tables
	if len(tables) == 0 {
		tables = sess.TableNames()
	}
	var problems []string
	for _, t := range tables {
		td, ok := sess.Tables[t]
		if !ok {
			problems = append(problems, t+": no rows")
			continue
		}
		if !td.Validated && !body.AllowUnvalidated {
			problems = append(problems, t+": not validated")
			continue
		}
		// Copy rows out so the upload runs without holding the session lock.
		src := sess.SortedRows(cat, t)
		rows := make([]map[string]any, len(src))
		for i, m := range src {
			cp := make(map[string]any, len(m))
			for k, v := range m {
				cp[k] = v
			}
			rows[i] = cp
		}
		jobs = append(jobs, job{t, rows})
	}
	runID := sess.RunID(s.now())
	if body.SkipInjectionScan {
		sess.AddEntry(session.Entry{Kind: "notice", Text: "Injection scan skipped for this ship by explicit user override."})
	}
	sess.Unlock()
	if len(problems) > 0 {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "some tables cannot be shipped", "problems": problems})
		return
	}
	if len(jobs) == 0 {
		writeErr(w, http.StatusBadRequest, "nothing to ship")
		return
	}

	// Scan everything before uploading anything: a partial ship is harder to
	// reason about than none.
	if !body.SkipInjectionScan {
		var flagged []shipResult
		for _, j := range jobs {
			if f := output.ScanRows(j.rows, 20); len(f) > 0 {
				flagged = append(flagged, shipResult{Table: j.table, Rows: len(j.rows), Error: "injection-like patterns found", Findings: f})
			}
		}
		if len(flagged) > 0 {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": "rows contain injection-like patterns; review them or ship with the scan override", "results": flagged})
			return
		}
	}

	// Detach from the request: uploads are spaced for rate limiting and must
	// not be abandoned half-way because the browser navigated.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	// Count what the expected rules match before uploading: only a rise can be
	// credited to this ship.
	sess.Lock()
	hasPlan := sess.Plan != nil
	sess.Unlock()
	var detections []session.DetectionResult
	if hasPlan {
		rules := s.currentRules(ctx)
		sess.Lock()
		detections = expectedDetections(sess.Plan, rules, cat)
		sess.Unlock()
		shipping := map[string]bool{}
		for _, j := range jobs {
			shipping[j.table] = true
		}
		s.measureBaselines(ctx, detections, shipping)
	}

	var results []shipResult
	for _, j := range jobs {
		res := shipResult{Table: j.table, Rows: len(j.rows), OK: true}
		s.hub.publish(sess.ID, agent.Event{Type: "ship_progress", Data: map[string]any{"table": j.table, "state": "uploading", "rows": len(j.rows)}})
		for start := 0; start < len(j.rows); start += maxRowsPerUpload {
			end := min(start+maxRowsPerUpload, len(j.rows))
			gz, err := output.NDJSONGzip(j.rows[start:end])
			if err == nil {
				var ir *fpclient.IngestResult
				ir, err = s.fp.Upload(ctx, j.table, session.OutputFileName(j.table, runID), gz)
				if err == nil {
					res.Written += ir.TablesWritten[j.table]
				}
			}
			if err != nil {
				res.OK = false
				res.Error = safeFPError(err)
				var se *fpclient.StatusError
				if errors.As(err, &se) && se.StatusCode == http.StatusTooManyRequests {
					res.Error = fmt.Sprintf("%s — ship the remaining tables again in a minute", se.Error())
				}
				s.log.Warn("ship failed", "table", j.table, "err", err)
				break
			}
		}
		state := "done"
		if !res.OK {
			state = "failed"
		}
		s.hub.publish(sess.ID, agent.Event{Type: "ship_progress", Data: map[string]any{"table": j.table, "state": state, "written": res.Written, "error": res.Error}})
		results = append(results, res)
	}

	stored := map[string]bool{}
	for _, r := range results {
		if r.Written > 0 {
			stored[r.Table] = true
		}
	}
	if len(stored) > 0 {
		s.evaluate(ctx, detections, stored)
	}

	sess.Lock()
	for _, r := range results {
		sess.Ships = append(sess.Ships, session.ShipRecord{Table: r.Table, Rows: r.Rows, Written: r.Written, OK: r.OK, Error: r.Error, At: s.now().UTC()})
	}
	if len(stored) > 0 {
		explainMisses(detections, sess, cat, s.now())
		sess.Detections = mergeDetections(detections, sess.Detections)
	}
	sess.Touch(s.now())
	_ = s.store.SaveLocked(sess)
	sess.Unlock()

	code := http.StatusOK
	for _, r := range results {
		if !r.OK {
			code = http.StatusMultiStatus
		}
	}
	writeJSON(w, code, map[string]any{"results": results})
}
