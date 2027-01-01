package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/riccithesecond/logforge/internal/detection"
	"github.com/riccithesecond/logforge/internal/fpclient"
	"github.com/riccithesecond/logforge/internal/schema"
	"github.com/riccithesecond/logforge/internal/session"
)

const ruleTestTimeout = 45 * time.Second

// refreshRules pulls the live rule list into the store.
func (s *Server) refreshRules(ctx context.Context) error {
	list, err := s.fp.FetchDetections(ctx)
	if err != nil {
		return err
	}
	rules, err := detection.Index(list)
	if err != nil {
		return err
	}
	if err := s.rules.Replace(rules, s.now()); err != nil {
		s.log.Warn("detection rule cache write failed", "err", err)
	}
	return nil
}

// currentRules prefers a live list, because rules are edited between ships,
// and falls back to the cached one.
func (s *Server) currentRules(ctx context.Context) *detection.Catalog {
	rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := s.refreshRules(rctx); err != nil {
		s.log.Warn("detection rule refresh failed; using the cached list if present", "err", err)
	}
	return s.rules.Current()
}

// expectedDetections turns the plan into one unevaluated result per rule, plus
// one per step expectation that names no rule. Caller holds the session lock.
func expectedDetections(plan *session.Plan, rules *detection.Catalog, cat *schema.Catalog) []session.DetectionResult {
	if plan == nil {
		return nil
	}
	var out []session.DetectionResult
	index := map[string]int{}
	add := func(key, step string, r session.DetectionResult) {
		i, ok := index[key]
		if !ok {
			i = len(out)
			index[key] = i
			out = append(out, r)
		}
		if !slices.Contains(out[i].Steps, step) {
			out[i].Steps = append(out[i].Steps, step)
		}
	}
	for _, st := range plan.Steps {
		for _, text := range st.ExpectedDetections {
			ids := detection.Expected(text)
			if len(ids) == 0 && strings.TrimSpace(text) != "" {
				add("text:"+text, st.StepID, session.DetectionResult{Name: text, Status: detection.NoRule, Detail: "the plan names no fried-plantains rule for this"})
			}
			for _, id := range ids {
				r := session.DetectionResult{RuleID: id, Status: detection.Untested}
				if rules == nil {
					r.Status, r.Detail = detection.Errored, "the fried-plantains rule list could not be loaded"
				} else if rule, ok := rules.Rules[id]; !ok {
					r.Status, r.Detail = detection.Errored, "fried-plantains has no rule with this id"
				} else {
					r.Name, r.Severity, r.QueryHash = rule.Name, rule.Severity, rule.QueryHash()
					r.Tables = rule.Tables(cat.Names())
					r.Disabled = !rule.Enabled
				}
				add(id, st.StepID, r)
			}
		}
	}
	return out
}

// reads reports whether the rule reads any of tables. A rule whose tables
// could not be worked out is assumed to.
func reads(r session.DetectionResult, tables map[string]bool) bool {
	if len(r.Tables) == 0 {
		return true
	}
	return slices.ContainsFunc(r.Tables, func(t string) bool { return tables[t] })
}

func testable(r session.DetectionResult) bool { return r.Status == detection.Untested }

func (s *Server) testRule(ctx context.Context, id string) (int, error) {
	tctx, cancel := context.WithTimeout(ctx, ruleTestTimeout)
	defer cancel()
	return s.fp.TestDetection(tctx, id)
}

// measureBaselines counts each rule's matches before anything is uploaded.
func (s *Server) measureBaselines(ctx context.Context, results []session.DetectionResult, shipping map[string]bool) {
	for i := range results {
		r := &results[i]
		if !testable(*r) || !reads(*r, shipping) {
			continue
		}
		n, err := s.testRule(ctx, r.RuleID)
		if err == nil || emptyTableError(err) {
			r.Baseline = &n
			continue
		}
		s.log.Warn("detection baseline failed", "rule", r.RuleID, "err", err)
	}
}

// emptyTableError recognises fried-plantains' answer for a rule over a table
// that has never held data: its view does not exist yet, so the query fails
// with a 400. Nothing stored means nothing matched. A timeout is also a 400
// and says nothing about matches, hence the exact wording.
func emptyTableError(err error) bool {
	var se *fpclient.StatusError
	return errors.As(err, &se) && se.StatusCode == http.StatusBadRequest && strings.HasPrefix(se.Detail, "Query execution failed")
}

// evaluate tests every rule that reads one of the shipped tables.
func (s *Server) evaluate(ctx context.Context, results []session.DetectionResult, shipped map[string]bool) {
	for i := range results {
		r := &results[i]
		if !testable(*r) {
			continue
		}
		if !reads(*r, shipped) {
			r.Detail = "not shipped: " + strings.Join(r.Tables, ", ")
			continue
		}
		n, err := s.testRule(ctx, r.RuleID)
		at := s.now().UTC()
		r.TestedAt = &at
		if err != nil {
			s.log.Warn("detection test failed", "rule", r.RuleID, "err", err)
			r.Status, r.Detail = detection.Errored, safeFPError(err)
			if emptyTableError(err) {
				var empty []string
				for _, t := range r.Tables {
					if !shipped[t] {
						empty = append(empty, t)
					}
				}
				if r.Detail = "the rule's query fails in fried-plantains although its tables have data, so it can never fire"; len(empty) > 0 {
					r.Detail = "the rule's query failed; fried-plantains may have no data yet in " + strings.Join(empty, ", ")
				}
			}
			continue
		}
		r.Matches = n
		r.Status = detection.Judge(r.Baseline, n)
		if r.Status == detection.Inconclusive {
			r.Detail = "matches, but the count before shipping is unknown"
			if r.Baseline != nil {
				r.Detail = fmt.Sprintf("already had %d matches before shipping", *r.Baseline)
			}
		}
	}
}

// explainMisses adds the likeliest reason a rule stayed quiet, checking the
// pipeline in order: generated, shipped, ingested, recent enough, and only
// then the rule itself. Caller holds the session lock.
func explainMisses(results []session.DetectionResult, sess *session.Session, cat *schema.Catalog, now time.Time) {
	last := map[string]session.ShipRecord{}
	for _, r := range sess.Ships {
		last[r.Table] = r
	}
	latest := map[string]time.Time{}
	for _, ev := range sess.Timeline(cat) {
		if ts, err := schema.ParseUTC(ev.Time); err == nil && ts.After(latest[ev.Table]) {
			latest[ev.Table] = ts
		}
	}
	for i := range results {
		r := &results[i]
		if r.Status != detection.Missed {
			continue
		}
		var noAttack, unshipped, dropped []string
		var newest time.Time
		for _, t := range r.Tables {
			ts, ok := latest[t]
			if !ok {
				noAttack = append(noAttack, t)
				continue
			}
			if ts.After(newest) {
				newest = ts
			}
			rec, ok := last[t]
			switch {
			case !ok || !rec.OK:
				unshipped = append(unshipped, t)
			case rec.Written < rec.Rows:
				dropped = append(dropped, fmt.Sprintf("%s (%d of %d rows stored)", t, rec.Written, rec.Rows))
			}
		}
		switch {
		case len(r.Tables) > 0 && len(noAttack) == len(r.Tables):
			r.Detail = "this session has no malicious rows in " + strings.Join(noAttack, ", ")
		case len(unshipped) > 0:
			r.Detail = "not shipped: " + strings.Join(unshipped, ", ")
		case len(dropped) > 0:
			r.Detail = "rows were dropped at ingest: " + strings.Join(dropped, ", ")
		case !newest.IsZero() && now.Sub(newest) > time.Hour:
			r.Detail = "the attack is more than an hour old, outside ago(1h); re-anchor and ship again"
		default:
			r.Detail = "the rows were stored but the rule did not match them"
		}
	}
}

// mergeDetections keeps the earlier result of rules this pass did not test.
func mergeDetections(fresh, prev []session.DetectionResult) []session.DetectionResult {
	old := map[string]session.DetectionResult{}
	for _, r := range prev {
		if r.RuleID != "" && r.TestedAt != nil {
			old[r.RuleID] = r
		}
	}
	out := slices.Clone(fresh)
	for i, r := range out {
		if o, ok := old[r.RuleID]; ok && r.Status == detection.Untested {
			o.Steps = r.Steps
			out[i] = o
		}
	}
	return out
}

// beginFP claims the session for one ship or re-test at a time: overlapping
// ones would corrupt each other's before-and-after counts.
func (s *Server) beginFP(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fpBusy[id] {
		return false
	}
	s.fpBusy[id] = true
	return true
}

func (s *Server) endFP(id string) {
	s.mu.Lock()
	delete(s.fpBusy, id)
	s.mu.Unlock()
}

// handleVerify re-tests the expected rules without shipping, e.g. after a rule
// was edited. It compares against the counts taken before the last ship.
func (s *Server) handleVerify(w http.ResponseWriter, r *http.Request) {
	sess := s.session(w, r)
	if sess == nil {
		return
	}
	if !s.fp.Configured() {
		writeErr(w, http.StatusPreconditionFailed, fpclient.ErrNotConfigured.Error())
		return
	}
	if err := decodeBody(r, &struct{}{}); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if s.isRunning(sess.ID) {
		writeErr(w, http.StatusConflict, "wait for generation to finish before testing detections")
		return
	}
	if !s.beginFP(sess.ID) {
		writeErr(w, http.StatusConflict, "a ship or detection test is already running for this session")
		return
	}
	defer s.endFP(sess.ID)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	rules, cat := s.currentRules(ctx), s.schemas.Current()
	sess.Lock()
	results := expectedDetections(sess.Plan, rules, cat)
	shipped := map[string]bool{}
	for _, rec := range sess.Ships {
		if rec.OK {
			shipped[rec.Table] = true
		}
	}
	prev := map[string]session.DetectionResult{}
	for _, d := range sess.Detections {
		prev[d.RuleID] = d
	}
	sess.Unlock()
	if len(shipped) == 0 {
		writeErr(w, http.StatusConflict, "ship at least one table before testing detections")
		return
	}
	for i := range results {
		// A baseline only holds for the query it was measured with.
		if p, ok := prev[results[i].RuleID]; ok && p.QueryHash == results[i].QueryHash {
			results[i].Baseline = p.Baseline
		}
	}
	s.evaluate(ctx, results, shipped)
	sess.Lock()
	explainMisses(results, sess, cat, s.now())
	sess.Detections = results
	sess.Touch(s.now())
	if err := s.store.SaveLocked(sess); err != nil {
		s.log.Error("session save failed", "err", err)
	}
	sess.Unlock()
	writeJSON(w, http.StatusOK, sess.View())
}
