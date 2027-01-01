// Package server exposes logforge's JSON + SSE API and serves the built UI.
// It binds loopback only (enforced by config) and treats every browser
// request as potentially hostile (see guard in middleware.go).
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/riccithesecond/logforge/internal/agent"
	"github.com/riccithesecond/logforge/internal/cmdb"
	"github.com/riccithesecond/logforge/internal/config"
	"github.com/riccithesecond/logforge/internal/detection"
	"github.com/riccithesecond/logforge/internal/fpclient"
	"github.com/riccithesecond/logforge/internal/output"
	"github.com/riccithesecond/logforge/internal/scenario"
	"github.com/riccithesecond/logforge/internal/schema"
	"github.com/riccithesecond/logforge/internal/session"
)

const (
	maxBodyBytes    = 2 << 20 // threat intel attachments are the largest bodies
	maxMessageChars = 20_000
	maxIntelChars   = 200_000
	maxPageRows     = 500
)

// tableNameRe allows Sentinel custom tables such as GitHubAuditLogsV2_CL.
var tableNameRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,127}$`)

// TurnRunner is the agent dependency (an interface so server tests can stub it).
type TurnRunner interface {
	RunTurn(ctx context.Context, s *session.Session, in agent.TurnInput, emit agent.Emitter) error
}

// Shipper uploads one table; satisfied by *fpclient.Client.
type Shipper interface {
	Configured() bool
	BaseURL() string
	Login(ctx context.Context) error
	FetchSchema(ctx context.Context) ([]byte, error)
	Upload(ctx context.Context, table, filename string, payload []byte) (*fpclient.IngestResult, error)
	FetchDetections(ctx context.Context) ([]detection.Rule, error)
	TestDetection(ctx context.Context, id string) (int, error)
}

// CMDBState is the loaded CMDB (or why it is missing).
type CMDBState struct {
	Resolver *cmdb.Resolver
	Summary  *cmdb.Summary
	Source   string // path it came from
	Example  bool   // true when running on environment.example.json
	Error    string
}

type Server struct {
	cfg       *config.Config
	log       *slog.Logger
	store     *session.Store
	schemas   *schema.Store
	rules     *detection.Store
	fp        Shipper
	runner    TurnRunner
	scenarios scenario.Library
	cmdb      func() CMDBState
	web       fs.FS
	hub       *hub
	now       func() time.Time

	mu      sync.Mutex
	running map[string]context.CancelFunc
	fpBusy  map[string]bool // sessions with a ship or detection test in flight
	wg      sync.WaitGroup
}

type Options struct {
	Config    *config.Config
	Logger    *slog.Logger
	Store     *session.Store
	Schemas   *schema.Store
	Rules     *detection.Store // nil means an uncached, empty store
	FP        Shipper
	Runner    TurnRunner
	Scenarios scenario.Library
	CMDB      func() CMDBState
	Web       fs.FS // may be nil (API only)
	Now       func() time.Time
}

func New(o Options) *Server {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Rules == nil {
		o.Rules = detection.NewStore("")
	}
	return &Server{cfg: o.Config, log: o.Logger, store: o.Store, schemas: o.Schemas, rules: o.Rules, fpBusy: map[string]bool{}, fp: o.FP, runner: o.Runner,
		scenarios: o.Scenarios, cmdb: o.CMDB, web: o.Web, hub: newHub(), now: o.Now, running: map[string]context.CancelFunc{}}
}

// Handler returns the fully wrapped HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, 200, map[string]string{"status": "ok"}) })
	mux.HandleFunc("GET /api/config", s.handleConfig)
	mux.HandleFunc("GET /api/schema", s.handleSchema)
	mux.HandleFunc("POST /api/schema/refresh", s.handleSchemaRefresh)
	mux.HandleFunc("GET /api/scenarios", s.handleScenarios)
	mux.HandleFunc("GET /api/scenarios/{file}", s.handleScenario)
	mux.HandleFunc("GET /api/sessions", s.handleListSessions)
	mux.HandleFunc("POST /api/sessions", s.handleCreateSession)
	mux.HandleFunc("GET /api/sessions/{id}", s.handleGetSession)
	mux.HandleFunc("PATCH /api/sessions/{id}", s.handlePatchSession)
	mux.HandleFunc("DELETE /api/sessions/{id}", s.handleDeleteSession)
	mux.HandleFunc("POST /api/sessions/{id}/messages", s.handleMessage)
	mux.HandleFunc("POST /api/sessions/{id}/cancel", s.handleCancel)
	mux.HandleFunc("GET /api/sessions/{id}/events", s.handleEvents)
	mux.HandleFunc("GET /api/sessions/{id}/rows", s.handleRows)
	mux.HandleFunc("GET /api/sessions/{id}/timeline", s.handleTimeline)
	mux.HandleFunc("GET /api/sessions/{id}/manifest", s.handleManifest)
	mux.HandleFunc("GET /api/sessions/{id}/download", s.handleDownload)
	mux.HandleFunc("POST /api/sessions/{id}/ship", s.handleShip)
	mux.HandleFunc("POST /api/sessions/{id}/verify", s.handleVerify)
	mux.HandleFunc("POST /api/sessions/{id}/reanchor", s.handleReanchor)
	mux.HandleFunc("/api/", func(w http.ResponseWriter, _ *http.Request) { writeErr(w, http.StatusNotFound, "not found") })
	mux.HandleFunc("/", s.handleStatic)

	h := guard(hostsFor(s.cfg.Addr), originsFor(s.cfg.Addr, s.cfg.AllowedOrigins), s.log)(mux)
	return recoverer(s.log, securityHeaders(h))
}

// Shutdown cancels running turns and waits for them to persist.
func (s *Server) Shutdown(ctx context.Context) {
	s.mu.Lock()
	for _, c := range s.running {
		c()
	}
	s.mu.Unlock()
	done := make(chan struct{})
	go func() { s.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

// --- helpers --------------------------------------------------------------

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

// writeErr returns a generic, user-safe message. Internal details are logged
// by the caller, never sent.
func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func decodeBody(r *http.Request, dst any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return errors.New("request body is not valid JSON for this endpoint")
	}
	return nil
}

func (s *Server) session(w http.ResponseWriter, r *http.Request) *session.Session {
	sess, err := s.store.Get(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusNotFound, "session not found")
		return nil
	}
	return sess
}

func (s *Server) isRunning(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.running[id]
	return ok
}

// --- config / schema / scenarios -----------------------------------------

func (s *Server) handleConfig(w http.ResponseWriter, _ *http.Request) {
	cs := s.cmdb()
	cm := map[string]any{"loaded": cs.Resolver != nil, "example": cs.Example, "error": cs.Error}
	if cs.Summary != nil {
		cm["summary"] = cs.Summary
	}
	warnings := append([]string{}, s.cfg.Warnings...)
	if cs.Example {
		warnings = append(warnings, "Using cmdb/environment.example.json; copy it to cmdb/environment.json and describe your own environment.")
	}
	writeJSON(w, 200, map[string]any{
		"model": s.cfg.Model, "effort": s.cfg.Effort, "fp_base_url": s.fp.BaseURL(), "fp_configured": s.fp.Configured(),
		"cmdb": cm, "warnings": warnings, "max_context_tokens": s.cfg.MaxContextTokens,
		"defaults": session.DefaultSettings(),
	})
}

type tableBrief struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	TimeColumn  string `json:"time_column"`
	EventField  string `json:"event_field"`
	Columns     int    `json:"columns"`
	ActionTypes int    `json:"action_types"`
	RowCount    int64  `json:"row_count"`
}

func (s *Server) schemaView() map[string]any {
	cat := s.schemas.Current()
	if cat == nil {
		return map[string]any{"loaded": false, "tables": []tableBrief{}, "rules": len(s.rules.Current().IDs())}
	}
	var tables []tableBrief
	for _, n := range cat.Names() {
		t := cat.Tables[n]
		tables = append(tables, tableBrief{n, t.Description, t.EffectiveTimeColumn(), t.EventField(), len(t.Columns), len(t.ActionTypes), t.RowCount})
	}
	return map[string]any{"loaded": true, "source": cat.Source, "fetched_at": cat.FetchedAt, "tables": tables, "rules": len(s.rules.Current().IDs())}
}

func (s *Server) handleSchema(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, s.schemaView())
}

func (s *Server) handleSchemaRefresh(w http.ResponseWriter, r *http.Request) {
	if !s.fp.Configured() {
		writeErr(w, http.StatusPreconditionFailed, fpclient.ErrNotConfigured.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	body, err := s.fp.FetchSchema(ctx)
	if err != nil {
		s.log.Warn("schema refresh failed", "err", err)
		writeErr(w, http.StatusBadGateway, safeFPError(err))
		return
	}
	tables, err := schema.ParseTables(body)
	if err != nil {
		s.log.Warn("schema response rejected", "err", err)
		writeErr(w, http.StatusBadGateway, "fried-plantains returned a schema logforge could not use")
		return
	}
	if err := s.schemas.Replace(tables, s.now()); err != nil {
		s.log.Warn("schema cache write failed", "err", err)
	}
	s.log.Info("schema refreshed", "tables", len(tables))
	if err := s.refreshRules(ctx); err != nil {
		// The schema alone is still useful; the UI shows the rule count.
		s.log.Warn("detection rule refresh failed", "err", err)
	}
	writeJSON(w, 200, s.schemaView())
}

// safeFPError keeps fried-plantains errors informative without leaking paths.
func safeFPError(err error) string {
	var se *fpclient.StatusError
	if errors.As(err, &se) {
		return se.Error()
	}
	if errors.Is(err, fpclient.ErrNotConfigured) {
		return err.Error()
	}
	return "could not reach fried-plantains at the configured FP_BASE_URL"
}

func (s *Server) handleScenarios(w http.ResponseWriter, _ *http.Request) {
	list := s.scenarios.List()
	if list == nil {
		list = []scenario.Example{}
	}
	writeJSON(w, 200, list)
}

func (s *Server) handleScenario(w http.ResponseWriter, r *http.Request) {
	raw, sc, err := s.scenarios.Read(r.PathValue("file"))
	if err != nil {
		writeErr(w, http.StatusNotFound, "scenario not found or invalid")
		return
	}
	writeJSON(w, 200, map[string]any{"file": r.PathValue("file"), "yaml": raw, "scenario": sc})
}

// --- sessions --------------------------------------------------------------

type settingsPatch struct {
	BAUDays             *int     `json:"bau_days"`
	AttackWindowMinutes *int     `json:"attack_window_minutes"`
	BAURatio            *float64 `json:"bau_ratio"`
	Effort              *string  `json:"effort"`
}

func applySettings(dst *session.Settings, p *settingsPatch) error {
	if p == nil {
		return nil
	}
	if p.BAUDays != nil {
		if *p.BAUDays < 1 || *p.BAUDays > 30 {
			return errors.New("bau_days must be between 1 and 30")
		}
		dst.BAUDays = *p.BAUDays
	}
	if p.AttackWindowMinutes != nil {
		if *p.AttackWindowMinutes < 0 || *p.AttackWindowMinutes > 24*60 {
			return errors.New("attack_window_minutes must be between 0 and 1440")
		}
		dst.AttackWindowMinutes = *p.AttackWindowMinutes
	}
	if p.BAURatio != nil {
		if *p.BAURatio < 0 || *p.BAURatio > 1 {
			return errors.New("bau_ratio must be between 0 and 1")
		}
		dst.BAURatio = *p.BAURatio
	}
	if p.Effort != nil {
		switch *p.Effort {
		case "", "low", "medium", "high", "xhigh", "max":
			dst.Effort = *p.Effort
		default:
			return errors.New("effort must be empty or one of low|medium|high|xhigh|max")
		}
	}
	return nil
}

func cleanTitle(t string) string {
	t = strings.Join(strings.Fields(t), " ")
	if r := []rune(t); len(r) > 120 {
		t = string(r[:120])
	}
	return t
}

func (s *Server) handleListSessions(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, s.store.List())
}

func (s *Server) handleCreateSession(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Title    string         `json:"title"`
		Settings *settingsPatch `json:"settings"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	st := session.DefaultSettings()
	if err := applySettings(&st, body.Settings); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	title := cleanTitle(body.Title)
	if title == "" {
		title = "Untitled session"
	}
	sess := session.New(title, st, s.now())
	if err := s.store.Put(sess); err != nil {
		s.log.Error("session save failed", "err", err)
		writeErr(w, http.StatusInternalServerError, "could not save session")
		return
	}
	writeJSON(w, http.StatusCreated, sess.View())
}

func (s *Server) handleGetSession(w http.ResponseWriter, r *http.Request) {
	if sess := s.session(w, r); sess != nil {
		writeJSON(w, 200, sess.View())
	}
}

func (s *Server) handlePatchSession(w http.ResponseWriter, r *http.Request) {
	sess := s.session(w, r)
	if sess == nil {
		return
	}
	var body struct {
		Title    *string        `json:"title"`
		Settings *settingsPatch `json:"settings"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	sess.Lock()
	st := sess.Settings
	if err := applySettings(&st, body.Settings); err != nil {
		sess.Unlock()
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	sess.Settings = st
	if body.Title != nil {
		if t := cleanTitle(*body.Title); t != "" {
			sess.Title = t
		}
	}
	sess.Touch(s.now())
	err := s.store.SaveLocked(sess)
	sess.Unlock()
	if err != nil {
		s.log.Error("session save failed", "err", err)
	}
	writeJSON(w, 200, sess.View())
}

func (s *Server) handleDeleteSession(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if s.isRunning(id) {
		writeErr(w, http.StatusConflict, "session is generating; cancel it first")
		return
	}
	if err := s.store.Delete(id); err != nil {
		writeErr(w, http.StatusNotFound, "session not found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleMessage(w http.ResponseWriter, r *http.Request) {
	sess := s.session(w, r)
	if sess == nil {
		return
	}
	var body struct {
		Text         string `json:"text"`
		ScenarioFile string `json:"scenario_file"`
		ThreatIntel  string `json:"threat_intel"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if len([]rune(body.Text)) > maxMessageChars || len(body.ThreatIntel) > maxIntelChars {
		writeErr(w, http.StatusRequestEntityTooLarge, "message too long")
		return
	}
	in := agent.TurnInput{Text: body.Text, ThreatIntel: body.ThreatIntel}
	if body.ScenarioFile != "" {
		raw, _, err := s.scenarios.Read(body.ScenarioFile)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "scenario not found or invalid")
			return
		}
		in.ScenarioFile, in.ScenarioYAML = body.ScenarioFile, raw
	}
	if strings.TrimSpace(in.Text) == "" && in.ScenarioYAML == "" {
		writeErr(w, http.StatusBadRequest, "message is empty")
		return
	}
	if in.ThreatIntel != "" {
		if _, err := agent.SanitizeThreatIntel(in.ThreatIntel); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	s.mu.Lock()
	if _, busy := s.running[sess.ID]; busy {
		s.mu.Unlock()
		writeErr(w, http.StatusConflict, "this session is already generating")
		return
	}
	// The turn outlives the HTTP request; it is cancelled via /cancel or shutdown.
	ctx, cancel := context.WithCancel(context.Background())
	s.running[sess.ID] = cancel
	s.wg.Add(1)
	s.mu.Unlock()

	// Name an untitled session after its first request.
	sess.Lock()
	if sess.Title == "Untitled session" && len(sess.History) == 0 {
		t := strings.TrimSpace(in.Text)
		if t == "" {
			t = strings.TrimSuffix(in.ScenarioFile, ".yaml")
		}
		if r := []rune(t); len(r) > 60 {
			t = string(r[:60]) + "…"
		}
		sess.Title = cleanTitle(t)
	}
	sess.Unlock()

	id := sess.ID
	go func() {
		defer s.wg.Done()
		defer func() {
			s.mu.Lock()
			delete(s.running, id)
			s.mu.Unlock()
			cancel()
		}()
		if err := s.runner.RunTurn(ctx, sess, in, func(e agent.Event) { s.hub.publish(id, e) }); err != nil {
			s.log.Info("turn ended with error", "session", id, "err", err)
		}
	}()
	writeJSON(w, http.StatusAccepted, map[string]any{"accepted": true})
}

func (s *Server) handleCancel(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.mu.Lock()
	c, ok := s.running[id]
	s.mu.Unlock()
	if ok {
		c()
	}
	writeJSON(w, 200, map[string]any{"cancelled": ok})
}

// handleEvents streams agent events as Server-Sent Events.
func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	sess := s.session(w, r)
	if sess == nil {
		return
	}
	rc := http.NewResponseController(w)
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	ch := s.hub.subscribe(sess.ID)
	defer s.hub.unsubscribe(sess.ID, ch)

	send := func(ev agent.Event) error {
		b, err := json.Marshal(ev)
		if err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, "data: %s\n\n", b); err != nil {
			return err
		}
		return rc.Flush()
	}
	if err := send(agent.Event{Type: "hello", Data: map[string]any{"running": s.isRunning(sess.ID)}}); err != nil {
		return
	}
	ping := time.NewTicker(15 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case ev, ok := <-ch:
			if !ok {
				return
			}
			if send(ev) != nil {
				return
			}
		case <-ping.C:
			if _, err := fmt.Fprint(w, ": ping\n\n"); err != nil || rc.Flush() != nil {
				return
			}
		}
	}
}

// --- rows, timeline, manifest, downloads ---------------------------------

func validTable(w http.ResponseWriter, name string) bool {
	if !tableNameRe.MatchString(name) {
		writeErr(w, http.StatusBadRequest, "invalid table name")
		return false
	}
	return true
}

func (s *Server) handleRows(w http.ResponseWriter, r *http.Request) {
	sess := s.session(w, r)
	if sess == nil {
		return
	}
	q := r.URL.Query()
	table := q.Get("table")
	if !validTable(w, table) {
		return
	}
	kind := q.Get("kind")
	if kind != "" && kind != session.KindBAU && kind != session.KindMalicious {
		writeErr(w, http.StatusBadRequest, "kind must be bau or malicious")
		return
	}
	offset, _ := strconv.Atoi(q.Get("offset"))
	limit, _ := strconv.Atoi(q.Get("limit"))
	if offset < 0 {
		offset = 0
	}
	if limit <= 0 || limit > maxPageRows {
		limit = 200
	}
	cat := s.schemas.Current()

	sess.Lock()
	td, ok := sess.Tables[table]
	if !ok {
		sess.Unlock()
		writeJSON(w, 200, map[string]any{"table": table, "columns": []string{}, "total": 0, "rows": []any{}})
		return
	}
	col := session.TimeColumnFor(cat, table)
	type rowOut struct {
		Index int            `json:"index"`
		Kind  string         `json:"kind"`
		Step  string         `json:"step,omitempty"`
		Data  map[string]any `json:"data"`
	}
	var all []rowOut
	seen := map[string]bool{}
	for i, rw := range td.Rows {
		for k := range rw.Data {
			seen[k] = true
		}
		if kind != "" && rw.Kind != kind {
			continue
		}
		// Copy so the encoder does not read maps the agent may mutate later.
		cp := make(map[string]any, len(rw.Data))
		for k, v := range rw.Data {
			cp[k] = v
		}
		all = append(all, rowOut{Index: i, Kind: rw.Kind, Step: rw.Step, Data: cp})
	}
	sess.Unlock()

	sort.SliceStable(all, func(i, j int) bool {
		a, _ := all[i].Data[col].(string)
		b, _ := all[j].Data[col].(string)
		return a < b
	})
	// Column order: schema order when known, then any extras.
	var cols []string
	if cat != nil {
		if t, ok := cat.Tables[table]; ok {
			for _, c := range t.Columns {
				if seen[c.Name] {
					cols = append(cols, c.Name)
					delete(seen, c.Name)
				}
			}
		}
	}
	var extra []string
	for k := range seen {
		extra = append(extra, k)
	}
	sort.Strings(extra)
	cols = append(cols, extra...)

	total := len(all)
	end := offset + limit
	if offset > total {
		offset = total
	}
	if end > total {
		end = total
	}
	page := all[offset:end]
	if page == nil {
		page = []rowOut{}
	}
	writeJSON(w, 200, map[string]any{"table": table, "time_column": col, "columns": cols, "total": total, "offset": offset, "rows": page})
}

func (s *Server) handleTimeline(w http.ResponseWriter, r *http.Request) {
	sess := s.session(w, r)
	if sess == nil {
		return
	}
	cat := s.schemas.Current()
	sess.Lock()
	tl := sess.Timeline(cat)
	sess.Unlock()
	if tl == nil {
		tl = []session.TimelineEvent{}
	}
	writeJSON(w, 200, tl)
}

func (s *Server) handleManifest(w http.ResponseWriter, r *http.Request) {
	sess := s.session(w, r)
	if sess == nil {
		return
	}
	cat := s.schemas.Current()
	sess.Lock()
	m := sess.BuildManifest(cat, s.now())
	sess.Unlock()
	if r.URL.Query().Get("download") == "1" {
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="manifest_%s.json"`, m.RunID))
	}
	writeJSON(w, 200, m)
}

func (s *Server) handleDownload(w http.ResponseWriter, r *http.Request) {
	sess := s.session(w, r)
	if sess == nil {
		return
	}
	table := r.URL.Query().Get("table")
	if !validTable(w, table) {
		return
	}
	cat := s.schemas.Current()
	sess.Lock()
	_, ok := sess.Tables[table]
	rows := sess.SortedRows(cat, table)
	runID := sess.RunID(s.now())
	sess.Unlock()
	if !ok {
		writeErr(w, http.StatusNotFound, "no rows for that table")
		return
	}
	gz, err := output.NDJSONGzip(rows)
	if err != nil {
		s.log.Error("ndjson encode failed", "err", err)
		writeErr(w, http.StatusInternalServerError, "could not encode rows")
		return
	}
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, session.OutputFileName(table, runID)))
	w.Header().Set("Content-Length", strconv.Itoa(len(gz)))
	_, _ = w.Write(gz)
}

func (s *Server) handleReanchor(w http.ResponseWriter, r *http.Request) {
	sess := s.session(w, r)
	if sess == nil {
		return
	}
	if s.isRunning(sess.ID) {
		writeErr(w, http.StatusConflict, "session is generating")
		return
	}
	var body struct {
		MinutesAgo int `json:"minutes_ago"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if body.MinutesAgo < 0 || body.MinutesAgo > 24*60 {
		writeErr(w, http.StatusBadRequest, "minutes_ago must be between 0 and 1440")
		return
	}
	cat := s.schemas.Current()
	sess.Lock()
	delta, err := sess.Reanchor(cat, body.MinutesAgo, s.now())
	if err == nil {
		// Shifting preserves validity except the future check; re-validate
		// mechanically so the tables stay shippable without another turn.
		revalidate(sess, cat, s.now())
		sess.Dirty = true
		sess.AddEntry(session.Entry{Kind: "notice", Text: fmt.Sprintf("Timeline re-anchored: every timestamp shifted by %s so the last attack event is %d minutes ago.", delta.Round(time.Second), body.MinutesAgo)})
		sess.Touch(s.now())
		_ = s.store.SaveLocked(sess)
	}
	sess.Unlock()
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, 200, sess.View())
}

// revalidate re-runs schema validation for every table; caller holds the lock.
func revalidate(sess *session.Session, cat *schema.Catalog, now time.Time) {
	if cat == nil {
		return
	}
	for _, n := range sess.TableNames() {
		t, ok := cat.Tables[n]
		if !ok {
			continue
		}
		td := sess.Tables[n]
		data := make([]map[string]any, len(td.Rows))
		for i, r := range td.Rows {
			data[i] = r.Data
		}
		errs := schema.ValidateRows(t, data, now)
		td.Validated = len(errs) == 0
		v := &session.Validation{At: now.UTC(), RowCount: len(td.Rows), ErrorCount: len(errs)}
		for i := 0; i < len(errs) && i < 3; i++ {
			v.Sample = append(v.Sample, errs[i].String())
		}
		td.LastValidation = v
	}
}

// --- static UI -----------------------------------------------------------

func (s *Server) handleStatic(w http.ResponseWriter, r *http.Request) {
	if s.web == nil {
		http.Error(w, "UI not built: run scripts/build.ps1 (or make build), or use the Vite dev server", http.StatusNotFound)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	p := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if p == "" {
		p = "index.html"
	}
	f, err := s.web.Open(p)
	if err != nil {
		// SPA fallback: unknown paths render the app shell.
		p = "index.html"
		f, err = s.web.Open(p)
		if err != nil {
			http.Error(w, "UI not built", http.StatusNotFound)
			return
		}
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.IsDir() {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if strings.HasPrefix(p, "assets/") {
		// Vite fingerprints asset names, so they can be cached forever.
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		w.Header().Set("Cache-Control", "no-cache")
	}
	rs, ok := f.(interface {
		Read([]byte) (int, error)
		Seek(int64, int) (int64, error)
	})
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	http.ServeContent(w, r, p, st.ModTime(), rs)
}

// DiskFS returns the built UI directory if it exists, else nil.
func DiskFS(dir string) fs.FS {
	if st, err := os.Stat(dir); err == nil && st.IsDir() {
		if _, err := os.Stat(dir + "/index.html"); err == nil {
			return os.DirFS(dir)
		}
	}
	return nil
}
