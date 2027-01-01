package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/riccithesecond/logforge/internal/cmdb"
	"github.com/riccithesecond/logforge/internal/detection"
	"github.com/riccithesecond/logforge/internal/jsonschema"
	"github.com/riccithesecond/logforge/internal/output"
	"github.com/riccithesecond/logforge/internal/schema"
	"github.com/riccithesecond/logforge/internal/session"
)

// Hard limits carried over from the original logforge. Tests pin them.
const (
	MaxIterations     = 50     // model calls per user turn
	MaxRowsPerCall    = 10_000 // rows per add_log_rows call
	MaxRowsPerTable   = 50_000 // cumulative rows per table
	maxErrorsReported = 25     // validation errors returned to the model per call
	maxRowJSONBytes   = 64 << 10
)

// Env is everything a tool may touch. Tools run with the session lock held,
// so they read and write sess directly.
type Env struct {
	Catalog   *schema.Catalog
	Rules     *detection.Catalog // nil when no rule list is loaded
	Resolver  *cmdb.Resolver     // nil when no CMDB is loaded
	Session   *session.Session
	Now       time.Time
	OutputDir string
}

// Tool is one client-side tool: its definition and its handler. Handlers
// return (result, nil) on success or (nil, err) for an error tool_result; they
// never panic the loop (the dispatcher also recovers, as a safety net).
type Tool struct {
	Name        string
	Description string
	Schema      map[string]any // the input_schema object
	Handler     func(env *Env, in map[string]any) (any, error)
}

// Effect lets the loop tell the UI what changed without re-reading the session.
type Effect struct {
	Counts     bool
	Plan       bool
	Gap        bool
	Validation bool
	Finalized  bool
}

// Effects maps a tool to the UI panes it can change.
var Effects = map[string]Effect{
	"add_log_rows":    {Counts: true},
	"remove_log_rows": {Counts: true},
	"plan_scenario":   {Plan: true},
	"report_gap":      {Gap: true},
	"validate_rows":   {Validation: true, Counts: true},
	"finalize":        {Finalized: true},
}

// --- schema helpers -------------------------------------------------------

func obj(props map[string]any, required ...string) map[string]any {
	if required == nil {
		required = []string{}
	}
	return map[string]any{"type": "object", "properties": props, "required": required, "additionalProperties": false}
}

func str(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }

// nullableStr is how strict tools express an optional value: the property is
// still required, but null is allowed (strict mode wants every property listed
// in required and rejects OpenAPI's "nullable").
func nullableStr(desc string) map[string]any {
	return map[string]any{"type": []any{"string", "null"}, "description": desc}
}

func strArr(desc string) map[string]any {
	return map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": desc}
}

func enum(desc string, vals ...string) map[string]any {
	e := make([]any, len(vals))
	for i, v := range vals {
		e[i] = v
	}
	return map[string]any{"type": "string", "enum": e, "description": desc}
}

// Toolset returns the tools in a fixed order. Order is part of the prompt-cache
// prefix, so it must never depend on map iteration.
func Toolset() []Tool {
	return []Tool{
		{
			Name:        "list_tables",
			Description: "List every fried-plantains table that can receive rows: name, description, time column, the column that names the event (ActionType, EventName, Operation…) and how many rows of it this session already holds. Call this first; a table that is not listed cannot be generated and is a coverage gap.",
			Schema:      obj(map[string]any{}),
			Handler:     toolListTables,
		},
		{
			Name:        "get_table_schema",
			Description: "Get one table's exact columns (case-sensitive names, types, nullability, descriptions), its time column, its event-name column and its allowed ActionType values. Call before generating rows for a table. Column types are authoritative: a STRING column that holds numbers must still be sent as a string.",
			Schema:      obj(map[string]any{"table_name": str("Exact table name, e.g. DeviceProcessEvents or GitHubAuditLogsV2_CL")}, "table_name"),
			Handler:     toolGetTableSchema,
		},
		{
			Name:        "list_detections",
			Description: "List the detection rules that exist in fried-plantains: id, name, description, severity, whether enabled, ATT&CK tags and the tables each reads. Pass the tables you plan to use to get only rules that read them, or an empty array for all. Call before plan_scenario, because expected_detections may only name rule ids listed here.",
			Schema:      obj(map[string]any{"table_names": strArr("Exact table names to filter by; empty array for every rule")}, "table_names"),
			Handler:     toolListDetections,
		},
		{
			Name:        "find_users",
			Description: "Search the CMDB directory by username, display name, title, department or cloud provider (\"cfo\", \"finance\", \"aws\", \"vip\"). An empty query lists everyone. Returns brief entries; call resolve_user for field values.",
			Schema:      obj(map[string]any{"query": str("Case-insensitive search text; empty string lists all users")}, "query"),
			Handler:     toolFindUsers,
		},
		{
			Name:        "resolve_user",
			Description: "Resolve a CMDB user by username, email, UPN, Entra object id or cloud principal. Returns the canonical values (AccountName, AccountDomain, AccountUpn, AccountObjectId, DeviceName, DeviceId, normal IP, location, user agent, working hours, cloud identities). Use these verbatim in every row involving the user; never invent internal identities.",
			Schema:      obj(map[string]any{"identifier": str("Username, email, UPN, object id or cloud principal")}, "identifier"),
			Handler:     toolResolveUser,
		},
		{
			Name:        "resolve_device",
			Description: "Resolve a CMDB workstation or server by hostname, FQDN, IP or device id. Returns DeviceName, DeviceId, OS, IP, subnet and role.",
			Schema:      obj(map[string]any{"identifier": str("Hostname, FQDN, IP address or device id")}, "identifier"),
			Handler:     toolResolveDevice,
		},
		{
			Name:        "get_environment",
			Description: "Get the environment layout: domain, internal subnets, domain controllers, DNS, proxy, VPN gateway, public egress IPs, servers, security stack and cloud/SaaS accounts (AWS account ids, GCP projects, Azure subscriptions and tenant, GitHub org).",
			Schema:      obj(map[string]any{}),
			Handler:     toolGetEnvironment,
		},
		{
			Name:        "plan_scenario",
			Description: "Record (or replace) the attack plan before generating rows: ordered steps with MITRE technique, timing offset from attack start, the tables expected to capture each step and the detections each step should trigger. The UI shows this as the live plan and it feeds the run manifest.",
			Schema: obj(map[string]any{
				"name":             str("Short scenario name"),
				"summary":          str("Two or three sentences describing the attack and the BAU noise"),
				"mitre_techniques": strArr("All MITRE ATT&CK technique ids involved, e.g. T1078.004"),
				"attack_start":     nullableStr("ISO-8601 UTC time of the first malicious event, or null if not decided yet"),
				"steps": map[string]any{
					"type":        "array",
					"description": "Attack steps in order",
					"items": obj(map[string]any{
						"step_id":             str("Stable id such as \"1\" or \"2b\"; reuse it as scenario_step in add_log_rows"),
						"description":         str("What the attacker or victim does"),
						"mitre_technique":     nullableStr("Technique id, e.g. T1566.002"),
						"mitre_tactic":        nullableStr("Tactic name, e.g. initial-access"),
						"actor":               str("attacker, or the CMDB username acting"),
						"target":              nullableStr("Target user, host or resource"),
						"tables":              strArr("Tables that should capture this step (may be empty if none can: then report_gap)"),
						"offset_minutes":      map[string]any{"type": "integer", "description": "Minutes after attack start"},
						"expected_detections": strArr("Detections this step should trigger: one bare rule id from list_detections per entry, or plain-language detection logic when no rule covers the step. Unknown ids are rejected."),
					}, "step_id", "description", "mitre_technique", "mitre_tactic", "actor", "target", "tables", "offset_minutes", "expected_detections"),
				},
			}, "name", "summary", "mitre_techniques", "attack_start", "steps"),
			Handler: toolPlanScenario,
		},
		{
			Name:        "add_log_rows",
			Description: "Append rows to a table. Each element of rows is ONE JSON object encoded as a string, e.g. \"{\\\"Timestamp\\\":\\\"2026-01-15T09:30:00Z\\\",\\\"DeviceName\\\":\\\"FIN-WS-042\\\"}\". Use exact column names; JSON-typed columns may be nested objects inside that string. kind marks BAU (benign) vs malicious rows; scenario_step ties malicious rows to a plan step_id. Returns a validation preview; validate_rows is still required. Max 10,000 rows per call and 50,000 per table.",
			Schema: obj(map[string]any{
				"table_name":    str("Exact table name"),
				"kind":          enum("bau for benign baseline, malicious for attack activity", session.KindBAU, session.KindMalicious),
				"scenario_step": nullableStr("Plan step_id for malicious rows; null for BAU"),
				"rows":          strArr("Rows, each a JSON object serialised as a string"),
			}, "table_name", "kind", "scenario_step", "rows"),
			Handler: toolAddLogRows,
		},
		{
			Name:        "remove_log_rows",
			Description: "Remove rows from a table, to fix validation errors or to revise the scenario on a follow-up (\"make the attacker use a VPN\"). Filters combine with AND: kind (bau|malicious|all), scenario_step (null = any) and row_indexes (null = any; indexes as reported by validate_rows). Returns how many rows were removed.",
			Schema: obj(map[string]any{
				"table_name":    str("Exact table name"),
				"kind":          enum("Which rows to consider", session.KindBAU, session.KindMalicious, "all"),
				"scenario_step": nullableStr("Only rows tagged with this step_id, or null"),
				"row_indexes": map[string]any{
					"type":        []any{"array", "null"},
					"items":       map[string]any{"type": "integer"},
					"description": "Zero-based row indexes from validate_rows, or null",
				},
			}, "table_name", "kind", "scenario_step", "row_indexes"),
			Handler: toolRemoveLogRows,
		},
		{
			Name:        "validate_rows",
			Description: "Validate every row of a table against its schema: unknown or mis-cased columns, missing required columns, value types, ActionType enum, UTC timestamps, no future times, and (when the session has an attack window) malicious rows inside that window. A table counts as validated only when this returns zero errors after its last change. Required before finalize.",
			Schema:      obj(map[string]any{"table_name": str("Exact table name")}, "table_name"),
			Handler:     toolValidateRows,
		},
		{
			Name:        "report_gap",
			Description: "Record a coverage gap: an attack step no registered table can capture. Gap analysis is a primary output, so call this for every such step, naming the missing table, the product that would produce it, tools that could cover it and what the attacker gets away with.",
			Schema: obj(map[string]any{
				"scenario_step":   str("The attack step that cannot be observed"),
				"mitre_technique": nullableStr("Technique id or null"),
				"missing_table":   str("Table that would be needed, e.g. TeamsMessageEvents"),
				"missing_source":  str("Product that produces it, e.g. Microsoft Purview"),
				"suggested_tools": strArr("Tools that could provide coverage"),
				"impact":          str("What the attacker can do undetected because of this gap"),
			}, "scenario_step", "mitre_technique", "missing_table", "missing_source", "suggested_tools", "impact"),
			Handler: toolReportGap,
		},
		{
			Name:        "finalize",
			Description: "Finish the run: writes NDJSON.gz per table and the manifest. Only succeeds when every table with rows passed validate_rows after its last change. Call once per user request, after which reply with a short summary for the user.",
			Schema:      obj(map[string]any{"summary": str("One paragraph: what was generated, how the attack unfolds, notable BAU noise and gaps")}, "summary"),
			Handler:     toolFinalize,
		},
	}
}

// toolIndex is built once; Toolset is static.
var toolIndex = func() map[string]Tool {
	m := map[string]Tool{}
	for _, t := range Toolset() {
		m[t.Name] = t
	}
	return m
}()

// Dispatch validates input against the tool schema and runs the handler.
// Returns the JSON result text and whether it is an error result.
func Dispatch(env *Env, name string, rawInput []byte) (result string, isError bool) {
	t, ok := toolIndex[name]
	if !ok {
		return errJSON(fmt.Errorf("unknown tool %q", name)), true
	}
	dec := json.NewDecoder(bytes.NewReader(rawInput))
	dec.UseNumber()
	var in any
	if err := dec.Decode(&in); err != nil {
		// With eager_input_streaming the API no longer validates JSON for us;
		// echo the (truncated) raw text so the model can see what went wrong.
		return mustJSON(map[string]any{"error": "tool input is not valid JSON; resend the call", "raw_input": truncate(string(rawInput), 500)}), true
	}
	if problems := jsonschema.Validate(t.Schema, in); len(problems) > 0 {
		return mustJSON(map[string]any{"error": "tool input does not match the schema", "problems": problems}), true
	}
	m, _ := in.(map[string]any)
	res, err := safeCall(t.Handler, env, m)
	if err != nil {
		return errJSON(err), true
	}
	return mustJSON(res), false
}

func safeCall(h func(*Env, map[string]any) (any, error), env *Env, in map[string]any) (res any, err error) {
	defer func() {
		if r := recover(); r != nil {
			res, err = nil, errors.New("internal error while running the tool")
		}
	}()
	return h(env, in)
}

func errJSON(err error) string { return mustJSON(map[string]any{"error": err.Error()}) }

func mustJSON(v any) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return `{"error":"result could not be encoded"}`
	}
	return strings.TrimRight(buf.String(), "\n")
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func sArg(in map[string]any, k string) string {
	s, _ := in[k].(string)
	return strings.TrimSpace(s)
}

func nArg(in map[string]any, k string) *string {
	s, ok := in[k].(string)
	if !ok {
		return nil
	}
	s = strings.TrimSpace(s)
	return &s
}

func sliceArg(in map[string]any, k string) []string {
	arr, _ := in[k].([]any)
	out := make([]string, 0, len(arr))
	for _, e := range arr {
		if s, ok := e.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// --- handlers -------------------------------------------------------------

func (e *Env) table(name string) (*schema.Table, error) {
	if e.Catalog == nil || len(e.Catalog.Tables) == 0 {
		return nil, errors.New("no fried-plantains schema is loaded; ask the user to refresh the schema (fried-plantains must be reachable once)")
	}
	if t, ok := e.Catalog.Tables[name]; ok {
		return t, nil
	}
	var near []string
	for _, n := range e.Catalog.Names() {
		if strings.EqualFold(n, name) || strings.Contains(strings.ToLower(n), strings.ToLower(name)) || strings.Contains(strings.ToLower(name), strings.ToLower(n)) {
			near = append(near, n)
		}
	}
	msg := fmt.Sprintf("table %q is not registered in fried-plantains (names are case-sensitive)", name)
	if len(near) > 0 {
		msg += "; did you mean: " + strings.Join(near, ", ")
	} else {
		msg += "; call list_tables, and report_gap if no table fits"
	}
	return nil, errors.New(msg)
}

func toolListTables(e *Env, _ map[string]any) (any, error) {
	if e.Catalog == nil || len(e.Catalog.Tables) == 0 {
		return nil, errors.New("no fried-plantains schema is loaded; ask the user to refresh the schema")
	}
	type item struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		TimeColumn  string `json:"time_column"`
		EventField  string `json:"event_field,omitempty"`
		Columns     int    `json:"columns"`
		SessionRows int    `json:"session_rows"`
	}
	out := []item{}
	for _, n := range e.Catalog.Names() {
		t := e.Catalog.Tables[n]
		it := item{Name: n, Description: truncate(t.Description, 160), TimeColumn: t.EffectiveTimeColumn(), EventField: t.EventField(), Columns: len(t.Columns)}
		if td, ok := e.Session.Tables[n]; ok {
			it.SessionRows = len(td.Rows)
		}
		out = append(out, it)
	}
	return map[string]any{"tables": out, "schema_source": e.Catalog.Source, "schema_fetched_at": e.Catalog.FetchedAt}, nil
}

func toolGetTableSchema(e *Env, in map[string]any) (any, error) {
	t, err := e.table(sArg(in, "table_name"))
	if err != nil {
		return nil, err
	}
	var required []string
	for _, c := range t.Columns {
		if !c.Nullable && !schema.AutoFilledColumns[c.Name] {
			required = append(required, c.Name)
		}
	}
	notes := []string{
		"Column names are case-sensitive.",
		fmt.Sprintf("%s must be ISO-8601 UTC with a Z suffix.", t.EffectiveTimeColumn()),
	}
	if _, ok := t.Column("ReportId"); ok {
		notes = append(notes, "ReportId is filled by fried-plantains when omitted.")
	}
	if ef := t.EventField(); ef != "" && ef != "ActionType" {
		notes = append(notes, fmt.Sprintf("This table has no ActionType enum; describe the event in %s using the vendor's real values.", ef))
	}
	notes = append(notes, "STRING columns holding numbers must be strings; STRING columns holding JSON may be objects (stored as JSON text); JSON columns may be nested objects.")
	return map[string]any{
		"name": t.Name, "description": t.Description, "time_column": t.EffectiveTimeColumn(),
		"event_field": t.EventField(), "columns": t.Columns, "required_columns": required,
		"action_types": t.ActionTypes, "notes": notes,
	}, nil
}

func (e *Env) resolver() (*cmdb.Resolver, error) {
	if e.Resolver == nil {
		return nil, errors.New("no CMDB is loaded (create cmdb/environment.json from environment.example.json)")
	}
	return e.Resolver, nil
}

func toolFindUsers(e *Env, in map[string]any) (any, error) {
	r, err := e.resolver()
	if err != nil {
		return nil, err
	}
	users := r.FindUsers(sArg(in, "query"))
	if users == nil {
		users = []cmdb.UserBrief{}
	}
	return map[string]any{"users": users}, nil
}

func toolResolveUser(e *Env, in map[string]any) (any, error) {
	r, err := e.resolver()
	if err != nil {
		return nil, err
	}
	u, ok := r.ResolveUser(sArg(in, "identifier"))
	if !ok {
		return nil, errors.New("user not found in CMDB; use find_users to list who exists (external attackers need no CMDB entry)")
	}
	return u, nil
}

func toolResolveDevice(e *Env, in map[string]any) (any, error) {
	r, err := e.resolver()
	if err != nil {
		return nil, err
	}
	d, ok := r.ResolveDevice(sArg(in, "identifier"))
	if !ok {
		return nil, errors.New("device not found in CMDB; call get_environment for servers and subnets")
	}
	return d, nil
}

func toolGetEnvironment(e *Env, _ map[string]any) (any, error) {
	r, err := e.resolver()
	if err != nil {
		return nil, err
	}
	c := r.CMDB()
	type srv struct {
		Hostname string `json:"hostname"`
		IP       string `json:"ip_address"`
		Role     string `json:"role"`
		OS       string `json:"os"`
	}
	var servers []srv
	for _, s := range c.Servers {
		servers = append(servers, srv{s.Hostname, s.IPAddress, s.Role, s.OS})
	}
	return map[string]any{
		"organization": c.Organization, "network": c.Network, "servers": servers,
		"infrastructure": c.Infrastructure, "workstations": len(c.Devices), "users": len(c.Users),
	}, nil
}

func toolPlanScenario(e *Env, in map[string]any) (any, error) {
	p := &session.Plan{
		Name: sArg(in, "name"), Summary: sArg(in, "summary"),
		MitreTechniques: sliceArg(in, "mitre_techniques"), UpdatedAt: e.Now.UTC(),
	}
	if v := nArg(in, "attack_start"); v != nil && *v != "" {
		if _, err := schema.ParseUTC(*v); err != nil {
			return nil, fmt.Errorf("attack_start: %v", err)
		}
		p.AttackStart = *v
	}
	steps, _ := in["steps"].([]any)
	seen := map[string]bool{}
	var unknownTables []string
	for _, raw := range steps {
		m, _ := raw.(map[string]any)
		st := session.PlanStep{
			StepID: sArg(m, "step_id"), Description: sArg(m, "description"), Actor: sArg(m, "actor"),
			Tables: sliceArg(m, "tables"), ExpectedDetections: sliceArg(m, "expected_detections"),
		}
		if v := nArg(m, "mitre_technique"); v != nil {
			st.MitreTechnique = *v
		}
		if v := nArg(m, "mitre_tactic"); v != nil {
			st.MitreTactic = *v
		}
		if v := nArg(m, "target"); v != nil {
			st.Target = *v
		}
		if n, ok := m["offset_minutes"].(json.Number); ok {
			if i, err := n.Int64(); err == nil {
				st.OffsetMinutes = int(i)
			}
		}
		if st.StepID == "" {
			return nil, errors.New("every step needs a step_id")
		}
		if seen[st.StepID] {
			return nil, fmt.Errorf("duplicate step_id %q", st.StepID)
		}
		seen[st.StepID] = true
		for _, t := range st.Tables {
			if e.Catalog != nil {
				if _, ok := e.Catalog.Tables[t]; !ok {
					unknownTables = append(unknownTables, t)
				}
			}
		}
		p.Steps = append(p.Steps, st)
	}
	unchecked, err := e.checkRuleIDs(p)
	if err != nil {
		return nil, err
	}
	e.Session.Plan = p
	res := map[string]any{"recorded": true, "steps": len(p.Steps)}
	if unchecked {
		res["detections_note"] = "no rule list is loaded, so the rule ids could not be checked"
	}
	if len(unknownTables) > 0 {
		sort.Strings(unknownTables)
		res["warning"] = "these planned tables are not registered and need report_gap (or a registered substitute): " + strings.Join(unknownTables, ", ")
	}
	return res, nil
}

// checkRuleIDs rejects rule ids fried-plantains does not have. unchecked is
// true when ids are present but there is no rule list to check them against.
func (e *Env) checkRuleIDs(p *session.Plan) (unchecked bool, err error) {
	var unknown []string
	for _, st := range p.Steps {
		for _, text := range st.ExpectedDetections {
			for _, id := range detection.Mentions(text) {
				if e.Rules == nil {
					return true, nil
				}
				if _, ok := e.Rules.Rules[id]; !ok {
					unknown = append(unknown, id)
				}
			}
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return false, fmt.Errorf("fried-plantains has no such detection rules: %s; choose from list_detections, or describe the logic in words when no rule covers the step", strings.Join(slices.Compact(unknown), ", "))
	}
	return false, nil
}

// toolListDetections leaves out the query on purpose: rows written to satisfy
// a known query would make the rule fire without showing that it detects the
// behaviour.
func toolListDetections(e *Env, in map[string]any) (any, error) {
	if e.Rules == nil {
		return nil, errors.New("no detection rule list is loaded (fried-plantains must be reachable once); describe expected detections in words instead of rule ids")
	}
	want := sliceArg(in, "table_names")
	for _, n := range want {
		if _, err := e.table(n); err != nil {
			return nil, err
		}
	}
	type item struct {
		ID          string   `json:"id"`
		Name        string   `json:"name"`
		Description string   `json:"description"`
		Severity    string   `json:"severity"`
		Enabled     bool     `json:"enabled"`
		Tags        []string `json:"tags"`
		Tables      []string `json:"tables"`
	}
	out := []item{}
	for _, id := range e.Rules.IDs() {
		r := e.Rules.Rules[id]
		tables := r.Tables(e.Catalog.Names())
		if len(want) > 0 && !slices.ContainsFunc(tables, func(t string) bool { return slices.Contains(want, t) }) {
			continue
		}
		desc := strings.Join(strings.Fields(r.Description), " ")
		if len(want) == 0 {
			desc = truncate(desc, 160)
		}
		out = append(out, item{r.ID, r.Name, desc, r.Severity, r.Enabled, r.Tags, tables})
	}
	return map[string]any{"detections": out, "rules_source": e.Rules.Source, "rules_fetched_at": e.Rules.FetchedAt}, nil
}

func toolAddLogRows(e *Env, in map[string]any) (any, error) {
	name := sArg(in, "table_name")
	t, err := e.table(name)
	if err != nil {
		return nil, err
	}
	kind := sArg(in, "kind")
	step := ""
	if v := nArg(in, "scenario_step"); v != nil {
		step = *v
	}
	if kind == session.KindMalicious && step == "" {
		return nil, errors.New("malicious rows need scenario_step set to a plan step_id so the timeline can attribute them")
	}
	if step != "" && e.Session.Plan != nil {
		found := false
		for _, s := range e.Session.Plan.Steps {
			if s.StepID == step {
				found = true
			}
		}
		if !found {
			return nil, fmt.Errorf("scenario_step %q is not a step_id in the current plan", step)
		}
	}
	rawRows := sliceArg(in, "rows")
	if len(rawRows) == 0 {
		return nil, errors.New("rows is empty")
	}
	if len(rawRows) > MaxRowsPerCall {
		return nil, fmt.Errorf("too many rows in one call (max %d); split into several calls", MaxRowsPerCall)
	}
	td := e.Session.Tables[name]
	existing := 0
	if td != nil {
		existing = len(td.Rows)
	}
	if existing+len(rawRows) > MaxRowsPerTable {
		return nil, fmt.Errorf("table %s would exceed %d rows (currently %d)", name, MaxRowsPerTable, existing)
	}
	parsed := make([]map[string]any, 0, len(rawRows))
	for i, s := range rawRows {
		if len(s) > maxRowJSONBytes {
			return nil, fmt.Errorf("rows[%d] exceeds %d bytes", i, maxRowJSONBytes)
		}
		dec := json.NewDecoder(strings.NewReader(s))
		dec.UseNumber()
		var m map[string]any
		if err := dec.Decode(&m); err != nil || m == nil {
			return nil, fmt.Errorf("rows[%d] is not a JSON object string; nothing was added", i)
		}
		if dec.More() {
			return nil, fmt.Errorf("rows[%d] holds more than one JSON value; send one object per element", i)
		}
		parsed = append(parsed, m)
	}
	if td == nil {
		td = &session.TableData{}
		e.Session.Tables[name] = td
	}
	for _, m := range parsed {
		td.Rows = append(td.Rows, session.Row{Kind: kind, Step: step, Data: m})
	}
	td.Validated = false
	e.Session.Dirty = true

	preview := schema.ValidateRows(t, parsed, e.Now)
	res := map[string]any{"added": len(parsed), "table": name, "kind": kind, "table_total": len(td.Rows)}
	b, m := td.Counts()
	res["bau"], res["malicious"] = b, m
	if len(preview) > 0 {
		res["validation_preview"] = fmt.Sprintf("%d of the added rows have problems; first: %s", len(preview), preview[0].String())
	}
	return res, nil
}

func toolRemoveLogRows(e *Env, in map[string]any) (any, error) {
	name := sArg(in, "table_name")
	td, ok := e.Session.Tables[name]
	if !ok {
		return nil, fmt.Errorf("this session has no rows for %s", name)
	}
	kind := sArg(in, "kind")
	var step *string
	if v := nArg(in, "scenario_step"); v != nil && *v != "" {
		step = v
	}
	var idx map[int]bool
	if arr, ok := in["row_indexes"].([]any); ok {
		idx = map[int]bool{}
		for _, x := range arr {
			if n, ok := x.(json.Number); ok {
				if i, err := n.Int64(); err == nil {
					idx[int(i)] = true
				}
			}
		}
	}
	kept := td.Rows[:0:0]
	removed := 0
	for i, r := range td.Rows {
		match := (kind == "all" || r.Kind == kind) && (step == nil || r.Step == *step) && (idx == nil || idx[i])
		if match {
			removed++
			continue
		}
		kept = append(kept, r)
	}
	td.Rows = kept
	td.Validated = false
	e.Session.Dirty = true
	if len(td.Rows) == 0 {
		delete(e.Session.Tables, name)
	}
	return map[string]any{"removed": removed, "remaining": len(kept), "note": "row indexes shift after removal; re-run validate_rows before using indexes again"}, nil
}

func toolValidateRows(e *Env, in map[string]any) (any, error) {
	name := sArg(in, "table_name")
	t, err := e.table(name)
	if err != nil {
		return nil, err
	}
	td, ok := e.Session.Tables[name]
	if !ok || len(td.Rows) == 0 {
		return map[string]any{"table": name, "valid": true, "row_count": 0, "errors": []string{}}, nil
	}
	data := make([]map[string]any, len(td.Rows))
	for i, r := range td.Rows {
		data[i] = r.Data
	}
	rowErrs := schema.ValidateRows(t, data, e.Now)
	errs := make([]string, 0, len(rowErrs))
	for _, re := range rowErrs {
		errs = append(errs, re.String())
	}
	// The attack window is a session setting, so it is enforced here rather
	// than trusted to the prompt.
	if w := e.Session.Settings.AttackWindowMinutes; w > 0 {
		floor := e.Now.Add(-time.Duration(w) * time.Minute)
		col := t.EffectiveTimeColumn()
		for i, r := range td.Rows {
			if r.Kind != session.KindMalicious {
				continue
			}
			if s, ok := r.Data[col].(string); ok {
				if ts, err := schema.ParseUTC(s); err == nil && ts.Before(floor) {
					errs = append(errs, fmt.Sprintf("row %d: malicious %s %s is before the attack window (must be after %s)", i, col, s, floor.Format(time.RFC3339)))
				}
			}
		}
	}
	total := len(errs)
	td.Validated = total == 0
	v := &session.Validation{At: e.Now.UTC(), RowCount: len(td.Rows), ErrorCount: total}
	if total > maxErrorsReported {
		errs = errs[:maxErrorsReported]
	}
	if total > 0 {
		v.Sample = errs[:min(3, len(errs))]
	}
	td.LastValidation = v
	res := map[string]any{"table": name, "valid": total == 0, "row_count": len(td.Rows), "error_count": total, "errors": errs}
	if total > maxErrorsReported {
		res["truncated"] = fmt.Sprintf("showing %d of %d errors", maxErrorsReported, total)
	}
	return res, nil
}

func toolReportGap(e *Env, in map[string]any) (any, error) {
	g := session.Gap{
		ScenarioStep: sArg(in, "scenario_step"), MissingTable: sArg(in, "missing_table"),
		MissingSource: sArg(in, "missing_source"), SuggestedTools: sliceArg(in, "suggested_tools"), Impact: sArg(in, "impact"),
	}
	if v := nArg(in, "mitre_technique"); v != nil {
		g.MitreTechnique = *v
	}
	if g.ScenarioStep == "" || g.MissingTable == "" {
		return nil, errors.New("scenario_step and missing_table are required")
	}
	if e.Catalog != nil {
		if _, ok := e.Catalog.Tables[g.MissingTable]; ok {
			return nil, fmt.Errorf("%s IS registered in fried-plantains; generate rows for it instead of reporting a gap", g.MissingTable)
		}
	}
	for _, x := range e.Session.Gaps {
		if x.ScenarioStep == g.ScenarioStep && x.MissingTable == g.MissingTable {
			return map[string]any{"gap_recorded": false, "note": "duplicate gap ignored", "total_gaps": len(e.Session.Gaps)}, nil
		}
	}
	e.Session.Gaps = append(e.Session.Gaps, g)
	return map[string]any{"gap_recorded": true, "total_gaps": len(e.Session.Gaps)}, nil
}

func toolFinalize(e *Env, in map[string]any) (any, error) {
	s := e.Session
	if len(s.Tables) == 0 {
		return nil, errors.New("no rows have been generated; call add_log_rows first")
	}
	if s.Final != nil && !s.Dirty {
		return nil, errors.New("already finalized and nothing changed since; reply to the user instead")
	}
	var unvalidated []string
	for _, n := range s.TableNames() {
		if !s.Tables[n].Validated {
			unvalidated = append(unvalidated, n)
		}
	}
	if len(unvalidated) > 0 {
		return nil, fmt.Errorf("tables not validated (or changed since validation): %s; call validate_rows on each and fix every error", strings.Join(unvalidated, ", "))
	}
	runID := e.Now.UTC().Format("20060102_150405")
	s.Final = &session.Finalization{Summary: sArg(in, "summary"), At: e.Now.UTC(), RunID: runID}
	files, err := WriteRun(s, e.Catalog, e.OutputDir, e.Now)
	if err != nil {
		// Keep the finalization (data is valid and in the session); the user
		// can still download from the UI.
		s.Final.Files = nil
		s.Dirty = false
		return map[string]any{"finalized": true, "run_id": runID, "warning": "output files could not be written to disk; downloads from the UI still work"}, nil
	}
	s.Final.Files = files
	s.Dirty = false
	return map[string]any{"finalized": true, "run_id": runID, "files": len(files)}, nil
}

// WriteRun writes {Table}_{run}.ndjson.gz per table plus manifest_{run}.json to
// outputDir/runs/{session}_{run}/. Caller holds the session lock.
func WriteRun(s *session.Session, cat *schema.Catalog, outputDir string, now time.Time) ([]string, error) {
	runID := s.RunID(now)
	dir := fmtDir(outputDir, s.ID, runID)
	var files []string
	for _, n := range s.TableNames() {
		gz, err := output.NDJSONGzip(s.SortedRows(cat, n))
		if err != nil {
			return nil, err
		}
		p, err := output.WriteAtomic(dir, session.OutputFileName(n, runID), gz)
		if err != nil {
			return nil, err
		}
		files = append(files, p)
	}
	mb, err := json.MarshalIndent(s.BuildManifest(cat, now), "", "  ")
	if err != nil {
		return nil, err
	}
	p, err := output.WriteAtomic(dir, "manifest_"+runID+".json", mb)
	if err != nil {
		return nil, err
	}
	return append(files, p), nil
}

func fmtDir(outputDir, sessionID, runID string) string {
	return filepath.Join(outputDir, "runs", sessionID+"_"+runID)
}
