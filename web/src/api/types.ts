// Wire types for the logforge Go API. Field names mirror the Go JSON tags
// (snake_case) so there is no mapping layer to drift out of sync.

export type TRowKind = "bau" | "malicious";
export type TSessionStatus = "idle" | "running" | "error";
export type TEffort = "" | "low" | "medium" | "high" | "xhigh" | "max";

/** A row cell value as decoded from JSON. */
export type TJsonValue = string | number | boolean | null | TJsonValue[] | { [key: string]: TJsonValue };

export interface ISettings {
  bau_days: number;
  attack_window_minutes: number;
  bau_ratio: number;
  effort: TEffort;
}

export interface IToolEntry {
  id: string;
  name: string;
  input: string;
  summary: string;
  is_error: boolean;
}

export interface IEntry {
  id: string;
  kind: "user" | "assistant" | "thinking" | "tool" | "notice" | "error";
  text?: string;
  tool?: IToolEntry;
  at: string;
}

export interface IValidation {
  at: string;
  row_count: number;
  error_count: number;
  sample?: string[];
}

export interface ITableCount {
  table: string;
  bau: number;
  malicious: number;
  validated: boolean;
  last_validation?: IValidation;
}

export interface IPlanStep {
  step_id: string;
  description: string;
  mitre_technique: string;
  mitre_tactic: string;
  actor: string;
  target: string;
  tables: string[];
  offset_minutes: number;
  expected_detections: string[];
}

export interface IPlan {
  name: string;
  summary: string;
  mitre_techniques: string[];
  attack_start: string;
  steps: IPlanStep[];
  updated_at: string;
}

export interface IGap {
  scenario_step: string;
  mitre_technique: string;
  missing_table: string;
  missing_source: string;
  suggested_tools: string[];
  impact: string;
}

export interface IFinalization {
  summary: string;
  at: string;
  run_id: string;
  files: string[] | null;
}

export interface IShipRecord {
  table: string;
  rows: number;
  written: number;
  ok: boolean;
  error?: string;
  at: string;
}

export type TDetectionStatus = "fired" | "missed" | "inconclusive" | "untested" | "error" | "no_rule";

/** Outcome of one detection the plan expects, measured around the last ship. */
export interface IDetectionResult {
  rule_id?: string;
  name: string;
  severity?: string;
  disabled?: boolean;
  steps: string[];
  tables?: string[];
  status: TDetectionStatus;
  matches: number;
  baseline?: number;
  detail?: string;
  tested_at?: string;
}

export interface IUsage {
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_creation_tokens: number;
  last_context_tokens: number;
  requests: number;
}

export interface ISessionView {
  id: string;
  title: string;
  status: TSessionStatus;
  last_error?: string;
  created_at: string;
  updated_at: string;
  settings: ISettings;
  transcript: IEntry[];
  counts: ITableCount[];
  plan: IPlan | null;
  gaps: IGap[];
  finalized: IFinalization | null;
  ships: IShipRecord[];
  detections: IDetectionResult[];
  usage: IUsage;
  turns: number;
}

export interface ISessionSummary {
  id: string;
  title: string;
  status: TSessionStatus;
  updated_at: string;
  created_at: string;
  rows: number;
  malicious: number;
  tables: number;
  gaps: number;
  finalized: boolean;
}

export interface IRow {
  index: number;
  kind: TRowKind;
  step?: string;
  data: Record<string, TJsonValue>;
}

export interface IRowsPage {
  table: string;
  time_column?: string;
  columns: string[];
  total: number;
  offset?: number;
  rows: IRow[];
}

export interface ITimelineEvent {
  table: string;
  time: string;
  action_type?: string;
  step?: string;
  summary: string;
}

export interface IManifestTable {
  time_column: string;
  total: number;
  bau: number;
  malicious: number;
  earliest?: string;
  latest?: string;
  file: string;
}

export interface IManifest {
  run_id: string;
  session_id: string;
  generated_at: string;
  scenario: string;
  // Go nil slices encode as null.
  mitre_techniques: string[] | null;
  expected_detections: string[] | null;
  attack_timeline: ITimelineEvent[] | null;
  coverage_gaps: IGap[] | null;
  tables: Record<string, IManifestTable>;
  agent_summary?: string;
}

export interface ITableBrief {
  name: string;
  description: string;
  time_column: string;
  event_field: string;
  columns: number;
  action_types: number;
  row_count: number;
}

export interface ISchemaView {
  loaded: boolean;
  source?: "live" | "cache";
  fetched_at?: string;
  tables: ITableBrief[];
  /** How many fried-plantains detection rules are loaded. */
  rules: number;
}

export interface IScenarioExample {
  file: string;
  name: string;
  description: string;
  steps: number;
}

export interface ICmdbSummary {
  organization: string;
  users: number;
  workstations: number;
  servers: number;
  cloud_accounts: number;
}

export interface IAppConfig {
  model: string;
  effort: string;
  fp_base_url: string;
  fp_configured: boolean;
  cmdb: { loaded: boolean; example: boolean; error?: string; summary?: ICmdbSummary };
  warnings: string[];
  max_context_tokens: number;
  defaults: ISettings;
}

export interface IFinding {
  row: number;
  column: string;
  pattern: string;
  excerpt: string;
}

export interface IShipResult {
  table: string;
  rows: number;
  written: number;
  ok: boolean;
  error?: string;
  findings?: IFinding[];
}

/** Go's agent.TurnError (exported fields, no JSON tags). */
export interface ITurnError {
  Kind: string;
  Status: number;
  Message: string;
}

export interface IUsageEvent {
  usage: IUsage;
  context_tokens: number;
  context_limit: number;
  warn: boolean;
}

/** One SSE event from /api/sessions/{id}/events, discriminated on type. */
export type TAgentEvent =
  | { type: "hello"; data: { running: boolean } }
  | { type: "turn_start"; data?: { at: string } }
  | { type: "message_start"; data: { iteration: number; model: string } }
  | { type: "block_start"; data: { index: number; block: string; id?: string; name?: string } }
  | { type: "thinking_delta"; data: { index: number; text: string } }
  | { type: "text_delta"; data: { index: number; text: string } }
  | { type: "tool_input_delta"; data: { index: number; bytes: number } }
  | { type: "block_stop"; data: { index: number } }
  | { type: "tool_call"; data: { id: string; name: string; input: string } }
  | { type: "tool_result"; data: { id: string; name: string; is_error: boolean; summary: string } }
  | { type: "counts"; data: ITableCount[] | null }
  | { type: "plan"; data: IPlan | null }
  | { type: "gaps"; data: IGap[] | null }
  | { type: "finalized"; data: IFinalization }
  | { type: "usage"; data: IUsageEvent }
  | { type: "warning"; data: { message: string } }
  | { type: "refusal"; data: { category: string; explanation: string } }
  | { type: "error"; data: ITurnError }
  | { type: "ship_progress"; data: { table: string; state: "uploading" | "done" | "failed"; rows?: number; written?: number; error?: string } }
  | { type: "turn_end"; data: { status: "ok" | "error" } };
