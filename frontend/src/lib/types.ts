export interface UserPublic {
  id: number;
  username: string;
  email: string;
  full_name: string;
  role: "ADMIN" | "RESPONDER" | "ANALYST" | "AUDITOR" | string;
}

export interface DeviceInfo {
  device_id: string;
  hostname: string;
  role: string;
  vendor: string;
  os_version: string;
  mgmt_ip: string;
  site: string;
  status: string;
  is_cold_start: boolean;
  observation_count: number;
  cold_start_k: number;
  cold_start_alpha: number;
  cold_start_maturity_pct: number;
  role_weight_pct: number;
  state_sha256: string;
  active_tunnels: number;
  active_routes: number;
  active_sessions: number;
  open_incidents: number;
  updated_at: string | null;
}

export interface TelemetryEventItem {
  event_id: string;
  timestamp: string;
  original_timestamp?: string;
  clock_skew_seconds?: number;
  parser_name: string;
  vendor: string;
  plane: string;
  device_id: string;
  actor_id: string;
  event_type: string;
  severity_hint?: number;
  baseline_deviation?: number;
  anomaly_score: number;
  ticket_id?: string | null;
  ticket_status: string;
  ticket_reason?: string;
  ticket_flag?: string | null;
  scope_tag?: string;
  summary: string;
  incident_id?: string | null;
  scenario_tag?: string | null;
}

export interface EvidenceItem {
  event_id: string;
  timestamp: string;
  plane: string;
  event_type: string;
  device_id: string;
  actor_id: string;
  vendor: string;
  anomaly_score: number;
  baseline_deviation: number;
  ticket_status: string;
  ticket_id?: string | null;
  scope_tag: string;
  summary: string;
}

export interface ContainmentActionItem {
  action_id: string;
  incident_id: string;
  device_id: string;
  action_type: string;
  status: "executed" | "undone" | string;
  executed_by: string;
  undone_by?: string | null;
  pre_snapshot_id: string;
  pre_action_sha256: string;
  post_action_sha256: string;
  restored_sha256?: string | null;
  sha256_verified?: boolean | null;
  action_diff: string;
  restore_diff: string;
  params: Record<string, unknown>;
  summary: string;
  executed_at: string | null;
  undone_at: string | null;
}

export interface IncidentItem {
  incident_id: string;
  title: string;
  device_id: string;
  actor_id: string;
  attack_stage: string;
  severity: string;
  status: string;
  confidence_score: number;
  structural_score: number;
  neural_score: number;
  planes: string[];
  evidence_chain: EvidenceItem[];
  graph: {
    nodes: Array<{
      id: string;
      type: string;
      position: { x: number; y: number };
      data: {
        event_id: string;
        step: number;
        plane: string;
        event_type: string;
        device_id: string;
        actor_id: string;
        timestamp: string;
        anomaly_score: number;
        ticket_status: string;
        ticket_id?: string | null;
        summary: string;
        vendor: string;
      };
    }>;
    edges: Array<{
      id: string;
      source: string;
      target: string;
      label: string;
      animated?: boolean;
    }>;
    node_count: number;
    edge_count: number;
    is_dag: boolean;
  };
  score_breakdown: Record<string, unknown>;
  recommended_action: string;
  recommended_action_params: Record<string, unknown>;
  ticket_violation: boolean;
  ticket_id?: string | null;
  config_diff: string;
  scenario_id?: string | null;
  event_count: number;
  first_seen_at: string | null;
  last_seen_at: string | null;
  created_at: string | null;
  actions?: ContainmentActionItem[];
}

export interface ScenarioMeta {
  scenario_id: string;
  category: "attack" | "legitimate" | string;
  name: string;
  family: string;
  device_id: string;
  description: string;
  expected_incident: boolean;
  expected_ticket_violation: boolean;
  expected_suppressed: boolean;
  recommended_action: string;
}

export interface ScenarioRunSummary {
  run_id: string;
  scenario_id: string;
  category: string;
  name: string;
  verdict: string;
  events_ingested: number;
  suppressed_count: number;
  scope_violations: number;
  incidents_created: number;
  incident_id?: string | null;
  confidence_score?: number | null;
  created_at: string;
}

export interface ScenarioRunResult {
  run_id: string;
  scenario?: { scenario_id: string; category: string; name: string; description: string };
  dataset_id?: string;
  dataset_name?: string;
  verdict: string;
  events_ingested: number;
  suppressed_count?: number;
  scope_violations?: number;
  incidents_created: number;
  evaluation: {
    is_incident: boolean;
    confidence_score: number;
    structural_score: number;
    neural_score: number;
    attack_stage: string;
    evidence_summary: string;
    ticket_violation: boolean;
    recommended_action: string;
  };
  incident: IncidentItem | null;
  events: TelemetryEventItem[];
}

export interface DatasetMeta {
  dataset_id: string;
  name: string;
  records: number;
  format: string;
  source: string;
}

export interface LofoModelMetrics {
  precision: number;
  recall: number;
  f1_score: number;
  fpr: number;
  roc_auc: number;
  mttd_seconds: number;
  tp: number;
  fp: number;
  fn: number;
  tn: number;
  alert_reduction_pct?: number;
}

export interface LofoResults {
  run_id: string;
  evaluated_at: string;
  trials_per_scenario: number;
  folds: number;
  duration_ms: number;
  summary: {
    edgesentinel: LofoModelMetrics;
    suricata: LofoModelMetrics;
    isolation_forest: LofoModelMetrics;
    alert_reduction_vs_suricata_pct: number;
    alert_reduction_vs_isolation_forest_pct: number;
  };
  per_family: Array<{
    scenario_id: string;
    family: string;
    name: string;
    edgesentinel: LofoModelMetrics;
    suricata: LofoModelMetrics;
    isolation_forest: LofoModelMetrics;
  }>;
}

export interface AuditEntry {
  id: number;
  timestamp: string;
  actor: string;
  role: string;
  action: string;
  target: string;
  outcome: string;
  details: Record<string, unknown>;
  prev_hash: string;
  entry_hash: string;
}

export interface AuditVerifyResult {
  valid: boolean;
  total_entries: number;
  broken_at_id: number | null;
  reason: string | null;
  expected_hash: string;
  actual_hash: string;
  head_hash: string;
  checked_at: string;
}

export interface ParserMeta {
  parser_name: string;
  vendor: string;
  plane: string;
  supported_source_types: string[];
  description: string;
  version: string;
}
