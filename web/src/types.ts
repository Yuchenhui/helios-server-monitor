export type NodeState = "never" | "stale" | "late" | "fresh";

/** Timing contract returned with every list response. */
export interface Thresholds {
  now: string;
  stale_after_secs: number;
  late_after_secs: number;
  skew_tolerance_secs: number;
}

export interface NodeStatus {
  node_id: string;
  state: NodeState;
  stale: boolean;
  late_backfill: boolean;
  clock_skew: boolean;
  last_received: string | null;
  last_observed: string | null;
  observed_age_secs: number;
  received_age_secs: number;
  samples: number;
}

export interface LatestValues {
  cpu_pct: number | null;
  mem_used_bytes: number | null;
  mem_total_bytes: number | null;
  mem_used_pct: number | null;
  disk_worst_pct: number | null;
  load1: number | null;
  uptime_s: number | null;
}

export interface InspectionSummary {
  id: number;
  node_id: string;
  observed_at: string;
  imported_at: string;
  source: string;
  total: number;
  pass: number;
  fail: number;
  unknown: number;
  coverage_pct: number;
}

export interface InspectionCheck {
  id: string;
  status: "pass" | "fail" | "unknown";
  value?: number;
  unit?: string;
}

export interface InspectionRecord extends InspectionSummary {
  checks: InspectionCheck[];
}

/**
 * Static inventory recorded by the operator. Every field is optional and is
 * display metadata only: it says what the machine is, never what it is doing.
 */
export interface Asset {
  name?: string;
  provider?: string;
  /** Provider logo slug, e.g. "cloud-one". Never a URL. */
  logo?: string;
  region?: string;
  /** Free-form CPU description, e.g. "AMD EPYC 7B13". */
  cpu?: string;
  vcpus?: number;
  ram_mib?: number;
  disk_gib?: number;
  /** IPv4 and/or IPv6 addresses. Masked until the operator reveals one. */
  ips?: string[];
}

export interface OverviewNode extends NodeStatus {
  latest: LatestValues | null;
  inspection: InspectionSummary | null;
  asset?: Asset | null;
}

export interface OverviewResponse extends Thresholds {
  nodes: OverviewNode[];
}

export interface NodesResponse extends Thresholds {
  nodes: NodeStatus[];
}

export interface Metric {
  name: string;
  unit: string;
  dims?: Record<string, string>;
  value: number;
  available: boolean;
}

export interface LatestResponse extends Thresholds {
  node_id: string;
  sample_id?: string;
  observed_at: string | null;
  received_at?: string;
  collector_version?: string;
  metrics: Metric[];
  state: NodeState;
  stale: boolean;
  late_backfill: boolean;
  clock_skew: boolean;
  observed_age_secs: number;
  received_age_secs: number;
}

export interface MetricInfo {
  key: string;
  name: string;
  unit: string;
  dims: Record<string, string>;
  last: string;
  count: number;
}

export interface SeriesPoint {
  at: string;
  min: number;
  avg: number;
  max: number;
  count: number;
  missing: boolean;
}

export interface Series {
  node_id: string;
  metric_key: string;
  name: string;
  unit: string;
  step_seconds: number;
  source: string;
  points: SeriesPoint[];
  from: string;
  to: string;
}

export type Session =
  | { certificate: true; csrf?: never }
  | { certificate?: false; csrf: string; expires_at: string };

export type ThemePreference = "system" | "light" | "dark";

/* ---------- patrol (GET /api/v1/patrol) ---------- */

export type DockerState = "ok" | "absent" | "unknown";
export type ContainerState =
  | "created"
  | "running"
  | "paused"
  | "restarting"
  | "removing"
  | "exited"
  | "dead"
  | "unknown";
export type ContainerHealth = "none" | "starting" | "healthy" | "unhealthy" | "unknown";
export type ServiceState =
  | "active"
  | "inactive"
  | "failed"
  | "activating"
  | "deactivating"
  | "reloading"
  | "unknown";
export type PackageManager = "apt" | "yum" | "unknown";
export type IndexState = "ok" | "stale" | "unknown";
export type EventAction = "install" | "upgrade" | "remove" | "unknown";
export type FirewallState = "active" | "inactive" | "unknown";
export type RepoState = "ok" | "stale" | "unknown";

export interface PatrolContainer {
  name?: string | null;
  image?: string | null;
  state?: string | null;
  health?: string | null;
  restarts?: number | null;
  oom?: boolean | null;
  memory_bytes?: number | null;
  cpu_pct?: number | null;
}

export interface PatrolService {
  name?: string | null;
  state?: string | null;
}

export interface FastPatrol {
  observed_at?: string | null;
  docker?: string | null;
  containers?: PatrolContainer[] | null;
  services?: PatrolService[] | null;
  failed_units?: number | null;
}

export interface PatrolUpdate {
  name?: string | null;
  version?: string | null;
}

export interface PatrolEvent {
  at?: string | null;
  action?: string | null;
  name?: string | null;
  version?: string | null;
}

export interface PatrolRepository {
  name?: string | null;
  state?: string | null;
  age_hours?: number | null;
}

export interface DailyPatrol {
  observed_at?: string | null;
  manager?: string | null;
  index_state?: string | null;
  index_age_hours?: number | null;
  pending?: number | null;
  updates?: PatrolUpdate[] | null;
  events?: PatrolEvent[] | null;
  cert_days?: number | null;
  last_backup_age_hours?: number | null;
  ssh_failed?: number | null;
  banned?: number | null;
  firewall?: string | null;
  reboot_required?: boolean | null;
  repositories?: PatrolRepository[] | null;
}

export interface PatrolNode {
  node_id: string;
  fast?: FastPatrol | null;
  daily?: DailyPatrol | null;
}

export interface PatrolResponse {
  now: string;
  nodes: PatrolNode[];
}

/* ---------- security (GET /api/v1/security, GET /api/v1/bans.txt) ---------- */

export type SecurityStatus = "complete" | "partial" | "unknown";
export type SecurityFirewallSource = "ufw-service" | "firewalld-service" | "unknown";

export interface SecuritySSHCounts {
  failed_1h?: number | null;
  failed_24h?: number | null;
  invalid_24h?: number | null;
  password_failed_24h?: number | null;
  accepted_24h?: number | null;
  unique_sources_24h?: number | null;
}

export interface SecuritySource {
  name?: string | null;
  status?: string | null;
  count?: number | null;
}

export interface SecurityReport {
  observed_at?: string | null;
  status?: string | null;
  firewall?: string | null;
  firewall_source?: string | null;
  ssh?: SecuritySSHCounts | null;
  sources?: SecuritySource[] | null;
}

export interface SecurityNode {
  node_id: string;
  security: SecurityReport | null;
  unique_banned?: number | null;
  exportable?: boolean;
}

export interface SecurityResponse {
  now: string;
  nodes: SecurityNode[];
}

export interface BanTextResponse {
  text: string;
  coveredNodes: number | null;
  banCount: number | null;
}
