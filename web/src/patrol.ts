import { age, dateTime } from "./format";
import type {
  ContainerHealth,
  ContainerState,
  DockerState,
  EventAction,
  FirewallState,
  IndexState,
  PackageManager,
  ServiceState,
} from "./types";

/**
 * Client-side patrol freshness. The server returns the raw latest summaries;
 * ageing happens against the server-anchored clock so a silent node's
 * snapshot turns stale (or future-skewed) while the page stays open.
 *
 * Thresholds from the frozen patrol contract:
 *   fast stale > 180s, daily stale > 30h, future > 45s -> Unknown.
 * A stale snapshot is never re-labelled as a stopped or failed service.
 */
export const PATROL_FAST_STALE_SECS = 180;
export const PATROL_DAILY_STALE_SECS = 30 * 3600;
export const PATROL_FUTURE_TOLERANCE_SECS = 45;

export type PatrolFreshnessState = "current" | "stale" | "unavailable" | "unknown";

export interface PatrolFreshness {
  state: PatrolFreshnessState;
  label: string;
  observedAt: string | null;
  observedMs: number | null;
  /** Whole seconds; negative means the observation is ahead of the server. */
  ageSecs: number | null;
  reason: string;
}

export type PatrolKind = "fast" | "daily";

export function patrolStateLabel(state: PatrolFreshnessState): string {
  switch (state) {
    case "current":
      return "Current";
    case "stale":
      return "Stale";
    case "unavailable":
      return "Unavailable";
    case "unknown":
      return "Unknown";
  }
}

function limitText(kind: PatrolKind): string {
  return kind === "fast" ? "180s" : "30h";
}

function kindText(kind: PatrolKind): string {
  return kind === "fast" ? "Fast" : "Daily";
}

export function evaluatePatrol(
  record: { observed_at?: string | null } | null | undefined,
  kind: PatrolKind,
  nowMs: number,
): PatrolFreshness {
  if (!record) {
    return {
      state: "unavailable",
      label: patrolStateLabel("unavailable"),
      observedAt: null,
      observedMs: null,
      ageSecs: null,
      reason: `No ${kind} patrol report for this node. Values are Unknown, not all-clear.`,
    };
  }
  const observedAt =
    typeof record.observed_at === "string" && record.observed_at.trim().length > 0
      ? record.observed_at
      : null;
  const observedMs = observedAt === null ? NaN : Date.parse(observedAt);
  if (observedAt === null || Number.isNaN(observedMs)) {
    return {
      state: "unknown",
      label: patrolStateLabel("unknown"),
      observedAt,
      observedMs: null,
      ageSecs: null,
      reason: `${kindText(kind)} report timestamp is missing or unreadable. Values withheld as Unknown.`,
    };
  }
  const ageSecs = (nowMs - observedMs) / 1000;
  const roundedAge = Math.round(ageSecs);
  const limit = kind === "fast" ? PATROL_FAST_STALE_SECS : PATROL_DAILY_STALE_SECS;

  if (ageSecs < -PATROL_FUTURE_TOLERANCE_SECS) {
    return {
      state: "unknown",
      label: patrolStateLabel("unknown"),
      observedAt,
      observedMs,
      ageSecs: roundedAge,
      reason: `${kindText(kind)} report timestamp is ${Math.abs(roundedAge)}s ahead of the server clock (tolerance ${PATROL_FUTURE_TOLERANCE_SECS}s). Values withheld as Unknown.`,
    };
  }
  if (ageSecs > limit) {
    return {
      state: "stale",
      label: patrolStateLabel("stale"),
      observedAt,
      observedMs,
      ageSecs: roundedAge,
      reason: `${kindText(kind)} report is ${age(ageSecs)} old (limit ${limitText(kind)}). Values are last reported, not current; a stale report is not evidence that a service is down.`,
    };
  }
  return {
    state: "current",
    label: patrolStateLabel("current"),
    observedAt,
    observedMs,
    ageSecs: roundedAge,
    reason: `${kindText(kind)} report is current (${age(ageSecs)}).`,
  };
}

/** "Checked <local date/time> · <age>" or why no timestamp exists. */
export function checkedLabel(f: PatrolFreshness): string {
  if (f.state === "unavailable") return "Not checked — no report";
  if (f.observedAt === null || f.observedMs === null) return "Checked time unavailable";
  const agePart = f.ageSecs === null ? "" : ` · ${age(f.ageSecs)}`;
  return `Checked ${dateTime(f.observedAt)}${agePart}`;
}

/* ---------- enum normalisation: unknown values never become "ok" ---------- */

const CONTAINER_STATES: readonly ContainerState[] = [
  "created",
  "running",
  "paused",
  "restarting",
  "removing",
  "exited",
  "dead",
];
const CONTAINER_HEALTHS: readonly ContainerHealth[] = ["none", "starting", "healthy", "unhealthy"];
const SERVICE_STATES: readonly ServiceState[] = [
  "active",
  "inactive",
  "failed",
  "activating",
  "deactivating",
  "reloading",
];

export function normalizeDocker(value: unknown): DockerState {
  return value === "ok" || value === "absent" ? value : "unknown";
}

export function normalizeContainerState(value: unknown): ContainerState {
  return typeof value === "string" && (CONTAINER_STATES as readonly string[]).includes(value)
    ? (value as ContainerState)
    : "unknown";
}

export function normalizeHealth(value: unknown): ContainerHealth {
  return typeof value === "string" && (CONTAINER_HEALTHS as readonly string[]).includes(value)
    ? (value as ContainerHealth)
    : "unknown";
}

export function normalizeServiceState(value: unknown): ServiceState {
  return typeof value === "string" && (SERVICE_STATES as readonly string[]).includes(value)
    ? (value as ServiceState)
    : "unknown";
}

export function normalizeManager(value: unknown): PackageManager {
  return value === "apt" || value === "yum" ? value : "unknown";
}

export function normalizeIndexState(value: unknown): IndexState {
  return value === "ok" || value === "stale" ? value : "unknown";
}

export function normalizeFirewall(value: unknown): FirewallState {
  return value === "active" || value === "inactive" ? value : "unknown";
}

export function normalizeAction(value: unknown): EventAction {
  return value === "install" || value === "upgrade" || value === "remove" ? value : "unknown";
}

/* ---------- defensive scalar readers: missing -> null, never 0 ---------- */

export function finiteOrNull(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

export function nonNegativeOrNull(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) && value >= 0 ? value : null;
}

export function boolOrNull(value: unknown): boolean | null {
  return typeof value === "boolean" ? value : null;
}

export function textOrUnknown(value: unknown): string {
  return typeof value === "string" && value.trim().length > 0 ? value.trim() : "Unknown";
}

export function textOrEmpty(value: unknown): string {
  return typeof value === "string" ? value.trim() : "";
}

/** Compact hours for age fields; negative/absent -> Unknown. */
export function hoursLabel(hours: number | null): string {
  if (hours === null || hours < 0) return "Unknown";
  if (hours < 1) return `${Math.round(hours * 60)}m`;
  if (hours < 48) return `${hours.toFixed(1)}h`;
  return `${(hours / 24).toFixed(1)}d`;
}

export function hoursAgoLabel(hours: number | null): string {
  const label = hoursLabel(hours);
  return label === "Unknown" ? label : `${label} ago`;
}

export function countLabel(value: number | null): string {
  if (value === null) return "Unknown";
  if (Number.isInteger(value)) return value.toLocaleString();
  return value.toFixed(1);
}
