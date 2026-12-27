import { age, dateTime } from "./format";
import { normalizeFirewall, textOrEmpty, textOrUnknown } from "./patrol";
import type {
  FirewallState,
  SecurityFirewallSource,
  SecurityReport,
  SecuritySource,
  SecurityStatus,
} from "./types";

/** Same thresholds as internal/api/security.go: stale >900s, future >45s. */
export const SECURITY_STALE_SECS = 900;
export const SECURITY_FUTURE_TOLERANCE_SECS = 45;

export type SecurityFreshnessState = "current" | "stale" | "unavailable" | "unknown";

export interface SecurityFreshness {
  state: SecurityFreshnessState;
  label: string;
  observedAt: string | null;
  observedMs: number | null;
  ageSecs: number | null;
  reason: string;
}

export function securityStateLabel(state: SecurityFreshnessState): string {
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

/**
 * Ages the security snapshot against the server-anchored clock. Missing,
 * stale or future-skewed evidence is withheld as Unknown/Stale; it is never
 * rendered as zero bans or as a healthy state.
 */
export function evaluateSecurity(
  report: SecurityReport | null | undefined,
  nowMs: number,
): SecurityFreshness {
  if (!report) {
    return {
      state: "unavailable",
      label: securityStateLabel("unavailable"),
      observedAt: null,
      observedMs: null,
      ageSecs: null,
      reason:
        "No security report for this node (not collected or not yet reported). Unknown, not all-clear.",
    };
  }
  const observedAt =
    typeof report.observed_at === "string" && report.observed_at.trim().length > 0
      ? report.observed_at
      : null;
  const observedMs = observedAt === null ? NaN : Date.parse(observedAt);
  if (observedAt === null || Number.isNaN(observedMs)) {
    return {
      state: "unknown",
      label: securityStateLabel("unknown"),
      observedAt,
      observedMs: null,
      ageSecs: null,
      reason: "Security report timestamp is missing or unreadable. Values withheld as Unknown.",
    };
  }
  const ageSecs = (nowMs - observedMs) / 1000;
  const roundedAge = Math.round(ageSecs);
  if (ageSecs < -SECURITY_FUTURE_TOLERANCE_SECS) {
    return {
      state: "unknown",
      label: securityStateLabel("unknown"),
      observedAt,
      observedMs,
      ageSecs: roundedAge,
      reason: `Security report timestamp is ${Math.abs(roundedAge)}s ahead of the server clock (tolerance ${SECURITY_FUTURE_TOLERANCE_SECS}s). Values withheld as Unknown.`,
    };
  }
  if (ageSecs > SECURITY_STALE_SECS) {
    return {
      state: "stale",
      label: securityStateLabel("stale"),
      observedAt,
      observedMs,
      ageSecs: roundedAge,
      reason: `Security report is ${age(ageSecs)} old (limit 900s). Values withheld; stale data is not evidence that there are no bans or that security is normal.`,
    };
  }
  return {
    state: "current",
    label: securityStateLabel("current"),
    observedAt,
    observedMs,
    ageSecs: roundedAge,
    reason: `Security report is current (${age(ageSecs)}).`,
  };
}

export function securityCheckedLabel(f: SecurityFreshness): string {
  if (f.state === "unavailable") return "Not checked — no security report";
  if (f.observedAt === null || f.observedMs === null) return "Checked time unavailable";
  const agePart = f.ageSecs === null ? "" : ` · ${age(f.ageSecs)}`;
  return `Checked ${dateTime(f.observedAt)}${agePart}`;
}

export function normalizeSecurityStatus(value: unknown): SecurityStatus {
  return value === "complete" || value === "partial" ? value : "unknown";
}

export function normalizeSecurityFirewall(value: unknown): FirewallState {
  return normalizeFirewall(value);
}

export function normalizeFirewallSource(value: unknown): SecurityFirewallSource {
  return value === "ufw-service" || value === "firewalld-service" ? value : "unknown";
}

/** Only the contract's closed source names are displayed; anything else is Unknown. */
export function normalizeSecuritySourceName(value: unknown): string {
  const name = textOrEmpty(value);
  if (name === "singbox-protect" || name === "ufw-config") return name;
  if (/^fail2ban:[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(name)) return name;
  return "Unknown source";
}

export function securityTextOrUnknown(value: unknown): string {
  return textOrUnknown(value);
}

export interface EffectiveCoverage {
  coverage: SecurityStatus;
  label: string;
  tone: string;
  note: string;
}

/**
 * Defensive mirror of the server's "complete" rule: complete requires at
 * least one source and every source complete. A contradictory payload is
 * downgraded and the gap is shown instead of claiming all-clear.
 */
export function effectiveCoverage(
  statusValue: unknown,
  sources: SecuritySource[] | null,
): EffectiveCoverage {
  const status = normalizeSecurityStatus(statusValue);
  if (sources === null) {
    return {
      coverage: "unknown",
      label: "Unknown",
      tone: "unknown",
      note: "Ban source list was not reported — coverage is Unknown.",
    };
  }
  if (sources.length === 0) {
    if (status === "complete") {
      return {
        coverage: "unknown",
        label: "Unknown",
        tone: "unknown",
        note: "Coverage was marked complete but no ban sources were reported — treated as Unknown, not all-clear.",
      };
    }
    return {
      coverage: status === "partial" ? "partial" : "unknown",
      label: status === "partial" ? "Partial" : "Unknown",
      tone: status === "partial" ? "warn" : "unknown",
      note:
        status === "partial"
          ? "Ban coverage is Partial — no ban sources were reported; incomplete evidence."
          : "Ban coverage is Unknown — no ban sources were reported.",
    };
  }
  if (status === "complete" && sources.some((s) => normalizeSecurityStatus(s?.status) !== "complete")) {
    return {
      coverage: "partial",
      label: "Partial",
      tone: "warn",
      note: "Coverage was marked complete but at least one source is not complete — treated as Partial.",
    };
  }
  if (status === "partial") {
    return {
      coverage: "partial",
      label: "Partial",
      tone: "warn",
      note: "Ban coverage is Partial — incomplete ban evidence; not all-clear.",
    };
  }
  if (status === "unknown") {
    return {
      coverage: "unknown",
      label: "Unknown",
      tone: "unknown",
      note: "Ban coverage is Unknown — sources do not provide confirmed complete evidence.",
    };
  }
  return { coverage: "complete", label: "Complete", tone: "ok", note: "" };
}
