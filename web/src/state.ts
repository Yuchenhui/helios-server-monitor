import type { NodeState, Thresholds } from "./types";

/**
 * Freshness is re-evaluated locally from the timestamps and the server's
 * thresholds, so a node that stops reporting turns stale while the page sits
 * open. The rule order must match storage.Evaluate exactly; a client-side
 * variant would make the list and the detail page disagree.
 */

/** Which condition produced the state. Reasons must not guess at it later. */
export type FreshnessCause =
  | "never"
  | "received_timeout"
  | "observed_stale"
  | "clock_skew"
  | "late"
  | "fresh";

export interface Freshness {
  state: NodeState;
  cause: FreshnessCause;
  stale: boolean;
  late_backfill: boolean;
  clock_skew: boolean;
  /** Whole seconds, for compact labels and age formatting. */
  observedAgeSecs: number;
  receivedAgeSecs: number;
  /** Unrounded seconds, so a 45.4s limit breach is never displayed as "45s". */
  rawObservedAgeSecs: number;
  rawReceivedAgeSecs: number;
}

export interface AgeSource {
  last_observed: string | null;
  last_received: string | null;
  samples: number;
}

const EMPTY: Freshness = {
  state: "never",
  cause: "never",
  stale: false,
  late_backfill: false,
  clock_skew: false,
  observedAgeSecs: 0,
  receivedAgeSecs: 0,
  rawObservedAgeSecs: 0,
  rawReceivedAgeSecs: 0,
};

export function evaluate(source: AgeSource, nowMs: number, t: Thresholds): Freshness {
  const observed = source.last_observed ? Date.parse(source.last_observed) : NaN;
  const received = source.last_received ? Date.parse(source.last_received) : NaN;
  if (!source.samples || Number.isNaN(observed) || Number.isNaN(received)) {
    return EMPTY;
  }
  const observedAge = (nowMs - observed) / 1000;
  const receivedAge = (nowMs - received) / 1000;
  const transportDelay = (received - observed) / 1000;
  const late = transportDelay > t.late_after_secs;

  let state: NodeState = "fresh";
  let cause: FreshnessCause = "fresh";
  if (receivedAge > t.stale_after_secs) {
    state = "stale";
    cause = "received_timeout";
  } else if (late) {
    state = "late";
    cause = "late";
  } else if (observedAge > t.stale_after_secs) {
    state = "stale";
    cause = "observed_stale";
  } else if (observedAge < -t.skew_tolerance_secs) {
    state = "stale";
    cause = "clock_skew";
  }
  return {
    state,
    cause,
    stale: state === "stale",
    late_backfill: late,
    clock_skew: cause === "clock_skew",
    observedAgeSecs: Math.round(observedAge),
    receivedAgeSecs: Math.round(receivedAge),
    rawObservedAgeSecs: observedAge,
    rawReceivedAgeSecs: receivedAge,
  };
}

export function stateLabel(f: Freshness): string {
  switch (f.state) {
    case "never":
      return "Never reported";
    case "stale":
      return f.clock_skew ? "Stale · clock skew" : "Stale";
    case "late":
      return "Late backfill";
    case "fresh":
      return "Online";
  }
}

function seconds(value: number): string {
  return value.toFixed(1);
}

/**
 * One sentence naming the condition that actually fired, with unrounded ages.
 * The three stale causes are kept apart: a recent delivery carrying an old
 * observation is not the same failure as a stopped agent, and a backlog is not
 * evidence that anything is running now.
 */
export function stateReason(f: Freshness, t: Thresholds): string {
  switch (f.cause) {
    case "never":
      return "This node has never sent a report. Telemetry is unknown, not zero.";
    case "received_timeout":
      return `No report received for ${seconds(f.rawReceivedAgeSecs)}s (limit ${t.stale_after_secs}s). Service state and values are unknown.`;
    case "observed_stale":
      return `Newest observation is ${seconds(f.rawObservedAgeSecs)}s old (limit ${t.stale_after_secs}s); its report arrived ${seconds(f.rawReceivedAgeSecs)}s ago. Values are withheld until a fresh report arrives.`;
    case "clock_skew":
      return `Newest observation is dated ${seconds(-f.rawObservedAgeSecs)}s in the future (tolerance ${t.skew_tolerance_secs}s). Clock skew makes its values unreliable.`;
    case "late": {
      const delay = Math.max(0, f.rawObservedAgeSecs - f.rawReceivedAgeSecs);
      return `Newest sample arrived ${seconds(delay)}s after it was taken (limit ${t.late_after_secs}s). The agent is reachable, but this data is not current.`;
    }
    case "fresh":
      return "Reporting normally.";
  }
}
