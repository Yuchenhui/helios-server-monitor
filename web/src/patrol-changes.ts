import type {
  ContainerHealth,
  ContainerState,
  DailyPatrol,
  DockerState,
  FastPatrol,
  FirewallState,
  IndexState,
  PackageManager,
  PatrolResponse,
  RepoState,
  ServiceState,
} from "./types";
import {
  boolOrNull,
  nonNegativeOrNull,
  normalizeAction,
  normalizeContainerState,
  normalizeDocker,
  normalizeFirewall,
  normalizeHealth,
  normalizeIndexState,
  normalizeManager,
  normalizeServiceState,
  textOrEmpty,
} from "./patrol";

export type ChangeCategory = "package" | "container" | "service" | "system" | "security";

/** One in-page notification entry. `key` is the dedupe identity. */
export interface PatrolChange {
  key: string;
  node: string;
  category: ChangeCategory;
  title: string;
  detail: string;
  /** Source timestamp when the wire provides one (observed_at / event at). */
  at: string | null;
  /** Local server-anchored clock time when the change was first detected. */
  detectedAt: number;
}

interface ContainerSnap {
  image: string;
  state: ContainerState;
  health: ContainerHealth;
  restarts: number | null;
  oom: boolean | null;
}

interface FastSnap {
  docker: DockerState;
  containers: Map<string, ContainerSnap> | null;
  services: Map<string, ServiceState> | null;
  failedUnits: number | null;
  observedAt: string | null;
}

interface DailySnap {
  manager: PackageManager;
  firewall: FirewallState;
  rebootRequired: boolean | null;
  indexState: IndexState;
  repositories: Map<string, RepoState> | null;
  eventsKnown: boolean;
  updatesKnown: boolean;
  observedAt: string | null;
}

function snapshotFast(fast: FastPatrol): FastSnap {
  let containers: Map<string, ContainerSnap> | null = null;
  if (Array.isArray(fast.containers)) {
    containers = new Map();
    for (const item of fast.containers) {
      const name = textOrEmpty(item?.name);
      if (name.length === 0 || containers.has(name)) continue;
      containers.set(name, {
        image: textOrEmpty(item?.image) || "Unknown",
        state: normalizeContainerState(item?.state),
        health: normalizeHealth(item?.health),
        restarts: nonNegativeOrNull(item?.restarts),
        oom: boolOrNull(item?.oom),
      });
    }
  }
  let services: Map<string, ServiceState> | null = null;
  if (Array.isArray(fast.services)) {
    services = new Map();
    for (const item of fast.services) {
      const name = textOrEmpty(item?.name);
      if (name.length === 0 || services.has(name)) continue;
      services.set(name, normalizeServiceState(item?.state));
    }
  }
  return {
    docker: normalizeDocker(fast.docker),
    containers,
    services,
    failedUnits: nonNegativeOrNull(fast.failed_units),
    observedAt: textOrEmpty(fast.observed_at) || null,
  };
}

function snapshotDaily(daily: DailyPatrol): DailySnap {
  let repositories: Map<string, RepoState> | null = null;
  if (Array.isArray(daily.repositories)) {
    repositories = new Map();
    for (const item of daily.repositories) {
      const name = textOrEmpty(item?.name);
      if (name.length === 0 || repositories.has(name)) continue;
      repositories.set(name, normalizeIndexState(item?.state));
    }
  }
  return {
    manager: normalizeManager(daily.manager),
    firewall: normalizeFirewall(daily.firewall),
    rebootRequired: boolOrNull(daily.reboot_required),
    indexState: normalizeIndexState(daily.index_state),
    repositories,
    eventsKnown: Array.isArray(daily.events),
    updatesKnown: Array.isArray(daily.updates),
    observedAt: textOrEmpty(daily.observed_at) || null,
  };
}

function eventKey(nodeID: string, at: unknown, action: string, name: unknown, version: unknown): string {
  return `event|${nodeID}|${textOrEmpty(at)}|${action}|${textOrEmpty(name)}|${textOrEmpty(version)}`;
}

function updateKey(nodeID: string, name: unknown, version: unknown): string {
  return `update|${nodeID}|${textOrEmpty(name)}|${textOrEmpty(version)}`;
}

function actionVerb(action: string): string {
  switch (action) {
    case "install":
      return "Installed";
    case "upgrade":
      return "Upgraded";
    case "remove":
      return "Removed";
    default:
      return "Changed";
  }
}

/**
 * Turns consecutive patrol polls into deduplicated in-page change entries.
 * First observation of a node/kind (and a newly supported list field) is a
 * silent baseline: existing history is not announced as "new". Entries stay
 * local to the page; logout resets the tracker.
 */
export class PatrolChangeTracker {
  private seen = new Set<string>();
  private fast = new Map<string, FastSnap>();
  private daily = new Map<string, DailySnap>();

  reset(): void {
    this.seen.clear();
    this.fast.clear();
    this.daily.clear();
  }

  private claim(key: string): boolean {
    if (this.seen.has(key)) return false;
    this.seen.add(key);
    return true;
  }

  observe(response: PatrolResponse, nowMs: number): PatrolChange[] {
    const out: PatrolChange[] = [];
    const nodes = Array.isArray(response.nodes) ? response.nodes : [];
    for (const node of nodes) {
      const nodeID = textOrEmpty(node?.node_id);
      if (nodeID.length === 0) continue;
      if (node?.fast) {
        const next = snapshotFast(node.fast);
        const prev = this.fast.get(nodeID);
        if (prev) this.diffFast(nodeID, prev, next, nowMs, out);
        this.fast.set(nodeID, next);
      }
      if (node?.daily) {
        const next = snapshotDaily(node.daily);
        const prev = this.daily.get(nodeID);
        if (prev) this.diffDaily(nodeID, prev, next, node.daily, nowMs, out);
        else this.baselineDaily(nodeID, node.daily);
        this.daily.set(nodeID, next);
      }
    }
    return out;
  }

  private baselineDaily(nodeID: string, daily: DailyPatrol): void {
    for (const ev of Array.isArray(daily.events) ? daily.events : []) {
      const action = normalizeAction(ev?.action);
      if (action === "unknown") continue;
      this.seen.add(eventKey(nodeID, ev?.at, action, ev?.name, ev?.version));
    }
    for (const item of Array.isArray(daily.updates) ? daily.updates : []) {
      this.seen.add(updateKey(nodeID, item?.name, item?.version));
    }
  }

  private diffFast(
    nodeID: string,
    prev: FastSnap,
    next: FastSnap,
    nowMs: number,
    out: PatrolChange[],
  ): void {
    const ts = next.observedAt ?? "";
    const at = next.observedAt;
    const emit = (
      key: string,
      category: ChangeCategory,
      title: string,
      detail: string,
    ) => {
      if (!this.claim(key)) return;
      out.push({ key, node: nodeID, category, title, detail, at, detectedAt: nowMs });
    };

    if (prev.docker !== "unknown" && next.docker !== "unknown" && prev.docker !== next.docker) {
      emit(
        `docker|${nodeID}|${prev.docker}|${next.docker}|${ts}`,
        "system",
        `Docker: ${prev.docker} → ${next.docker}`,
        "Container runtime availability changed on this node.",
      );
    }

    if (prev.containers && next.containers) {
      for (const [name, cur] of next.containers) {
        const before = prev.containers.get(name);
        if (!before) {
          emit(
            `ctr-new|${nodeID}|${name}|${cur.state}|${ts}`,
            "container",
            `${name}: container appeared (${cur.state})`,
            `Image ${cur.image}.`,
          );
          continue;
        }
        if (before.state !== cur.state) {
          emit(
            `ctr-state|${nodeID}|${name}|${before.state}|${cur.state}|${ts}`,
            "container",
            `${name}: state ${before.state} → ${cur.state}`,
            `Image ${cur.image}.`,
          );
        }
        if (
          before.health !== cur.health &&
          before.health !== "unknown" &&
          cur.health !== "unknown"
        ) {
          emit(
            `ctr-health|${nodeID}|${name}|${before.health}|${cur.health}|${ts}`,
            "container",
            `${name}: health ${before.health} → ${cur.health}`,
            `Image ${cur.image}.`,
          );
        }
        if (before.restarts !== null && cur.restarts !== null && cur.restarts > before.restarts) {
          emit(
            `ctr-restarts|${nodeID}|${name}|${before.restarts}|${cur.restarts}|${ts}`,
            "container",
            `${name}: restarts ${before.restarts} → ${cur.restarts}`,
            `Image ${cur.image}.`,
          );
        }
        if (before.oom !== true && cur.oom === true) {
          emit(
            `ctr-oom|${nodeID}|${name}|${ts}`,
            "container",
            `${name}: OOM flagged`,
            `Out-of-memory kill reported for image ${cur.image}.`,
          );
        }
      }
    }

    if (prev.services && next.services) {
      for (const [name, state] of next.services) {
        const before = prev.services.get(name);
        if (before === undefined) {
          emit(
            `svc-new|${nodeID}|${name}|${state}|${ts}`,
            "service",
            `Service ${name} appeared (${state})`,
            "systemd unit reported for the first time.",
          );
        } else if (before !== state) {
          emit(
            `svc|${nodeID}|${name}|${before}|${state}|${ts}`,
            "service",
            `Service ${name}: ${before} → ${state}`,
            "systemd unit state changed.",
          );
        }
      }
    }

    if (
      prev.failedUnits !== null &&
      next.failedUnits !== null &&
      prev.failedUnits !== next.failedUnits
    ) {
      emit(
        `failed-units|${nodeID}|${prev.failedUnits}|${next.failedUnits}|${ts}`,
        "system",
        `Failed systemd units: ${prev.failedUnits} → ${next.failedUnits}`,
        "systemd failed-unit count changed.",
      );
    }
  }

  private diffDaily(
    nodeID: string,
    prev: DailySnap,
    next: DailySnap,
    daily: DailyPatrol,
    nowMs: number,
    out: PatrolChange[],
  ): void {
    const ts = next.observedAt ?? "";
    const emit = (key: string, category: ChangeCategory, title: string, detail: string, at: string | null) => {
      if (!this.claim(key)) return;
      out.push({ key, node: nodeID, category, title, detail, at, detectedAt: nowMs });
    };
    const manager = normalizeManager(daily.manager);

    for (const ev of Array.isArray(daily.events) ? daily.events : []) {
      const action = normalizeAction(ev?.action);
      if (action === "unknown") continue;
      const key = eventKey(nodeID, ev?.at, action, ev?.name, ev?.version);
      if (this.seen.has(key)) continue;
      if (!prev.eventsKnown) {
        this.seen.add(key);
        continue;
      }
      const name = textOrEmpty(ev?.name) || "Unknown package";
      const version = textOrEmpty(ev?.version);
      const at = textOrEmpty(ev?.at) || next.observedAt;
      emit(
        key,
        "package",
        `${actionVerb(action)} ${name}${version ? ` ${version}` : ""}`,
        `Package event${at ? ` at ${at}` : ""} · manager ${manager}.`,
        at,
      );
    }

    for (const item of Array.isArray(daily.updates) ? daily.updates : []) {
      const name = textOrEmpty(item?.name);
      const version = textOrEmpty(item?.version);
      if (name.length === 0 && version.length === 0) continue;
      const key = updateKey(nodeID, item?.name, item?.version);
      if (this.seen.has(key)) continue;
      if (!prev.updatesKnown) {
        this.seen.add(key);
        continue;
      }
      emit(
        key,
        "package",
        `Update available: ${name || "Unknown package"}${version ? ` ${version}` : ""}`,
        `Listed as pending by ${manager}.`,
        next.observedAt,
      );
    }

    if (prev.firewall !== "unknown" && next.firewall !== "unknown" && prev.firewall !== next.firewall) {
      emit(
        `daily-firewall|${nodeID}|${prev.firewall}|${next.firewall}|${ts}`,
        "security",
        `Firewall: ${prev.firewall} → ${next.firewall}`,
        "Daily patrol firewall evidence changed.",
        next.observedAt,
      );
    }
    if (
      prev.rebootRequired !== null &&
      next.rebootRequired !== null &&
      prev.rebootRequired !== next.rebootRequired
    ) {
      emit(
        `daily-reboot|${nodeID}|${String(prev.rebootRequired)}|${String(next.rebootRequired)}|${ts}`,
        "security",
        `Reboot required: ${prev.rebootRequired ? "Yes" : "No"} → ${next.rebootRequired ? "Yes" : "No"}`,
        "Daily patrol reboot-required signal changed.",
        next.observedAt,
      );
    }
    if (prev.indexState !== "unknown" && next.indexState !== "unknown" && prev.indexState !== next.indexState) {
      emit(
        `daily-index|${nodeID}|${prev.indexState}|${next.indexState}|${ts}`,
        "package",
        `Package index: ${prev.indexState} → ${next.indexState}`,
        `Package manager ${manager}.`,
        next.observedAt,
      );
    }
    if (prev.repositories && next.repositories) {
      for (const [name, state] of next.repositories) {
        const before = prev.repositories.get(name);
        if (before === undefined || before === "unknown" || state === "unknown") continue;
        if (before !== state) {
          emit(
            `daily-repo|${nodeID}|${name}|${before}|${state}|${ts}`,
            "package",
            `Repository ${name}: ${before} → ${state}`,
            "Daily patrol repository index state changed.",
            next.observedAt,
          );
        }
      }
    }
  }
}

