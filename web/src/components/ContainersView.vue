<script setup lang="ts">
import { computed } from "vue";
import { placeSummary } from "../asset";
import {
  checkedLabel,
  countLabel,
  evaluatePatrol,
  nonNegativeOrNull,
  normalizeContainerState,
  normalizeDocker,
  normalizeHealth,
  normalizeServiceState,
  textOrEmpty,
  type PatrolFreshness,
} from "../patrol";
import type {
  Asset,
  ContainerHealth,
  ContainerState,
  DockerState,
  FastPatrol,
  OverviewResponse,
  PatrolContainer,
  PatrolResponse,
  PatrolService,
  ServiceState,
} from "../types";
import { bytes, percent } from "../format";
import MeterBar from "./MeterBar.vue";
import ProviderLogo from "./ProviderLogo.vue";

const props = defineProps<{
  overview: OverviewResponse | null;
  patrol: PatrolResponse | null;
  loading: boolean;
  error: string;
  nowMs: number;
}>();

const emit = defineEmits<{ refresh: [] }>();

interface ContainerRow {
  name: string;
  image: string;
  state: ContainerState;
  health: ContainerHealth;
  restarts: string;
  restartsWarn: boolean;
  oomText: string;
  oomFlag: boolean;
  cpuText: string;
  cpuValue: number | null;
  memoryText: string;
}

interface ServiceRow {
  name: string;
  state: ServiceState;
  tone: string;
}

interface NodeRow {
  nodeId: string;
  asset: Asset | null;
  assetLine: string;
  fast: FastPatrol | null;
  freshness: PatrolFreshness;
  showSnapshot: boolean;
  docker: DockerState;
  containerRows: ContainerRow[] | null;
  serviceRows: ServiceRow[] | null;
  failedUnitsText: string;
  failedUnitsTone: string;
}

function buildContainers(fast: FastPatrol | null): ContainerRow[] | null {
  if (!fast || !Array.isArray(fast.containers)) return null;
  return fast.containers.map((c: PatrolContainer) => {
    const cpuValue = nonNegativeOrNull(c?.cpu_pct);
    const memValue = nonNegativeOrNull(c?.memory_bytes);
    const restartsValue = nonNegativeOrNull(c?.restarts);
    const oom = typeof c?.oom === "boolean" ? c.oom : null;
    return {
      name: textOrEmpty(c?.name) || "Unknown",
      image: textOrEmpty(c?.image) || "Unknown",
      state: normalizeContainerState(c?.state),
      health: normalizeHealth(c?.health),
      restarts: restartsValue === null ? "Unknown" : countLabel(restartsValue),
      restartsWarn: restartsValue !== null && restartsValue > 0,
      oomText: oom === null ? "Unknown" : oom ? "Yes" : "No",
      oomFlag: oom === true,
      cpuText: cpuValue === null ? "Unknown" : percent(cpuValue),
      cpuValue: cpuValue === null ? null : Math.min(100, cpuValue),
      memoryText: memValue === null ? "Unknown" : bytes(memValue),
    };
  });
}

function serviceTone(state: ServiceState): string {
  if (state === "active") return "up";
  if (state === "failed") return "down";
  if (state === "unknown") return "unknown";
  if (state === "inactive") return "inactive";
  return "warn";
}

function buildServices(fast: FastPatrol | null): ServiceRow[] | null {
  if (!fast || !Array.isArray(fast.services)) return null;
  return fast.services.map((s: PatrolService) => {
    const state = normalizeServiceState(s?.state);
    return { name: textOrEmpty(s?.name) || "Unknown", state, tone: serviceTone(state) };
  });
}

function dockerText(state: DockerState): string {
  if (state === "ok") return "Docker ok";
  if (state === "absent") return "Docker absent";
  return "Docker Unknown";
}

const rows = computed<NodeRow[]>(() => {
  const overviewNodes = props.overview?.nodes ?? [];
  const patrolNodes = new Map((props.patrol?.nodes ?? []).map((n) => [n.node_id, n]));
  const nodes: { nodeId: string; asset: Asset | null }[] = [];
  if (overviewNodes.length > 0) {
    for (const n of overviewNodes) nodes.push({ nodeId: n.node_id, asset: n.asset ?? null });
  } else {
    for (const n of props.patrol?.nodes ?? []) {
      nodes.push({ nodeId: n.node_id, asset: null });
    }
  }
  return nodes.map(({ nodeId, asset }) => {
    const fast = patrolNodes.get(nodeId)?.fast ?? null;
    const freshness = evaluatePatrol(fast, "fast", props.nowMs);
    const docker = normalizeDocker(fast?.docker);
    const failed = nonNegativeOrNull(fast?.failed_units);
    return {
      nodeId,
      asset,
      assetLine: asset ? [asset.name, placeSummary(asset)].filter(Boolean).join(" · ") : "",
      fast,
      freshness,
      showSnapshot: fast !== null && (freshness.state === "current" || freshness.state === "stale"),
      docker,
      containerRows: buildContainers(fast),
      serviceRows: buildServices(fast),
      failedUnitsText: failed === null ? "Unknown" : countLabel(failed),
      failedUnitsTone: failed === null ? "unknown" : failed > 0 ? "bad" : "ok",
    };
  });
});

const counts = computed(() => {
  const tally = { current: 0, stale: 0, unavailable: 0, unknown: 0 };
  for (const row of rows.value) tally[row.freshness.state] += 1;
  return tally;
});

function stateBadgeClass(state: ContainerState): string {
  switch (state) {
    case "running":
      return "ok";
    case "exited":
    case "dead":
      return "bad";
    case "paused":
    case "restarting":
    case "removing":
      return "warn";
    case "unknown":
      return "unknown";
    default:
      return "neutral";
  }
}

function healthBadgeClass(health: ContainerHealth): string {
  switch (health) {
    case "healthy":
      return "ok";
    case "unhealthy":
      return "bad";
    case "starting":
      return "warn";
    case "unknown":
      return "unknown";
    default:
      return "neutral";
  }
}

function healthText(health: ContainerHealth): string {
  return health === "none" ? "none (no healthcheck)" : health;
}

function rowFreshPillClass(row: NodeRow): string {
  return row.freshness.state === "current" ? "current" : row.freshness.state;
}
</script>

<template>
  <section aria-labelledby="containers-title" data-testid="containers-view">
    <div class="view-head">
      <div>
        <h1 id="containers-title">Containers</h1>
        <p class="sub">
          {{ rows.length }} nodes · {{ counts.current }} current · {{ counts.stale }} stale ·
          {{ counts.unavailable }} unavailable · {{ counts.unknown }} unknown
          <span class="faint"> · fast patrol · read-only · refreshed every 60s, not per event</span>
        </p>
      </div>
      <span class="spacer"></span>
      <button
        class="ghost"
        type="button"
        data-testid="patrol-refresh"
        :disabled="loading"
        @click="emit('refresh')"
      >
        {{ loading ? "Refreshing…" : "Refresh patrol" }}
      </button>
    </div>

    <p v-if="error" class="banner bad" role="alert" data-testid="patrol-error">
      {{ error }}
      <button class="ghost" type="button" style="margin-left: auto" @click="emit('refresh')">Retry</button>
    </p>

    <p class="faint patrol-note">
      Local agent snapshot only. Missing fields read “Unknown” — not normal, not zero. A Stale or Unknown
      report never establishes that a container or service is stopped.
    </p>

    <div v-if="loading && !patrol && rows.length === 0" class="skeleton" style="height: 180px" role="status">
      <span class="sr-only">Loading container patrol data</span>
    </div>
    <div v-else-if="rows.length === 0" class="empty" data-testid="containers-empty">
      No nodes available to join patrol data against.
    </div>

    <div v-else class="patrol-list">
      <article
        v-for="row in rows"
        :key="row.nodeId"
        class="patrol-node"
        data-testid="container-node"
        :data-node="row.nodeId"
        :data-fast-state="row.freshness.state"
      >
        <header class="patrol-node-head">
          <ProviderLogo
            v-if="row.asset"
            :slug="row.asset.logo ?? null"
            :name="row.asset.name || row.nodeId"
            :size="26"
          />
          <div class="patrol-ident">
            <span class="node-id">{{ row.nodeId }}</span>
            <span v-if="row.assetLine" class="meta">{{ row.assetLine }}</span>
          </div>
          <span class="spacer"></span>
          <span
            class="pill"
            :class="rowFreshPillClass(row)"
            :title="row.freshness.reason"
            data-testid="fast-state"
          >
            {{ row.freshness.label }}
          </span>
          <span class="patrol-checked mono" data-testid="fast-checked">{{ checkedLabel(row.freshness) }}</span>
        </header>

        <p
          v-if="row.freshness.state !== 'current'"
          class="patrol-state-note"
          :class="row.freshness.state"
          data-testid="fast-state-note"
        >
          {{ row.freshness.reason }}
        </p>

        <template v-if="row.showSnapshot">
          <div
            v-if="row.freshness.state === 'stale'"
            class="snapshot-banner stale"
            data-testid="stale-snapshot-label"
          >
            Last reported snapshot — Stale, not current. Values below do not establish whether a
            container or service is running now; a state here is not evidence that a service is down.
          </div>

          <div class="patrol-sub">
            <div class="patrol-subhead">
              <h2>Docker</h2>
              <span
                class="mini-badge"
                :class="row.docker === 'ok' ? 'ok' : row.docker === 'absent' ? 'neutral' : 'unknown'"
                data-testid="docker-state"
              >
                {{ dockerText(row.docker) }}
              </span>
            </div>
            <p v-if="row.docker === 'absent'" class="faint small-note" data-testid="docker-absent">
              Docker is reported absent on this node. No containers are expected.
            </p>
            <template v-else>
              <p v-if="row.docker === 'unknown'" class="faint small-note">
                Docker state Unknown — it may be unsupported or temporarily unreadable.
              </p>
              <p v-if="row.containerRows === null" class="faint small-note" data-testid="containers-unknown">
                Container list Unknown (not reported).
              </p>
              <p
                v-else-if="row.containerRows.length === 0"
                class="faint small-note"
                data-testid="containers-none"
              >
                No containers reported.
              </p>
              <div v-else class="table-wrap">
                <table class="data-table containers-table" data-testid="containers-table">
                  <caption class="sr-only">Containers reported by the agent on {{ row.nodeId }}</caption>
                  <thead>
                    <tr>
                      <th scope="col">Container</th>
                      <th scope="col">Image</th>
                      <th scope="col">State</th>
                      <th scope="col">Health</th>
                      <th scope="col" class="num">Restarts</th>
                      <th scope="col">OOM</th>
                      <th scope="col" class="num">CPU % (1 core = 100%)</th>
                      <th scope="col" class="num">Memory</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr
                      v-for="(c, idx) in row.containerRows"
                      :key="`${c.name}-${idx}`"
                      data-testid="container-row"
                    >
                      <td data-label="Container" class="mono strong" data-testid="container-name">{{ c.name }}</td>
                      <td data-label="Image" class="mono dim wrap" data-testid="container-image">{{ c.image }}</td>
                      <td data-label="State">
                        <span
                          class="mini-badge"
                          :class="stateBadgeClass(c.state)"
                          data-testid="container-state"
                        >
                          {{ c.state }}
                        </span>
                      </td>
                      <td data-label="Health">
                        <span
                          class="mini-badge"
                          :class="healthBadgeClass(c.health)"
                          data-testid="container-health"
                        >
                          {{ healthText(c.health) }}
                        </span>
                      </td>
                      <td data-label="Restarts" class="num" :class="c.restartsWarn ? 'tone-warn' : ''" data-testid="container-restarts">
                        {{ c.restarts }}
                      </td>
                      <td data-label="OOM">
                        <span data-testid="container-oom" :class="c.oomFlag ? 'tone-bad strong' : c.oomText === 'Unknown' ? 'unknown' : ''">
                          {{ c.oomText }}
                        </span>
                      </td>
                      <td data-label="CPU % (1 core = 100%)" class="num" data-testid="container-cpu">
                        <span :class="c.cpuText === 'Unknown' ? 'unknown' : ''">{{ c.cpuText }}</span>
                        <MeterBar v-if="c.cpuValue !== null" :value="c.cpuValue" :label="`${c.name} CPU`" />
                      </td>
                      <td data-label="Memory" class="num" data-testid="container-memory">
                        <span :class="c.memoryText === 'Unknown' ? 'unknown' : ''">{{ c.memoryText }}</span>
                      </td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </template>
          </div>

          <div class="patrol-sub">
            <div class="patrol-subhead">
              <h2>systemd services</h2>
              <span
                class="mini-badge"
                :class="row.failedUnitsTone"
                data-testid="failed-units"
              >
                Failed units: {{ row.failedUnitsText }}
              </span>
            </div>
            <p v-if="row.serviceRows === null" class="faint small-note" data-testid="services-unknown">
              Service list Unknown (not reported).
            </p>
            <p v-else-if="row.serviceRows.length === 0" class="faint small-note" data-testid="services-none">
              No systemd services reported.
            </p>
            <div v-else class="services" data-testid="services-list">
              <span
                v-for="s in row.serviceRows"
                :key="s.name"
                class="service"
                :class="s.tone"
                data-testid="service-item"
                :data-service="s.name"
                :data-state="s.state"
              >
                <span class="name">{{ s.name }}</span>
                <span class="state-label">{{ s.state }}</span>
              </span>
            </div>
          </div>
        </template>

        <p v-else class="faint small-note" data-testid="fast-withheld">
          No current values are shown. {{ row.fast === null ? "No fast snapshot exists." : "The snapshot timestamp is not usable." }}
          Unknown is not treated as healthy.
        </p>
      </article>
    </div>
  </section>
</template>
