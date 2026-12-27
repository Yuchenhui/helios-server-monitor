<script setup lang="ts">
import { computed } from "vue";
import { placeSummary, planSummary } from "../asset";
import { age, bytes, duration, percent } from "../format";
import { evaluate, stateReason, type Freshness } from "../state";
import type { OverviewNode, OverviewResponse } from "../types";
import MeterBar from "./MeterBar.vue";
import ProviderLogo from "./ProviderLogo.vue";
import StatusPill from "./StatusPill.vue";

const props = defineProps<{
  overview: OverviewResponse | null;
  loading: boolean;
  error: string;
  nowMs: number;
  selected: string | null;
}>();

const emit = defineEmits<{ select: [nodeID: string] }>();

interface Row {
  node: OverviewNode;
  freshness: Freshness;
  reason: string;
  cpuPct: number | null;
  memoryPct: number | null;
  memoryText: string;
  diskPct: number | null;
  loadText: string;
  uptimeText: string;
  reportedText: string;
  inspectionText: string;
}

const rows = computed<Row[]>(() => {
  const data = props.overview;
  if (!data) return [];
  return data.nodes.map((node) => {
    const freshness = evaluate(node, props.nowMs, data);
    const reason = stateReason(freshness, data);
    const fresh = freshness.state === "fresh";
    const latest = node.latest;
    let cpuPct: number | null = null;
    let memoryPct: number | null = null;
    let memoryText = "Unknown";
    let diskPct: number | null = null;
    let loadText = "Unknown";
    let uptimeText = "Unknown";
    if (fresh && latest) {
      if (typeof latest.cpu_pct === "number" && Number.isFinite(latest.cpu_pct)) {
        cpuPct = Math.max(0, latest.cpu_pct);
      }
      const used = latest.mem_used_bytes;
      const total = latest.mem_total_bytes;
      const hasUsedTotal =
        typeof used === "number" &&
        Number.isFinite(used) &&
        typeof total === "number" &&
        Number.isFinite(total) &&
        total > 0;
      if (hasUsedTotal) memoryText = `${bytes(used)} / ${bytes(total)}`;
      if (typeof latest.mem_used_pct === "number" && Number.isFinite(latest.mem_used_pct)) {
        memoryPct = Math.max(0, latest.mem_used_pct);
      } else if (hasUsedTotal) {
        memoryPct = Math.max(0, (used / total) * 100);
      }
      if (typeof latest.disk_worst_pct === "number" && Number.isFinite(latest.disk_worst_pct)) {
        diskPct = Math.max(0, latest.disk_worst_pct);
      }
      if (typeof latest.load1 === "number" && Number.isFinite(latest.load1)) {
        loadText = latest.load1.toFixed(2);
      }
      if (typeof latest.uptime_s === "number" && Number.isFinite(latest.uptime_s)) {
        uptimeText = duration(latest.uptime_s);
      }
    }
    const record = node.inspection;
    return {
      node,
      freshness,
      reason,
      cpuPct,
      memoryPct,
      memoryText,
      diskPct,
      loadText,
      uptimeText,
      reportedText: freshness.state === "never" ? "Never" : age(freshness.receivedAgeSecs),
      inspectionText: record ? `${record.pass}P · ${record.fail}F · ${record.unknown}U` : "None",
    };
  });
});

const counts = computed(() => {
  const tally = { fresh: 0, stale: 0, late: 0, never: 0 };
  for (const row of rows.value) tally[row.freshness.state] += 1;
  return tally;
});

function assetName(row: Row): string {
  return row.node.asset?.name?.trim() || "";
}

function assetPlace(row: Row): string {
  return placeSummary(row.node.asset);
}

function assetPlan(row: Row): string {
  return planSummary(row.node.asset);
}

function assetLogo(row: Row): string | null {
  return row.node.asset?.logo ?? null;
}

function staleClass(row: Row): string {
  return row.freshness.state === "fresh" ? "" : "unknown";
}
</script>

<template>
  <section aria-labelledby="fleet-title">
    <div class="view-head">
      <div>
        <h1 id="fleet-title">Fleet</h1>
        <p class="sub">
          {{ rows.length }} nodes · {{ counts.fresh }} online · {{ counts.stale }} stale ·
          {{ counts.late }} late · {{ counts.never }} never reported
        </p>
      </div>
    </div>

    <p v-if="error" class="banner bad" role="alert">{{ error }}</p>

    <div v-if="loading && !overview" class="skeleton" style="height: 220px" role="status">
      <span class="sr-only">Loading fleet overview</span>
    </div>

    <div v-else-if="!overview" class="empty">No overview data yet.</div>

    <div v-else-if="rows.length === 0" class="empty">
      No nodes registered. Nodes appear here once a credential is registered on the server.
    </div>

    <div v-else class="fleet">
      <table>
        <caption class="sr-only">Fleet status, one row per node</caption>
        <thead>
          <tr>
            <th scope="col">Node</th>
            <th scope="col">State</th>
            <th scope="col">CPU</th>
            <th scope="col">Memory</th>
            <th scope="col">Disk</th>
            <th scope="col">Load 1m</th>
            <th scope="col">Uptime</th>
            <th scope="col">Last report</th>
            <th scope="col">Inspection</th>
          </tr>
        </thead>
        <tbody>
          <tr
            v-for="row in rows"
            :key="row.node.node_id"
            :aria-selected="row.node.node_id === selected"
            tabindex="0"
            @click="emit('select', row.node.node_id)"
            @keydown.enter.prevent="emit('select', row.node.node_id)"
            @keydown.space.prevent="emit('select', row.node.node_id)"
          >
            <td data-label="Node">
              <div class="srv">
                <ProviderLogo
                  v-if="row.node.asset"
                  :slug="assetLogo(row)"
                  :name="assetName(row) || row.node.node_id"
                  :size="26"
                />
                <span class="text">
                  <span class="name">{{ row.node.node_id }}</span>
                  <span v-if="assetName(row) || assetPlace(row)" class="meta">
                    {{ assetName(row) }}<template v-if="assetName(row) && assetPlace(row)"> · </template>
                    {{ assetPlace(row) }}
                  </span>
                  <span v-if="assetPlan(row)" class="plan">{{ assetPlan(row) }}</span>
                </span>
              </div>
            </td>
            <td data-label="State">
              <StatusPill :freshness="row.freshness" :reason="row.reason" />
            </td>
            <td data-label="CPU" class="num" :class="staleClass(row)" data-testid="fleet-cpu">
              <div v-if="row.cpuPct !== null" class="metric-cell">
                <span>{{ percent(row.cpuPct) }}</span>
                <MeterBar :value="row.cpuPct" :label="`CPU ${row.node.node_id}`" />
              </div>
              <span v-else class="unknown">Unknown</span>
            </td>
            <td data-label="Memory" class="num" :class="staleClass(row)" data-testid="fleet-memory">
              <div v-if="row.memoryPct !== null || row.memoryText !== 'Unknown'" class="metric-cell">
                <span v-if="row.memoryPct !== null">{{ percent(row.memoryPct) }}</span>
                <span v-else class="unknown">Unknown</span>
                <span v-if="row.memoryText !== 'Unknown'" class="faint detail">{{ row.memoryText }}</span>
                <MeterBar v-if="row.memoryPct !== null" :value="row.memoryPct" :label="`Memory ${row.node.node_id}`" />
              </div>
              <span v-else class="unknown">Unknown</span>
            </td>
            <td data-label="Disk" class="num" :class="staleClass(row)" data-testid="fleet-disk">
              <div v-if="row.diskPct !== null" class="metric-cell">
                <span>{{ percent(row.diskPct) }}</span>
                <MeterBar :value="row.diskPct" :label="`Worst disk ${row.node.node_id}`" />
              </div>
              <span v-else class="unknown">Unknown</span>
            </td>
            <td data-label="Load 1m" class="num" :class="staleClass(row)">{{ row.loadText }}</td>
            <td data-label="Uptime" class="num" :class="staleClass(row)">{{ row.uptimeText }}</td>
            <td data-label="Last report" class="num dim">{{ row.reportedText }}</td>
            <td data-label="Inspection" class="num dim">{{ row.inspectionText }}</td>
          </tr>
        </tbody>
      </table>
    </div>

    <p class="faint" style="margin-top: 0.6rem; font-size: 0.76rem">
      Values are blanked to “Unknown” whenever a node is not Online. Ages and states update locally
      from the server clock and the thresholds in this response; no reload is required. Name, provider,
      region and plan are static inventory, shown even for silent nodes and never treated as live values.
    </p>
  </section>
</template>
