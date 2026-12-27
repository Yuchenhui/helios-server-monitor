<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from "vue";
import { api } from "../api";
import { age, bytes, dateTime, dimsLabel, duration, percent } from "../format";
import { evaluate, stateReason, type Freshness } from "../state";
import { placeSummary, planSummary } from "../asset";
import type {
  Asset,
  InspectionRecord,
  LatestResponse,
  Metric,
  MetricInfo,
  Series,
  Thresholds,
} from "../types";
import AddressList from "./AddressList.vue";
import MeterBar from "./MeterBar.vue";
import MetricChart from "./MetricChart.vue";
import ProviderLogo from "./ProviderLogo.vue";
import StatusPill from "./StatusPill.vue";

const props = defineProps<{
  nodeId: string;
  thresholds: Thresholds | null;
  nowMs: number;
  theme: "light" | "dark";
  pulse: number;
  asset?: Asset | null;
}>();

const emit = defineEmits<{ back: [] }>();

interface ChartSpec {
  key: string;
  title: string;
  unit: string;
}

interface ChartState {
  series: Series | null;
  loading: boolean;
  error: string;
}

const latest = ref<LatestResponse | null>(null);
const metricInfos = ref<MetricInfo[]>([]);
const charts = ref<ChartSpec[]>([]);
const chartStates = ref<Record<string, ChartState>>({});
const inspections = ref<InspectionRecord[]>([]);
const inspectionNote = ref("");
const openInspection = ref<InspectionRecord | null>(null);
const loading = ref(false);
const error = ref("");
const slow = ref(false);
const rangeSeconds = ref(6 * 3600);

let generation = 0;
let controller: AbortController | null = null;
let chartControllers: AbortController[] = [];
let slowTimer: number | undefined;

const ranges = [
  { label: "1 hour", value: 3600 },
  { label: "6 hours", value: 21600 },
  { label: "24 hours", value: 86400 },
  { label: "7 days", value: 604800 },
  { label: "30 days", value: 2592000 },
  { label: "1 year", value: 31536000 },
];

const effectiveThresholds = computed<Thresholds | null>(() => latest.value ?? props.thresholds);
const asset = computed<Asset | null>(() => props.asset ?? null);
const assetTitle = computed(() => asset.value?.name?.trim() || "");
const assetPlace = computed(() => placeSummary(asset.value));
const assetPlan = computed(() => planSummary(asset.value));

// Only fields the operator actually recorded are rendered; nothing is invented.
const specs = computed(() => {
  const a = asset.value;
  if (!a) return [];
  const rows: { k: string; v: string }[] = [];
  if (a.provider) rows.push({ k: "Provider", v: a.provider });
  if (a.region) rows.push({ k: "Region", v: a.region });
  if (a.cpu) rows.push({ k: "CPU", v: a.cpu });
  if (typeof a.vcpus === "number" && a.vcpus > 0) rows.push({ k: "vCPU", v: String(a.vcpus) });
  if (typeof a.ram_mib === "number" && a.ram_mib > 0) {
    rows.push({ k: "Memory", v: a.ram_mib >= 1024 ? `${Number((a.ram_mib / 1024).toFixed(1))} GiB` : `${a.ram_mib} MiB` });
  }
  if (typeof a.disk_gib === "number" && a.disk_gib > 0) rows.push({ k: "Disk", v: `${a.disk_gib} GiB` });
  return rows;
});
const freshness = computed<Freshness>(() => {
  const source = latest.value;
  const t = effectiveThresholds.value;
  if (!source || !t) {
    return {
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
  }
  return evaluate(
    {
      last_observed: source.observed_at,
      last_received: source.received_at ?? null,
      samples: source.observed_at ? 1 : 0,
    },
    props.nowMs,
    t,
  );
});
const reason = computed(() =>
  effectiveThresholds.value ? stateReason(freshness.value, effectiveThresholds.value) : "",
);
const isFresh = computed(() => freshness.value.state === "fresh");

function metric(name: string, dims: Record<string, string> = {}): Metric | undefined {
  return latest.value?.metrics.find(
    (m) =>
      m.name === name &&
      Object.entries(dims).every(([k, v]) => (m.dims ?? {})[k] === v),
  );
}

const cpu = computed(() => metric("cpu.pct", { mode: "total" }));
const memUsed = computed(() => metric("mem.bytes", { measure: "used" }) ?? metric("mem.used", { measure: "used" }));
const memTotal = computed(() => metric("mem.bytes", { measure: "total" }));
const swapUsed = computed(() => metric("mem.bytes", { measure: "swap_used" }) ?? metric("mem.used", { measure: "swap_used" }));
const load1 = computed(() => metric("load.avg", { window: "1" }));
const load5 = computed(() => metric("load.avg", { window: "5" }));
const load15 = computed(() => metric("load.avg", { window: "15" }));
const uptime = computed(() => metric("uptime.s"));
const psiIO = computed(() => metric("psi.avg", { resource: "io", scope: "some", window: "10" }));
const retrans = computed(() => metric("net.tcp.retrans.pct"));
const cgroupMem = computed(() => metric("cgroup.mem", { scope: "self" }));
const cgroupCPU = computed(() => metric("cgroup.cpu", { scope: "self" }));

const disks = computed(() =>
  isFresh.value
    ? (latest.value?.metrics ?? [])
        .filter((m) => m.name === "disk.used.pct" && m.available)
        .sort((a, b) => b.value - a.value)
        .slice(0, 3)
    : [],
);

const services = computed(() =>
  (latest.value?.metrics ?? []).filter((m) => m.name === "service.state" && m.dims?.service),
);

const interfaces = computed(() =>
  isFresh.value
    ? (latest.value?.metrics ?? [])
        .filter((m) => m.name === "net.rx" && m.available)
        .map((m) => m.dims?.interface ?? "")
        .filter((name) => name.length > 0)
        .slice(0, 2)
    : [],
);

const memoryPct = computed(() => {
  const used = memUsed.value;
  const total = memTotal.value;
  if (!used?.available || !total?.available || total.value <= 0) return null;
  return (used.value / total.value) * 100;
});

const cpuPct = computed(() => {
  const m = cpu.value;
  if (!m || !m.available || !isFresh.value || !Number.isFinite(m.value)) return null;
  return Math.max(0, m.value);
});

function value(m: Metric | undefined, text: (v: number) => string): string {
  if (!m || !m.available || !isFresh.value) return "Unknown";
  return text(m.value);
}

function meterClass(pct: number): string {
  if (pct >= 90) return "bad";
  if (pct >= 75) return "warn";
  return "";
}

function serviceClass(m: Metric): string {
  if (!isFresh.value || !m.available) return "unknown";
  return m.value === 1 ? "up" : "down";
}

function serviceLabel(m: Metric): string {
  if (!isFresh.value) return "unknown";
  if (!m.available) return "unknown";
  return m.value === 1 ? "up" : "down";
}

function serviceLatency(name: string): string {
  const m = latest.value?.metrics.find(
    (x) => x.name === "service.latency" && x.dims?.service === name && x.available,
  );
  if (!isFresh.value || !m) return "";
  return `${m.value.toFixed(0)} ms`;
}

function lastKnown(): Metric[] {
  return (latest.value?.metrics ?? []).filter((m) => m.available);
}

async function loadInspections(signal: AbortSignal) {
  try {
    const response = await api.inspections(props.nodeId, 12, signal);
    inspections.value = response.inspections;
    inspectionNote.value = response.note;
  } catch (err) {
    if (!signal.aborted) inspections.value = [];
  }
}

async function openInspectionDetail(id: number) {
  try {
    const response = await api.inspection(id);
    openInspection.value = response.inspection;
  } catch {
    openInspection.value = null;
  }
}

function deriveCharts(infos: MetricInfo[]): ChartSpec[] {
  const find = (prefix: string) => infos.find((info) => info.key === prefix);
  const specs: ChartSpec[] = [];
  const push = (info: MetricInfo | undefined, title: string) => {
    if (info) specs.push({ key: info.key, title, unit: info.unit });
  };
  push(find("cpu.pct|mode=total"), "CPU total");
  push(find("mem.bytes|measure=used") ?? find("mem.used|measure=used"), "Memory used");
  push(find("load.avg|window=1"), "Load 1m");
  for (const info of infos.filter((i) => i.name === "disk.used.pct").slice(0, 2)) {
    push(info, `Disk ${dimsLabel(info.dims)}`);
  }
  const firstInterface = infos.find((i) => i.name === "net.rx")?.dims?.interface;
  if (firstInterface) {
    push(infos.find((i) => i.key === `net.rx|interface=${firstInterface}`), `Network RX ${firstInterface}`);
    push(infos.find((i) => i.key === `net.tx|interface=${firstInterface}`), `Network TX ${firstInterface}`);
  }
  push(find("psi.avg|resource=io|scope=some|window=10"), "Pressure · io (some, 10s)");
  push(find("net.tcp.retrans.pct"), "TCP retransmits");
  return specs.slice(0, 8);
}

async function loadSeriesAll(gen: number) {
  for (const c of chartControllers) c.abort();
  chartControllers = [];
  const to = props.nowMs;
  const from = to - rangeSeconds.value * 1000;
  await Promise.all(
    charts.value.map(async (chart) => {
      const ctrl = new AbortController();
      chartControllers.push(ctrl);
      chartStates.value[chart.key] = { series: chartStates.value[chart.key]?.series ?? null, loading: true, error: "" };
      try {
        const series = await api.series(props.nodeId, chart.key, from, to, ctrl.signal);
        if (gen !== generation) return;
        chartStates.value[chart.key] = { series, loading: false, error: "" };
      } catch (err) {
        if (gen !== generation) return;
        if (ctrl.signal.aborted) return;
        chartStates.value[chart.key] = { series: null, loading: false, error: "Series request failed" };
        void err;
      }
    }),
  );
}

// refreshLatest pulls only the newest sample when the fleet signals a report.
// Charts keep their current range so the view does not jump while reading.
async function refreshLatest() {
  console.debug("helios: pulse", props.pulse, "latest", !!latest.value, "loading", loading.value);
  if (!latest.value || loading.value) return;
  const node = props.nodeId;
  const gen = generation;
  try {
    const detail = await api.latest(node);
    if (gen !== generation || node !== props.nodeId) return;
    latest.value = detail;
  } catch {
    // Keep the previous sample; the stale banner already tells the truth.
  }
}

async function load() {
  const gen = ++generation;
  controller?.abort();
  controller = new AbortController();
  const signal = controller.signal;
  loading.value = true;
  error.value = "";
  slow.value = false;
  latest.value = null;
  charts.value = [];
  chartStates.value = {};
  openInspection.value = null;
  window.clearTimeout(slowTimer);
  slowTimer = window.setTimeout(() => {
    if (gen === generation) slow.value = true;
  }, 3000);

  try {
    const [detail, metricListing] = await Promise.all([
      api.latest(props.nodeId, signal),
      api.metrics(props.nodeId, signal),
      loadInspections(signal),
    ]);
    if (gen !== generation) return;
    latest.value = detail;
    metricInfos.value = metricListing.metrics;
    charts.value = deriveCharts(metricListing.metrics);
    await loadSeriesAll(gen);
  } catch (err) {
    if (gen !== generation || signal.aborted) return;
    error.value = "Could not load this node. The server may be unreachable.";
    void err;
  } finally {
    if (gen === generation) {
      loading.value = false;
      slow.value = false;
      window.clearTimeout(slowTimer);
    }
  }
}

watch(
  () => props.nodeId,
  () => void load(),
  { immediate: true },
);

watch(
  () => props.pulse,
  () => void refreshLatest(),
);

watch(rangeSeconds, () => {
  if (!latest.value) return;
  void loadSeriesAll(generation);
});

onBeforeUnmount(() => {
  generation += 1;
  controller?.abort();
  for (const c of chartControllers) c.abort();
  window.clearTimeout(slowTimer);
});
</script>

<template>
  <section aria-labelledby="node-title">
    <div class="view-head">
      <button class="ghost" type="button" @click="emit('back')">← Fleet</button>
      <div class="ident">
        <ProviderLogo v-if="asset" :slug="asset.logo" :name="assetTitle || nodeId" :size="34" />
        <div>
          <h1 id="node-title">{{ nodeId }}</h1>
        <p v-if="assetTitle || assetPlace" class="sub">
          {{ assetTitle }}<template v-if="assetTitle && assetPlace"> · </template>{{ assetPlace }}
          <span v-if="assetPlan" class="faint plan-inline"> · {{ assetPlan }}</span>
        </p>
          <p class="sub faint">
            <template v-if="latest?.observed_at">
              observed {{ age(freshness.observedAgeSecs) }} · received {{ age(freshness.receivedAgeSecs) }}
            </template>
            <template v-else> no stored samples </template>
          </p>
        </div>
      </div>
      <span class="spacer"></span>
      <StatusPill v-if="latest" :freshness="freshness" :reason="reason" />
    </div>

    <p v-if="error" class="banner bad" role="alert">
      {{ error }}
      <button class="ghost" type="button" style="margin-left: auto" @click="load">Retry</button>
    </p>
    <p v-else-if="slow" class="banner info" role="status">Slow response — still waiting for the server.</p>

    <p v-if="freshness.state === 'never'" class="banner bad" role="status">
      {{ reason }}
    </p>
    <p v-else-if="freshness.state === 'stale'" class="banner warn" role="status">
      {{ reason }}
    </p>
    <p v-else-if="freshness.state === 'late'" class="banner warn" role="status">{{ reason }}</p>

    <div v-if="loading && !latest" class="skeleton" style="height: 200px" role="status">
      <span class="sr-only">Loading node detail</span>
    </div>

    <template v-else-if="latest">
      <div class="cards">
        <div class="card">
          <div class="label">CPU total</div>
          <div class="value" :class="{ unknown: !isFresh }">{{ value(cpu, percent) }}</div>
          <MeterBar v-if="cpuPct !== null" :value="cpuPct" :label="`CPU total ${nodeId}`" />
          <div class="foot">steal {{ value(metric('cpu.pct', { mode: 'steal' }), percent) }}</div>
        </div>
        <div class="card">
          <div class="label">Memory</div>
          <div class="value" :class="{ unknown: !isFresh }">
            {{ value(memUsed, bytes) }}
            <span class="faint" style="font-size: 0.8rem"> / {{ value(memTotal, bytes) }}</span>
          </div>
          <div v-if="isFresh && memoryPct !== null" class="meter">
            <span :class="meterClass(memoryPct)" :style="{ width: `${Math.min(100, memoryPct)}%` }"></span>
          </div>
          <div class="foot">swap {{ value(swapUsed, bytes) }}</div>
        </div>
        <div class="card">
          <div class="label">Load</div>
          <div class="value" :class="{ unknown: !isFresh }">{{ value(load1, (v) => v.toFixed(2)) }}</div>
          <div class="foot">
            5m {{ value(load5, (v) => v.toFixed(2)) }} · 15m {{ value(load15, (v) => v.toFixed(2)) }}
          </div>
        </div>
        <div v-for="disk in disks" :key="disk.dims?.mount" class="card">
          <div class="label">Disk {{ disk.dims?.mount }}</div>
          <div class="value">{{ percent(disk.value) }}</div>
          <div class="meter"><span :class="meterClass(disk.value)" :style="{ width: `${Math.min(100, disk.value)}%` }"></span></div>
        </div>
        <div class="card">
          <div class="label">Uptime</div>
          <div class="value" :class="{ unknown: !isFresh }">{{ value(uptime, duration) }}</div>
        </div>
        <div class="card">
          <div class="label">PSI io · some 10s</div>
          <div class="value" :class="{ unknown: !isFresh }">{{ value(psiIO, percent) }}</div>
        </div>
        <div class="card">
          <div class="label">TCP retransmits</div>
          <div class="value" :class="{ unknown: !isFresh }">{{ value(retrans, (v) => percent(v, 2)) }}</div>
        </div>
        <div
          v-if="cgroupMem || cgroupCPU"
          class="card"
          title="The agent's own cgroup only. Helios does not inventory containers."
        >
          <div class="label">cgroup · scope self</div>
          <div class="value" :class="{ unknown: !isFresh }">{{ value(cgroupMem, bytes) }}</div>
          <div class="foot">cpu {{ value(cgroupCPU, (v) => `${v.toFixed(1)} s`) }} · own cgroup only</div>
        </div>
      </div>

      <div v-if="asset" class="section">
        <div class="section-head">
          <h2>Server record</h2>
          <span class="asset-note">static</span>
          <span class="spacer"></span>
          <span class="note">Inventory metadata, shown regardless of telemetry; never a live value</span>
        </div>
        <div v-if="specs.length > 0" class="spec-grid">
          <div v-for="spec in specs" :key="spec.k" class="spec">
            <div class="k">{{ spec.k }}</div>
            <div class="v">{{ spec.v }}</div>
          </div>
        </div>
        <p v-else class="faint" style="font-size: 0.82rem">No specification recorded.</p>
      </div>

      <div v-if="asset" class="section">
        <div class="section-head">
          <h2>Addresses</h2>
          <span class="spacer"></span>
          <span class="note">Masked by default · reveal is temporary and never stored</span>
        </div>
        <AddressList :node-id="nodeId" :ips="asset.ips" />
      </div>

      <div class="section">
        <div class="section-head">
          <h2>Service health</h2>
          <span class="spacer"></span>
          <span v-if="!isFresh && services.length > 0" class="note">Unknown while telemetry is not Online</span>
        </div>
        <div v-if="services.length === 0" class="faint" style="font-size: 0.82rem">
          No loopback service probes configured on this node.
        </div>
        <div v-else class="services">
          <span v-for="svc in services" :key="svc.dims?.service" class="service" :class="serviceClass(svc)">
            <span class="name">{{ svc.dims?.service }}</span>
            <span>{{ serviceLabel(svc) }}</span>
            <span v-if="serviceLatency(svc.dims?.service ?? '')" class="faint">
              {{ serviceLatency(svc.dims?.service ?? "") }}
            </span>
          </span>
        </div>
      </div>

      <div v-if="interfaces.length > 0" class="section">
        <div class="section-head"><h2>Network</h2></div>
        <div class="cards" style="margin-bottom: 0">
          <div v-for="iface in interfaces" :key="iface" class="card">
            <div class="label">{{ iface }}</div>
            <div class="value" :class="{ unknown: !isFresh }">
              ↓ {{ value(metric('net.rx', { interface: iface }), (v) => `${bytes(v)}/s`) }}
            </div>
            <div class="foot">
              ↑ {{ value(metric('net.tx', { interface: iface }), (v) => `${bytes(v)}/s`) }}
            </div>
          </div>
        </div>
      </div>

      <div class="section">
        <div class="section-head">
          <h2>History</h2>
          <span class="spacer"></span>
          <label class="sr-only" for="range">Range</label>
          <select id="range" v-model.number="rangeSeconds" class="ghost">
            <option v-for="r in ranges" :key="r.value" :value="r.value">{{ r.label }}</option>
          </select>
        </div>
        <div v-if="charts.length === 0" class="empty">No series stored for this node yet.</div>
        <div v-else class="chart-grid">
          <MetricChart
            v-for="chart in charts"
            :key="chart.key"
            :title="chart.title"
            :unit="chart.unit"
            :series="chartStates[chart.key]?.series ?? null"
            :loading="chartStates[chart.key]?.loading ?? true"
            :error="chartStates[chart.key]?.error ?? ''"
            :theme="theme"
          />
        </div>
      </div>

      <div v-if="!isFresh" class="section">
        <details>
          <summary class="dim" style="cursor: pointer; font-size: 0.83rem">
            Last known sample{{ latest.observed_at ? ` · ${dateTime(latest.observed_at)}` : "" }} (not current)
          </summary>
          <table class="checks" v-if="lastKnown().length > 0">
            <thead>
              <tr><th scope="col">Metric</th><th scope="col">Dimensions</th><th scope="col">Value</th></tr>
            </thead>
            <tbody>
              <tr v-for="m in lastKnown()" :key="m.name + JSON.stringify(m.dims ?? {})">
                <td class="id">{{ m.name }}</td>
                <td class="faint">{{ dimsLabel(m.dims) || "—" }}</td>
                <td>{{ m.value.toFixed(2) }} {{ m.unit }}</td>
              </tr>
            </tbody>
          </table>
          <p v-else class="faint" style="font-size: 0.82rem">No stored sample for this node.</p>
        </details>
      </div>

      <div class="section">
        <div class="section-head">
          <h2>Daily inspection</h2>
          <span class="spacer"></span>
          <span class="note">Sanitized digest · 14 permitted checks · not a full inspection</span>
        </div>
        <p v-if="inspections.length === 0" class="faint" style="font-size: 0.82rem">
          No inspection summary imported for this node.
        </p>
        <div v-else class="inspections">
          <button
            v-for="record in inspections"
            :key="record.id"
            type="button"
            class="inspection-row"
            @click="openInspectionDetail(record.id)"
          >
            <span class="when">
              {{ dateTime(record.observed_at) }}
              <span class="faint">· imported {{ dateTime(record.imported_at) }}</span>
            </span>
            <span class="totals">
              <span class="status-text pass">{{ record.pass }} pass</span>
              <span class="status-text fail">{{ record.fail }} fail</span>
              <span class="status-text unknown">{{ record.unknown }} unknown</span>
              <span class="faint">coverage {{ record.coverage_pct.toFixed(0) }}%</span>
            </span>
          </button>
        </div>

        <div v-if="openInspection" class="chart-card" style="margin-top: 0.6rem">
          <header>
            <h3>Inspection {{ dateTime(openInspection.observed_at) }}</h3>
            <span class="unit mono">
              {{ openInspection.pass }}/{{ openInspection.total }} pass
            </span>
            <span class="spacer" style="flex: 1"></span>
            <button class="ghost" type="button" @click="openInspection = null">Close</button>
          </header>
          <table class="checks">
            <thead>
              <tr><th scope="col">Check</th><th scope="col">Status</th><th scope="col">Value</th></tr>
            </thead>
            <tbody>
              <tr v-for="check in openInspection.checks" :key="check.id">
                <td class="id">{{ check.id }}</td>
                <td class="status-text" :class="check.status">{{ check.status }}</td>
                <td>
                  <template v-if="check.value !== undefined">
                    {{ check.value }} {{ check.unit }}
                  </template>
                  <span v-else class="faint">—</span>
                </td>
              </tr>
            </tbody>
          </table>
          <p class="faint" data-testid="inspection-note" style="font-size: 0.76rem; margin: 0.4rem 0.2rem">
            Coverage {{ openInspection.coverage_pct.toFixed(0) }}% of the 14 permitted checks. This is a
            sanitized digest — counts and states only — not a full host inspection, and it must not be read
            as one.
          </p>
        </div>
        <p v-if="inspectionNote" class="faint" style="font-size: 0.74rem; margin-top: 0.4rem">
          {{ inspectionNote }}
        </p>
      </div>
    </template>
  </section>
</template>
