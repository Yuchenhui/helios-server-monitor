<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from "vue";
import { api, HttpError, Timeout, Unauthorized } from "../api";
import { placeSummary } from "../asset";
import { ServerClock } from "../clock";
import { dateTime } from "../format";
import { countLabel, nonNegativeOrNull } from "../patrol";
import {
  effectiveCoverage,
  evaluateSecurity,
  normalizeFirewallSource,
  normalizeSecurityFirewall,
  normalizeSecuritySourceName,
  normalizeSecurityStatus,
  securityCheckedLabel,
  type EffectiveCoverage,
  type SecurityFreshness,
} from "../security";
import { evaluate, stateLabel, stateReason } from "../state";
import type {
  Asset,
  BanTextResponse,
  OverviewNode,
  OverviewResponse,
  SecurityNode,
  SecurityReport,
  SecuritySource,
  SecuritySSHCounts,
} from "../types";
import ProviderLogo from "./ProviderLogo.vue";

const props = defineProps<{
  overview: OverviewResponse | null;
}>();

const emit = defineEmits<{ unauthorized: [] }>();

const clock = new ServerClock();
const nowMs = ref(Date.now());
const security = ref<{ now: string; nodes: SecurityNode[] } | null>(null);
const loading = ref(false);
const error = ref("");

interface PreviewState {
  nodeId: string;
  state: "loading" | "ready" | "error";
  error: string;
  text: string;
  empty: boolean;
  lineCount: number;
  coveredNodes: number | null;
  fetchedLabel: string;
}

interface DownloadState {
  busy: boolean;
  error: string;
  success: string;
}

const preview = ref<PreviewState | null>(null);
const previewNodeId = computed(() => preview.value?.nodeId ?? "");
const downloadStates = ref<Record<string, DownloadState>>({});

let ticker: number | undefined;
let securityController: AbortController | null = null;
let securityGeneration = 0;
let previewController: AbortController | null = null;
const downloadControllers = new Set<AbortController>();
const blobUrls = new Set<string>();

const SSH_FIELDS: { key: keyof SecuritySSHCounts; label: string }[] = [
  { key: "failed_1h", label: "Failed 1h" },
  { key: "failed_24h", label: "Failed 24h" },
  { key: "invalid_24h", label: "Invalid user 24h" },
  { key: "password_failed_24h", label: "Failed password 24h" },
  { key: "accepted_24h", label: "Accepted 24h" },
  { key: "unique_sources_24h", label: "Unique sources 24h" },
];

interface SSHRow {
  key: string;
  label: string;
  text: string;
  unknown: boolean;
}

interface SourceRow {
  name: string;
  statusLabel: string;
  statusTone: string;
  countText: string;
  countUnknown: boolean;
}

interface NodeRow {
  nodeId: string;
  asset: Asset | null;
  assetLine: string;
  hostOnline: boolean;
  hostLabel: string;
  hostPill: string;
  hostReason: string;
  securityExists: boolean;
  freshness: SecurityFreshness;
  securityPill: string;
  usable: boolean;
  gateReason: string;
  coverage: EffectiveCoverage["coverage"];
  coverageLabel: string;
  coverageTone: string;
  coverageNote: string;
  firewallText: string;
  firewallTone: string;
  firewallSourceText: string;
  firewallSourceUnknown: boolean;
  uniqueBannedText: string;
  uniqueBannedUnknown: boolean;
  exportableValue: boolean | null;
  exportable: boolean;
  exportableText: string;
  exportableTone: string;
  sshRows: SSHRow[];
  sshMissing: boolean;
  sourceRows: SourceRow[] | null;
}

function buildSSHRows(ssh: SecuritySSHCounts | null | undefined): SSHRow[] {
  return SSH_FIELDS.map(({ key, label }) => {
    const raw = ssh && typeof ssh === "object" ? ssh[key] : undefined;
    const value = nonNegativeOrNull(raw);
    return {
      key,
      label,
      text: value === null ? "Unknown" : countLabel(value),
      unknown: value === null,
    };
  });
}

function buildSourceRows(sources: SecuritySource[] | null): SourceRow[] | null {
  if (sources === null) return null;
  return sources.map((source) => {
    const status = normalizeSecurityStatus(source?.status);
    const count = nonNegativeOrNull(source?.count);
    return {
      name: normalizeSecuritySourceName(source?.name),
      statusLabel: status === "complete" ? "Complete" : status === "partial" ? "Partial" : "Unknown",
      statusTone: status === "complete" ? "ok" : status === "partial" ? "warn" : "unknown",
      countText: count === null ? "Unknown" : countLabel(count),
      countUnknown: count === null,
    };
  });
}

const rows = computed<NodeRow[]>(() => {
  const overviewNodes = props.overview?.nodes ?? [];
  const securityNodes = security.value?.nodes ?? [];
  const overviewMap = new Map<string, OverviewNode>();
  for (const node of overviewNodes) {
    if (typeof node?.node_id === "string" && node.node_id.length > 0) overviewMap.set(node.node_id, node);
  }
  const securityMap = new Map<string, SecurityNode>();
  for (const node of securityNodes) {
    if (typeof node?.node_id === "string" && node.node_id.length > 0) securityMap.set(node.node_id, node);
  }
  const ids: string[] = [];
  const seen = new Set<string>();
  for (const node of overviewNodes) {
    if (typeof node?.node_id === "string" && node.node_id.length > 0 && !seen.has(node.node_id)) {
      ids.push(node.node_id);
      seen.add(node.node_id);
    }
  }
  for (const node of securityNodes) {
    if (typeof node?.node_id === "string" && node.node_id.length > 0 && !seen.has(node.node_id)) {
      ids.push(node.node_id);
      seen.add(node.node_id);
    }
  }

  return ids.map((nodeId) => {
    const overviewNode = overviewMap.get(nodeId) ?? null;
    const securityNode = securityMap.get(nodeId) ?? null;
    const report: SecurityReport | null = securityNode?.security ?? null;
    const freshness = evaluateSecurity(report, nowMs.value);

    let hostOnline = false;
    let hostLabel = "Host: Unknown";
    let hostPill = "unknown";
    let hostReason =
      "Host heartbeat for this node is unavailable; liveness cannot be confirmed. Security is not assumed normal.";
    if (overviewNode && props.overview) {
      const heartbeat = evaluate(overviewNode, nowMs.value, props.overview);
      hostOnline = heartbeat.state === "fresh";
      hostLabel = `Host: ${stateLabel(heartbeat)}`;
      hostReason = stateReason(heartbeat, props.overview);
      hostPill =
        heartbeat.state === "fresh"
          ? "fresh"
          : heartbeat.state === "stale"
            ? "stale"
            : heartbeat.state === "late"
              ? "late"
              : "never";
    }

    const usable = hostOnline && report !== null && freshness.state === "current";
    let gateReason = "";
    if (!hostOnline) {
      gateReason = `${hostReason} Security values are withheld as Unknown; an offline host is not treated as secure.`;
    } else if (!report) {
      gateReason = freshness.reason;
    } else if (freshness.state !== "current") {
      gateReason = freshness.reason;
    }

    const rawSources = report && Array.isArray(report.sources) ? report.sources : null;
    const coverage = effectiveCoverage(report?.status, rawSources);
    const sshRows = buildSSHRows(report?.ssh);
    const sshMissing = !report?.ssh;
    const firewall = normalizeSecurityFirewall(report?.firewall);
    const firewallSource = normalizeFirewallSource(report?.firewall_source);
    const uniqueBanned = nonNegativeOrNull(securityNode?.unique_banned);
    const exportableValue =
      typeof securityNode?.exportable === "boolean" ? securityNode.exportable : null;

    return {
      nodeId,
      asset: overviewNode?.asset ?? null,
      assetLine: overviewNode?.asset
        ? [overviewNode.asset.name, placeSummary(overviewNode.asset)].filter(Boolean).join(" · ")
        : "",
      hostOnline,
      hostLabel,
      hostPill,
      hostReason,
      securityExists: report !== null,
      freshness,
      securityPill: freshness.state === "current" ? "current" : freshness.state,
      usable,
      gateReason,
      coverage: coverage.coverage,
      coverageLabel: coverage.label,
      coverageTone: coverage.tone,
      coverageNote: coverage.note,
      firewallText: firewall === "unknown" ? "Unknown" : firewall,
      firewallTone: firewall === "active" ? "ok" : firewall === "inactive" ? "bad" : "unknown",
      firewallSourceText: firewallSource === "unknown" ? "Unknown" : firewallSource,
      firewallSourceUnknown: firewallSource === "unknown",
      uniqueBannedText: uniqueBanned === null ? "Unknown" : countLabel(uniqueBanned),
      uniqueBannedUnknown: uniqueBanned === null,
      exportableValue,
      exportable: exportableValue === true,
      exportableText: exportableValue === null ? "Unknown" : exportableValue ? "Yes" : "No",
      exportableTone: exportableValue === true ? "ok" : exportableValue === false ? "warn" : "unknown",
      sshRows,
      sshMissing,
      sourceRows: buildSourceRows(rawSources),
    };
  });
});

function downloadState(nodeId: string): DownloadState {
  return downloadStates.value[nodeId] ?? { busy: false, error: "", success: "" };
}

function setDownloadState(nodeId: string, patch: Partial<DownloadState>): void {
  downloadStates.value = {
    ...downloadStates.value,
    [nodeId]: { ...downloadState(nodeId), ...patch },
  };
}

function safeFilename(nodeId: string): string {
  const cleaned = nodeId.replace(/[^A-Za-z0-9._-]+/g, "_").slice(0, 80);
  return cleaned.length > 0 ? cleaned : "node";
}

function countBanLines(text: string): number {
  return text.split(/\r?\n/).filter((line) => line.trim().length > 0).length;
}

function banExportError(err: unknown): string {
  if (err instanceof HttpError) {
    return `Ban list unavailable (HTTP ${err.status}) — no current, complete list was returned. This is not an empty list.`;
  }
  if (err instanceof Timeout) return "Ban list request timed out — this is not an empty list.";
  return "Ban list request failed — this is not an empty list.";
}

function clearTransient(): void {
  previewController?.abort();
  previewController = null;
  preview.value = null;
  for (const controller of downloadControllers) controller.abort();
  downloadControllers.clear();
  for (const url of blobUrls) URL.revokeObjectURL(url);
  blobUrls.clear();
  downloadStates.value = {};
}

async function fetchSecurity(): Promise<void> {
  const gen = ++securityGeneration;
  securityController?.abort();
  securityController = new AbortController();
  const controller = securityController;
  loading.value = true;
  try {
    const data = await api.security(controller.signal);
    if (gen !== securityGeneration || controller.signal.aborted) return;
    if (!Number.isNaN(Date.parse(data.now))) {
      clock.sync(data.now);
      nowMs.value = clock.now();
    }
    security.value = data;
    error.value = "";
  } catch (err) {
    if (gen !== securityGeneration || controller.signal.aborted) return;
    if (err instanceof Unauthorized) {
      clearTransient();
      security.value = null;
      emit("unauthorized");
      return;
    }
    const suffix = security.value
      ? " Showing the last fetched security summary; ages continue to be evaluated locally."
      : " No node is shown as clear.";
    if (err instanceof HttpError) {
      error.value =
        (err.status === 404
          ? "Security summary unavailable: this server does not expose /api/v1/security yet (HTTP 404)."
          : `Security summary unavailable (HTTP ${err.status}).`) + suffix;
    } else if (err instanceof Timeout) {
      error.value = "Security request timed out." + suffix;
    } else {
      error.value = "Security summary unavailable." + suffix;
    }
  } finally {
    if (gen === securityGeneration) loading.value = false;
  }
}

function closePreview(): void {
  previewController?.abort();
  previewController = null;
  preview.value = null;
}

async function openPreview(nodeId: string): Promise<void> {
  const row = rows.value.find((candidate) => candidate.nodeId === nodeId);
  if (!row || !row.exportable) return;
  closePreview();
  previewController = new AbortController();
  const controller = previewController;
  preview.value = {
    nodeId,
    state: "loading",
    error: "",
    text: "",
    empty: false,
    lineCount: 0,
    coveredNodes: null,
    fetchedLabel: "",
  };
  try {
    const result: BanTextResponse = await api.banList(nodeId, controller.signal);
    if (controller.signal.aborted || previewController !== controller) return;
    const counted = countBanLines(result.text);
    preview.value = {
      nodeId,
      state: "ready",
      error: "",
      text: result.text,
      empty: counted === 0,
      lineCount: result.banCount ?? counted,
      coveredNodes: result.coveredNodes,
      fetchedLabel: dateTime(new Date().toISOString()),
    };
  } catch (err) {
    if (controller.signal.aborted || previewController !== controller) return;
    if (err instanceof Unauthorized) {
      clearTransient();
      emit("unauthorized");
      return;
    }
    preview.value = {
      nodeId,
      state: "error",
      error: banExportError(err),
      text: "",
      empty: false,
      lineCount: 0,
      coveredNodes: null,
      fetchedLabel: "",
    };
  }
}

async function downloadBans(nodeId: string): Promise<void> {
  const row = rows.value.find((candidate) => candidate.nodeId === nodeId);
  if (!row || !row.exportable) return;
  if (downloadState(nodeId).busy) return;
  setDownloadState(nodeId, { busy: true, error: "", success: "" });
  const controller = new AbortController();
  downloadControllers.add(controller);
  try {
    const result = await api.banList(nodeId, controller.signal);
    const counted = countBanLines(result.text);
    const count = result.banCount ?? counted;
    const blob = new Blob([result.text], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    blobUrls.add(url);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `bans-${safeFilename(nodeId)}.txt`;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    window.setTimeout(() => {
      URL.revokeObjectURL(url);
      blobUrls.delete(url);
    }, 1000);
    setDownloadState(nodeId, {
      busy: false,
      error: "",
      success:
        count === 0
          ? "Downloaded bans.txt — current list is empty (0 addresses)."
          : `Downloaded bans.txt (${count} ${count === 1 ? "address" : "addresses"}).`,
    });
  } catch (err) {
    if (controller.signal.aborted) return;
    if (err instanceof Unauthorized) {
      clearTransient();
      emit("unauthorized");
      return;
    }
    setDownloadState(nodeId, { busy: false, error: banExportError(err), success: "" });
  } finally {
    downloadControllers.delete(controller);
  }
}

function onKeydownLocal(event: KeyboardEvent): void {
  if (event.key === "Escape" && preview.value) {
    event.stopPropagation();
    closePreview();
  }
}

watch(
  () => props.overview?.now,
  (value) => {
    if (typeof value === "string") {
      clock.sync(value);
      nowMs.value = clock.now();
    }
  },
);

onMounted(() => {
  if (props.overview?.now) clock.sync(props.overview.now);
  ticker = window.setInterval(() => {
    nowMs.value = clock.now();
  }, 1000);
  window.addEventListener("keydown", onKeydownLocal);
  void fetchSecurity();
});

onBeforeUnmount(() => {
  window.clearInterval(ticker);
  window.removeEventListener("keydown", onKeydownLocal);
  securityController?.abort();
  securityController = null;
  securityGeneration += 1;
  clearTransient();
});
</script>

<template>
  <section aria-labelledby="security-title" data-testid="security-view">
    <div class="view-head">
      <div>
        <h1 id="security-title">Security</h1>
        <p class="sub">
          {{ rows.length }} nodes · on-demand read-only summary · loaded only when this view opens,
          independent of the 15s live stream
        </p>
      </div>
      <span class="spacer"></span>
      <button
        class="ghost"
        type="button"
        data-testid="security-refresh"
        :disabled="loading"
        @click="() => void fetchSecurity()"
      >
        {{ loading ? "Refreshing…" : "Refresh security" }}
      </button>
    </div>

    <p v-if="error" class="banner bad" role="alert" data-testid="security-error">
      {{ error }}
      <button class="ghost" type="button" style="margin-left: auto" @click="() => void fetchSecurity()">Retry</button>
    </p>

    <p class="faint patrol-note">
      Read-only evidence from the latest security snapshot. No remote commands, rule changes or sync
      actions are available here. Addresses are not present in this summary and are requested only when
      you open a per-node bans.txt preview or download; missing or stale evidence is Unknown, never zero
      and never all-clear.
    </p>

    <div v-if="loading && !security && rows.length === 0" class="skeleton" style="height: 180px" role="status">
      <span class="sr-only">Loading security summary</span>
    </div>
    <div v-else-if="rows.length === 0" class="empty" data-testid="security-empty">
      No nodes available for security evidence.
    </div>

    <div v-else class="patrol-list">
      <article
        v-for="row in rows"
        :key="row.nodeId"
        class="patrol-node"
        data-testid="security-node"
        :data-node="row.nodeId"
        :data-host-state="row.hostOnline ? 'online' : 'not-online'"
        :data-security-state="row.freshness.state"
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
            :class="row.hostPill"
            :title="row.hostReason"
            data-testid="security-host-state"
          >
            {{ row.hostLabel }}
          </span>
          <span
            class="pill"
            :class="row.securityPill"
            :title="row.freshness.reason"
            data-testid="security-state"
          >
            {{ row.freshness.label }}
          </span>
          <span class="patrol-checked mono" data-testid="security-checked">
            {{ securityCheckedLabel(row.freshness) }}
          </span>
        </header>

        <p
          v-if="!row.usable"
          class="patrol-state-note unknown"
          data-testid="security-withheld"
          role="status"
        >
          {{ row.gateReason }}
        </p>

        <template v-else>
          <div class="patrol-sub">
            <div class="patrol-subhead">
              <h2>Ban coverage</h2>
              <span class="mini-badge" :class="row.coverageTone" data-testid="security-coverage">
                {{ row.coverageLabel }}
              </span>
              <span class="faint small-note">Coverage describes ban evidence only — not firewall rule verification.</span>
            </div>
            <p
              v-if="row.coverageNote"
              class="patrol-state-note unknown"
              data-testid="security-coverage-note"
            >
              {{ row.coverageNote }}
            </p>
          </div>

          <div class="patrol-sub">
            <div class="patrol-subhead">
              <h2>Firewall service state</h2>
            </div>
            <div class="evidence-grid">
              <div class="evidence-card">
                <div class="k">Firewall state</div>
                <div class="v" data-testid="security-firewall">
                  <span class="mini-badge" :class="row.firewallTone">{{ row.firewallText }}</span>
                </div>
              </div>
              <div class="evidence-card">
                <div class="k">Firewall source</div>
                <div
                  class="v"
                  :class="row.firewallSourceUnknown ? 'unknown' : ''"
                  data-testid="security-firewall-source"
                >
                  {{ row.firewallSourceText }}
                </div>
              </div>
              <div class="evidence-card">
                <div class="k">Unique banned addresses</div>
                <div
                  class="v"
                  :class="row.uniqueBannedUnknown ? 'unknown' : ''"
                  data-testid="security-unique-banned"
                >
                  {{ row.uniqueBannedText }}
                </div>
              </div>
              <div class="evidence-card">
                <div class="k">Ban list export</div>
                <div class="v" data-testid="security-exportable">
                  <span class="mini-badge" :class="row.exportableTone">{{ row.exportableText }}</span>
                </div>
              </div>
            </div>
            <p class="faint small-note" data-testid="security-firewall-note">
              Firewall values are service-state evidence reported by the node. They do not verify
              kernel firewall rules.
            </p>
          </div>

          <div class="patrol-sub">
            <div class="patrol-subhead">
              <h2>SSH events</h2>
              <span class="faint small-note">Log-line counts, not attack attempts</span>
            </div>
            <div class="evidence-grid security-ssh-grid" data-testid="security-ssh-counts">
              <div
                v-for="item in row.sshRows"
                :key="item.key"
                class="evidence-card"
                data-testid="security-ssh-row"
                :data-metric="item.key"
              >
                <div class="k">{{ item.label }}</div>
                <div class="v" :class="item.unknown ? 'unknown' : ''">{{ item.text }}</div>
              </div>
            </div>
            <p class="faint small-note">
              counts lines starting with “Invalid user” or “Failed password” (excluding “for invalid
              user”). Unobserved counters read Unknown; an observed zero is shown as 0.
            </p>
            <p v-if="row.sshMissing" class="faint small-note" data-testid="security-ssh-unknown">
              SSH counters were not reported — shown as Unknown, not zero.
            </p>
          </div>

          <div class="patrol-sub">
            <div class="patrol-subhead">
              <h2>Ban sources</h2>
              <span class="faint small-note">Only listed ban sources contribute to active bans</span>
            </div>
            <p
              v-if="row.sourceRows === null"
              class="faint small-note"
              data-testid="security-sources-unknown"
            >
              Ban source list Unknown (not reported).
            </p>
            <p
              v-else-if="row.sourceRows.length === 0"
              class="faint small-note"
              data-testid="security-sources-none"
            >
              No ban sources reported — coverage is incomplete, not all-clear.
            </p>
            <div v-else class="table-wrap">
              <table class="data-table" data-testid="security-source-table">
                <caption class="sr-only">Ban sources on {{ row.nodeId }}</caption>
                <thead>
                  <tr>
                    <th scope="col">Source</th>
                    <th scope="col">Status</th>
                    <th scope="col" class="num">Ban count</th>
                  </tr>
                </thead>
                <tbody>
                  <tr
                    v-for="(source, idx) in row.sourceRows"
                    :key="`${source.name}-${idx}`"
                    data-testid="security-source-row"
                    :data-source="source.name"
                  >
                    <td data-label="Source" class="mono strong" data-testid="security-source-name">
                      {{ source.name }}
                    </td>
                    <td data-label="Status">
                      <span class="mini-badge" :class="source.statusTone" data-testid="security-source-status">
                        {{ source.statusLabel }}
                      </span>
                    </td>
                    <td
                      data-label="Ban count"
                      class="num"
                      :class="source.countUnknown ? 'unknown' : ''"
                      data-testid="security-source-count"
                    >
                      {{ source.countText }}
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
            <p class="faint small-note">
              Failed-log sources are not treated as banned addresses. Only confirmed ban sources listed
              above feed active bans.
            </p>
          </div>

          <div class="patrol-sub">
            <div class="patrol-subhead">
              <h2>bans.txt</h2>
              <span class="faint small-note">Single node · on demand · no caching · transient preview</span>
            </div>
            <p
              v-if="row.exportableValue === false"
              class="faint small-note"
              data-testid="bans-not-exportable"
            >
              Export unavailable — the server does not report a current, complete ban list for this node.
              This is not an empty list.
            </p>
            <p
              v-else-if="row.exportableValue === null"
              class="faint small-note"
              data-testid="bans-not-exportable"
            >
              Export availability Unknown — no current, complete list is confirmed.
            </p>
            <div class="bans-actions">
              <button
                class="ghost"
                type="button"
                data-testid="bans-preview-button"
                :data-node="row.nodeId"
                :disabled="!row.exportable"
                @click="() => void openPreview(row.nodeId)"
              >
                Preview bans.txt
              </button>
              <button
                class="ghost"
                type="button"
                data-testid="bans-download-button"
                :data-node="row.nodeId"
                :disabled="!row.exportable || downloadState(row.nodeId).busy"
                @click="() => void downloadBans(row.nodeId)"
              >
                {{ downloadState(row.nodeId).busy ? "Downloading…" : "Download bans.txt" }}
              </button>
              <span class="faint small-note">
                Closing the preview or leaving this view clears transient addresses from the page.
              </span>
            </div>
            <p
              v-if="downloadState(row.nodeId).error"
              class="status-text fail"
              role="alert"
              data-testid="bans-download-error"
              :data-node="row.nodeId"
            >
              {{ downloadState(row.nodeId).error }}
            </p>
            <p
              v-else-if="downloadState(row.nodeId).success"
              class="faint small-note"
              role="status"
              data-testid="bans-download-success"
              :data-node="row.nodeId"
            >
              {{ downloadState(row.nodeId).success }}
            </p>
          </div>
        </template>
      </article>
    </div>

    <div v-if="preview" class="drawer-backdrop" @click.self="closePreview">
      <aside
        class="bans-dialog"
        role="dialog"
        aria-modal="true"
        aria-labelledby="bans-title"
        data-testid="bans-modal"
        :data-node="preview.nodeId"
        :data-state="preview.state"
      >
        <header class="change-drawer-head">
          <h2 id="bans-title">bans.txt — {{ preview.nodeId }}</h2>
          <span class="faint small-note">Single node · no cache</span>
          <span class="spacer"></span>
          <button class="ghost" type="button" data-testid="bans-close" @click="closePreview">Close</button>
        </header>
        <p class="faint small-note">
          Current complete ban list fetched on demand. This preview lives only in this dialog and is
          cleared on close or when leaving the Security view.
        </p>

        <p v-if="preview.state === 'loading'" class="skeleton" style="height: 120px" role="status" data-testid="bans-loading">
          <span class="sr-only">Loading bans.txt</span>
        </p>
        <p v-else-if="preview.state === 'error'" class="banner bad" role="alert" data-testid="bans-error">
          {{ preview.error }}
        </p>
        <p v-else-if="preview.empty" class="banner info" data-testid="bans-empty">
          Current ban list is empty — the server returned a current, complete list with no addresses.
          This is a confirmed empty list, not a collection failure or unavailable data.
        </p>
        <template v-else>
          <div class="bans-meta">
            <span data-testid="bans-line-count">{{ preview.lineCount }} {{ preview.lineCount === 1 ? "address" : "addresses" }}</span>
            <span v-if="preview.coveredNodes !== null" class="faint">covered nodes: {{ preview.coveredNodes }}</span>
            <span class="spacer"></span>
            <span class="faint">Fetched {{ preview.fetchedLabel }}</span>
          </div>
          <pre class="bans-preview mono" data-testid="bans-preview" tabindex="0">{{ preview.text }}</pre>
        </template>

        <div class="bans-actions">
          <button
            class="ghost"
            type="button"
            data-testid="bans-modal-download"
            :disabled="downloadState(previewNodeId).busy"
            @click="() => void downloadBans(previewNodeId)"
          >
            {{ downloadState(previewNodeId).busy ? "Downloading…" : "Download bans.txt" }}
          </button>
        </div>
        <p
          v-if="downloadState(previewNodeId).error"
          class="status-text fail"
          role="alert"
          data-testid="bans-modal-download-error"
          :data-node="previewNodeId"
        >
          {{ downloadState(previewNodeId).error }}
        </p>
        <p
          v-else-if="downloadState(previewNodeId).success"
          class="faint small-note"
          role="status"
          data-testid="bans-modal-download-success"
          :data-node="previewNodeId"
        >
          {{ downloadState(previewNodeId).success }}
        </p>
      </aside>
    </div>
  </section>
</template>
