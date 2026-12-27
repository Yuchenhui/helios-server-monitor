<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from "vue";
import { api, HttpError, Timeout, Unauthorized } from "./api";
import { ServerClock } from "./clock";
import ChangeDrawer from "./components/ChangeDrawer.vue";
import ContainersView from "./components/ContainersView.vue";
import FleetView from "./components/FleetView.vue";
import NodeDetail from "./components/NodeDetail.vue";
import SecurityView from "./components/SecurityView.vue";
import StatusPill from "./components/StatusPill.vue";
import UpdatesView from "./components/UpdatesView.vue";
import { age } from "./format";
import { PatrolChangeTracker, type PatrolChange } from "./patrol-changes";
import { evaluate, stateReason } from "./state";
import { useTheme } from "./theme";
import type { OverviewResponse, PatrolResponse, Session } from "./types";

const { resolved: theme, set: setTheme, preference } = useTheme();

const session = ref<Session | null>(null);
const booting = ref(true);
const password = ref("");
const loginError = ref("");
const loginBusy = ref(false);

const overview = ref<OverviewResponse | null>(null);
const loading = ref(false);
const error = ref("");
const slow = ref(false);
const updatedAt = ref<number | null>(null);
const selected = ref<string | null>(null);
const streamState = ref<"connecting" | "live" | "down">("connecting");
// Bumped whenever the server reports new data, so the open detail view can
// refresh its newest sample without a page reload.
const pulse = ref(0);

type ViewTab = "fleet" | "containers" | "updates" | "security";
const view = ref<ViewTab>("fleet");

// Patrol summaries are fetched only after authentication, on arrival and then
// every 60s — never per SSE report event. Cleared on logout.
const patrol = ref<PatrolResponse | null>(null);
const patrolLoading = ref(false);
const patrolError = ref("");
const changes = ref<PatrolChange[]>([]);
const changesOpen = ref(false);
const unreadChanges = ref(0);
const changeTracker = new PatrolChangeTracker();

const clock = new ServerClock();
const nowMs = ref(Date.now());

let ticker: number | undefined;
let poller: number | undefined;
let patrolPoller: number | undefined;
let stream: EventSource | undefined;
let refreshController: AbortController | null = null;
let refreshGeneration = 0;
let overviewInFlight = false;
let overviewTrailing = false;
let patrolController: AbortController | null = null;
let patrolGeneration = 0;
let slowTimer: number | undefined;
let refreshDebounce: number | undefined;

const selectedAsset = computed(
  () => overview.value?.nodes.find((node) => node.node_id === selected.value)?.asset ?? null,
);

const railRows = computed(() => {
  const data = overview.value;
  if (!data) return [];
  return data.nodes.map((node) => {
    const freshness = evaluate(node, nowMs.value, data);
    return { node, freshness, reason: stateReason(freshness, data) };
  });
});

const fleetCounts = computed(() => {
  const tally = { total: 0, online: 0, problem: 0 };
  for (const row of railRows.value) {
    tally.total += 1;
    if (row.freshness.state === "fresh") tally.online += 1;
    else tally.problem += 1;
  }
  return tally;
});

async function boot() {
  try {
    session.value = await api.session();
  } catch {
    // No session, or the server did not answer: the login form is shown and
    // nothing from the server is displayed until a session exists.
    session.value = null;
  } finally {
    booting.value = false;
  }
  if (session.value) {
    startLive();
  }
}

async function submitLogin() {
  loginBusy.value = true;
  loginError.value = "";
  try {
    session.value = await api.login(password.value);
    password.value = "";
    startLive();
  } catch (err) {
    loginError.value =
      err instanceof Unauthorized ? "Wrong password." : "Login failed. Check the server.";
  } finally {
    loginBusy.value = false;
  }
}

async function refresh() {
  if (!session.value) return;
  // Single-flight: never abort an overview request that is already in flight
  // because SSE report events or the 15s poll arrived. Coalesce into at most
  // one trailing refresh after the current request settles successfully.
  if (overviewInFlight) {
    overviewTrailing = true;
    return;
  }
  overviewInFlight = true;
  overviewTrailing = false;
  const gen = refreshGeneration;
  const controller = new AbortController();
  refreshController = controller;
  const signal = controller.signal;
  if (!overview.value) loading.value = true;
  window.clearTimeout(slowTimer);
  slowTimer = window.setTimeout(() => {
    if (gen === refreshGeneration) slow.value = true;
  }, 3000);
  let succeeded = false;
  try {
    const data = await api.overview(signal);
    if (gen !== refreshGeneration || signal.aborted) return;
    overview.value = data;
    pulse.value += 1;
    clock.sync(data.now);
    nowMs.value = clock.now();
    updatedAt.value = performance.now();
    error.value = "";
    succeeded = true;
  } catch (err) {
    if (gen !== refreshGeneration || signal.aborted) return;
    if (err instanceof Unauthorized) {
      handleUnauthorized();
      return;
    }
    error.value = "Fleet overview unavailable. Retrying automatically.";
  } finally {
    if (gen === refreshGeneration) {
      if (refreshController === controller) refreshController = null;
      overviewInFlight = false;
      loading.value = false;
      slow.value = false;
      window.clearTimeout(slowTimer);
      const shouldFollow = succeeded && overviewTrailing && session.value !== null;
      overviewTrailing = false;
      if (shouldFollow) void refresh();
    }
  }
}

function scheduleRefresh(delay = 700) {
  window.clearTimeout(refreshDebounce);
  refreshDebounce = window.setTimeout(() => void refresh(), delay);
}

function clearPatrolState() {
  patrol.value = null;
  patrolError.value = "";
  patrolLoading.value = false;
  changes.value = [];
  unreadChanges.value = 0;
  changesOpen.value = false;
  changeTracker.reset();
}

function handleUnauthorized() {
  stopLive();
  session.value = null;
  overview.value = null;
  selected.value = null;
  clearPatrolState();
}

async function fetchPatrol() {
  if (!session.value) return;
  const gen = ++patrolGeneration;
  patrolController?.abort();
  patrolController = new AbortController();
  const signal = patrolController.signal;
  patrolLoading.value = true;
  try {
    const data = await api.patrol(signal);
    if (gen !== patrolGeneration || signal.aborted) return;
    if (!Number.isNaN(Date.parse(data.now))) {
      clock.sync(data.now);
      nowMs.value = clock.now();
    }
    const freshChanges = changeTracker.observe(data, nowMs.value);
    patrol.value = data;
    patrolError.value = "";
    if (freshChanges.length > 0) {
      changes.value = [...freshChanges.slice().reverse(), ...changes.value].slice(0, 200);
      if (!changesOpen.value) unreadChanges.value += freshChanges.length;
    }
  } catch (err) {
    if (gen !== patrolGeneration || signal.aborted) return;
    if (err instanceof Unauthorized) {
      handleUnauthorized();
      return;
    }
    if (err instanceof Timeout) {
      patrolError.value = "Patrol request timed out. Retrying on the next poll.";
    } else if (err instanceof HttpError) {
      patrolError.value =
        err.status === 404
          ? "Patrol data unavailable: this server does not expose /api/v1/patrol yet."
          : `Patrol data unavailable (HTTP ${err.status}).`;
    } else {
      patrolError.value = "Patrol data unavailable. Retrying on the next poll.";
    }
  } finally {
    if (gen === patrolGeneration) patrolLoading.value = false;
  }
}

function toggleChanges() {
  changesOpen.value = !changesOpen.value;
  if (changesOpen.value) unreadChanges.value = 0;
}

function openView(next: ViewTab) {
  view.value = next;
  selected.value = null;
}

function openNode(nodeId: string) {
  view.value = "fleet";
  selected.value = nodeId;
}

function onKeydown(event: KeyboardEvent) {
  if (event.key === "Escape" && changesOpen.value) changesOpen.value = false;
}

function startLive() {
  void refresh();
  window.clearInterval(poller);
  poller = window.setInterval(() => void refresh(), 15000);
  void fetchPatrol();
  window.clearInterval(patrolPoller);
  patrolPoller = window.setInterval(() => void fetchPatrol(), 60000);
  stream?.close();
  streamState.value = "connecting";
  stream = new EventSource("/api/v1/events");
  stream.addEventListener("open", () => {
    streamState.value = "live";
  });
  stream.addEventListener("report", () => {
    streamState.value = "live";
    scheduleRefresh();
  });
  stream.addEventListener("error", () => {
    streamState.value = "down";
  });
}

function stopLive() {
  window.clearInterval(poller);
  window.clearInterval(patrolPoller);
  window.clearTimeout(refreshDebounce);
  refreshGeneration += 1;
  overviewInFlight = false;
  overviewTrailing = false;
  window.clearTimeout(slowTimer);
  loading.value = false;
  slow.value = false;
  refreshController?.abort();
  refreshController = null;
  patrolController?.abort();
  patrolController = null;
  patrolGeneration += 1;
  stream?.close();
  stream = undefined;
  streamState.value = "down";
}

async function signOut() {
  const csrf = session.value?.csrf;
  stopLive();
  session.value = null;
  overview.value = null;
  selected.value = null;
  view.value = "fleet";
  clearPatrolState();
  if (csrf) {
    try {
      await api.logout(csrf);
    } catch {
      // The session is discarded locally regardless.
    }
  }
}

const themeLabel = computed(() =>
  preference.value === "system" ? `Theme: system (${theme.value})` : `Theme: ${preference.value}`,
);

const lastUpdated = computed(() =>
  updatedAt.value === null ? "never" : age((performance.now() - updatedAt.value) / 1000),
);

onMounted(async () => {
  ticker = window.setInterval(() => {
    nowMs.value = clock.now();
  }, 1000);
  window.addEventListener("keydown", onKeydown);
  await boot();
});

onBeforeUnmount(() => {
  window.removeEventListener("keydown", onKeydown);
  window.clearInterval(ticker);
  window.clearTimeout(slowTimer);
  stopLive();
});
</script>

<template>
  <div class="shell">
    <header class="topbar">
      <div class="brand">
        <strong>Helios</strong>
        <span>Private fleet console</span>
      </div>
      <span class="spacer"></span>
      <template v-if="session">
        <span class="conn" :class="streamState === 'live' ? 'live' : streamState === 'down' ? 'down' : 'pending'">
          <span class="dot"></span>
          {{ streamState === "live" ? "Live" : streamState === "down" ? "Reconnecting" : "Connecting" }}
          <span class="updated">· updated {{ lastUpdated }}</span>
        </span>
        <button
          class="ghost changes-button"
          type="button"
          data-testid="changes-toggle"
          :aria-expanded="changesOpen"
          :title="unreadChanges > 0 ? `${changes.length} changes · ${unreadChanges} unread` : `${changes.length} changes`"
          @click="toggleChanges"
        >
          Changes
          <span
            v-if="changes.length > 0"
            class="badge"
            :class="{ unread: unreadChanges > 0 }"
            data-testid="changes-count"
          >
            {{ changes.length }}
          </span>
        </button>
        <label class="sr-only" for="theme">Theme</label>
        <select
          id="theme"
          class="ghost"
          :value="preference"
          :title="themeLabel"
          @change="setTheme(($event.target as HTMLSelectElement).value as 'system' | 'light' | 'dark')"
        >
          <option value="system">System theme</option>
          <option value="light">Light theme</option>
          <option value="dark">Dark theme</option>
        </select>
        <span v-if="session.certificate">Client certificate</span>
        <button v-else class="ghost" type="button" @click="signOut">Sign out</button>
      </template>
    </header>

    <div v-if="booting" class="login-wrap">
      <div class="skeleton" style="width: 320px; height: 140px"></div>
    </div>

    <div v-else-if="!session" class="login-wrap">
      <div class="login">
        <h1>Sign in</h1>
        <p class="dim" style="font-size: 0.82rem">
          Single administrator. Reachable only through the private tunnel.
        </p>
        <form @submit.prevent="submitLogin">
          <div class="field">
            <label for="password">Password</label>
            <input
              id="password"
              v-model="password"
              type="password"
              autocomplete="current-password"
              required
              :disabled="loginBusy"
            />
          </div>
          <button class="primary" type="submit" :disabled="loginBusy || password.length === 0">
            {{ loginBusy ? "Signing in…" : "Sign in" }}
          </button>
          <p v-if="loginError" class="status-text fail" role="alert">{{ loginError }}</p>
        </form>
      </div>
    </div>

    <div v-else class="body">
      <nav class="rail" aria-label="Nodes">
        <div class="rail-head">
          <span>Nodes</span>
          <span class="spacer" style="flex: 1"></span>
          <span class="mono">{{ fleetCounts.online }}/{{ fleetCounts.total }} online</span>
        </div>
        <div class="rail-list">
          <button
            v-for="row in railRows"
            :key="row.node.node_id"
            type="button"
            class="rail-item"
            :aria-current="row.node.node_id === selected ? 'true' : undefined"
            @click="openNode(row.node.node_id)"
          >
            <span class="row">
              <span class="id">{{ row.node.node_id }}</span>
              <StatusPill :freshness="row.freshness" :reason="row.reason" />
            </span>
            <span class="meta">
              {{ row.freshness.state === "never" ? "never reported" : age(row.freshness.receivedAgeSecs) }}
              · {{ row.node.samples }} {{ row.node.samples === 1 ? "sample" : "samples" }}
            </span>
          </button>
          <p v-if="railRows.length === 0" class="faint" style="font-size: 0.8rem; padding: 0.4rem">
            No nodes yet.
          </p>
        </div>
      </nav>

      <main class="content">
        <div class="view-tabs" role="tablist" aria-label="Fleet sections">
          <button
            class="view-tab"
            type="button"
            role="tab"
            data-testid="tab-fleet"
            :aria-selected="view === 'fleet'"
            @click="openView('fleet')"
          >
            Fleet
          </button>
          <button
            class="view-tab"
            type="button"
            role="tab"
            data-testid="tab-containers"
            :aria-selected="view === 'containers'"
            @click="openView('containers')"
          >
            Containers
          </button>
          <button
            class="view-tab"
            type="button"
            role="tab"
            data-testid="tab-updates"
            :aria-selected="view === 'updates'"
            @click="openView('updates')"
          >
            Updates
          </button>
          <button
            class="view-tab"
            type="button"
            role="tab"
            data-testid="tab-security"
            :aria-selected="view === 'security'"
            @click="openView('security')"
          >
            Security
          </button>
        </div>
        <p v-if="slow" class="banner info" role="status">Slow response — the server has not answered yet.</p>
        <NodeDetail
          v-if="selected"
          :node-id="selected"
          :thresholds="overview"
          :now-ms="nowMs"
          :theme="theme"
          :pulse="pulse"
          :asset="selectedAsset"
          @back="selected = null"
        />
        <FleetView
          v-else-if="view === 'fleet'"
          :overview="overview"
          :loading="loading"
          :error="error"
          :now-ms="nowMs"
          :selected="selected"
          @select="selected = $event"
        />
        <ContainersView
          v-else-if="view === 'containers'"
          :overview="overview"
          :patrol="patrol"
          :loading="patrolLoading"
          :error="patrolError"
          :now-ms="nowMs"
          @refresh="() => void fetchPatrol()"
        />
        <UpdatesView
          v-else-if="view === 'updates'"
          :overview="overview"
          :patrol="patrol"
          :loading="patrolLoading"
          :error="patrolError"
          :now-ms="nowMs"
          @refresh="() => void fetchPatrol()"
        />
        <SecurityView v-else :overview="overview" @unauthorized="handleUnauthorized" />
      </main>
    </div>
    <ChangeDrawer :open="changesOpen" :changes="changes" @close="changesOpen = false" />
  </div>
</template>
