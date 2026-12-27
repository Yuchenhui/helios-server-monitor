<script setup lang="ts">
import { computed } from "vue";
import { evaluatePatrol, nonNegativeOrNull, textOrEmpty } from "../patrol";
import type { OverviewResponse, PatrolResponse } from "../types";

const props = defineProps<{
  overview: OverviewResponse | null;
  patrol: PatrolResponse | null;
  loading: boolean;
  error: string;
  nowMs: number;
}>();

const emit = defineEmits<{ refresh: [] }>();

const pending = computed(() => {
  const rows: { node: string; name: string; version: string }[] = [];
  const unavailable: string[] = [];
  const partial: string[] = [];
  const dailyByNode = new Map(props.patrol?.nodes.map((n) => [n.node_id, n.daily]));
  const nodes = props.overview?.nodes.length ? props.overview.nodes : props.patrol?.nodes ?? [];
  for (const { node_id: node } of nodes) {
    const daily = dailyByNode.get(node);
    const count = nonNegativeOrNull(daily?.pending);
    if (!daily || evaluatePatrol(daily, "daily", props.nowMs).state !== "current" ||
        daily.index_state !== "ok" || count === null) {
      unavailable.push(node);
      continue;
    }
    if (count === 0) continue;
    const packages = (daily.updates ?? []).filter((u) => textOrEmpty(u?.name));
    if (packages.length < count) partial.push(`${node}: ${packages.length} of ${count} listed`);
    for (const pkg of packages) {
      rows.push({ node, name: textOrEmpty(pkg.name), version: textOrEmpty(pkg.version) || "Unknown" });
    }
  }
  return { rows, unavailable, partial };
});
</script>

<template>
  <section aria-labelledby="updates-title" data-testid="updates-view">
    <div class="view-head">
      <h1 id="updates-title">Updates</h1>
      <span class="spacer"></span>
      <button class="ghost" type="button" data-testid="patrol-refresh" :disabled="loading" @click="emit('refresh')">
        {{ loading ? "Refreshing…" : "Refresh" }}
      </button>
    </div>
    <p v-if="error" class="banner bad" role="alert" data-testid="patrol-error">{{ error }}</p>
    <template v-else-if="patrol">
      <p v-if="pending.unavailable.length" class="faint small-note" role="status" data-testid="updates-unknown">
        Updates could not be verified for {{ pending.unavailable.join(", ") }}.
      </p>
      <p v-if="pending.partial.length" class="faint small-note" role="status">
        {{ pending.partial.join(" · ") }}
      </p>
      <div v-if="pending.rows.length" class="table-wrap">
        <table class="data-table" data-testid="updates-table">
          <caption class="sr-only">Pending package updates</caption>
          <thead>
            <tr>
              <th scope="col">Server</th>
              <th scope="col">Package</th>
              <th scope="col">Available version</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="row in pending.rows" :key="`${row.node}:${row.name}:${row.version}`" data-testid="update-row">
              <td data-label="Server" class="mono">{{ row.node }}</td>
              <td data-label="Package" class="mono strong" data-testid="update-name">{{ row.name }}</td>
              <td data-label="Available version" class="mono wrap" data-testid="update-version">{{ row.version }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </template>
  </section>
</template>
