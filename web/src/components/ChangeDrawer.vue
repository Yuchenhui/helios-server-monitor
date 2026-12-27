<script setup lang="ts">
import { dateTime } from "../format";
import type { PatrolChange } from "../patrol-changes";

defineProps<{
  open: boolean;
  changes: PatrolChange[];
}>();

const emit = defineEmits<{ close: [] }>();

function when(change: PatrolChange): string {
  if (change.at !== null) {
    const parsed = Date.parse(change.at);
    if (!Number.isNaN(parsed)) return dateTime(change.at);
  }
  return dateTime(new Date(change.detectedAt).toISOString());
}
</script>

<template>
  <div v-if="open" class="drawer-backdrop" @click.self="emit('close')">
    <aside
      class="change-drawer"
      role="dialog"
      aria-modal="true"
      aria-labelledby="changes-title"
      data-testid="changes-drawer"
    >
      <header class="change-drawer-head">
        <h2 id="changes-title">Changes</h2>
        <span class="faint small-note">In-page only</span>
        <span class="spacer"></span>
        <button class="ghost" type="button" data-testid="changes-close" @click="emit('close')">Close</button>
      </header>
      <p class="faint change-drawer-note">
        New changes observed while this page is open. Entries are deduplicated by node, object and
        transition, kept for review in this panel, and never sent to external channels. Baseline
        history present at sign-in is not announced as new.
      </p>
      <ul v-if="changes.length > 0" class="change-list" data-testid="change-list">
        <li
          v-for="change in changes"
          :key="change.key"
          class="change-item"
          data-testid="change-item"
          :data-category="change.category"
          :data-node="change.node"
        >
          <div class="change-head">
            <span class="mini-badge" :class="`cat-${change.category}`">{{ change.category }}</span>
            <span class="mono node">{{ change.node }}</span>
            <span class="spacer"></span>
            <span class="faint when">{{ when(change) }}</span>
          </div>
          <div class="change-title">{{ change.title }}</div>
          <div class="faint change-detail">{{ change.detail }}</div>
        </li>
      </ul>
      <p v-else class="faint small-note" data-testid="changes-empty">
        No new changes detected in this session yet. Existing package history is listed in the Updates
        view; newly observed changes appear here once each.
      </p>
    </aside>
  </div>
</template>
