<script setup lang="ts">
import type { Freshness } from "../state";
import { stateLabel } from "../state";

defineProps<{ freshness: Freshness; reason: string }>();
</script>

<template>
  <span class="pill" :class="freshness.clock_skew ? 'stale' : freshness.state" :title="reason">
    {{ stateLabel(freshness) }}
  </span>
</template>
