<script setup lang="ts">
import { computed } from "vue";

const props = withDefaults(
  defineProps<{
    value: number | null;
    label?: string;
  }>(),
  { label: undefined },
);

const clamped = computed<number | null>(() => {
  if (props.value === null || !Number.isFinite(props.value)) return null;
  return Math.max(0, Math.min(100, props.value));
});

const tone = computed(() => {
  if (clamped.value === null) return "";
  if (clamped.value >= 90) return "bad";
  if (clamped.value >= 75) return "warn";
  return "";
});
</script>

<template>
  <div
    v-if="clamped !== null"
    class="meter"
    role="progressbar"
    aria-valuemin="0"
    aria-valuemax="100"
    :aria-valuenow="Math.round(clamped)"
    :aria-label="label"
  >
    <span :class="tone" :style="{ width: `${clamped}%` }"></span>
  </div>
</template>
