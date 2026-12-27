<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from "vue";
import { addressFamily, maskedAddress, usableAddresses } from "../asset";

const props = defineProps<{ nodeId: string; ips?: string[] }>();

// Reveal state is memory only: no storage, cleared on node change and unmount.
const revealed = ref<Set<number>>(new Set());
const timers = new Map<number, number>();

function clear(index: number) {
  const timer = timers.get(index);
  if (timer !== undefined) {
    window.clearTimeout(timer);
    timers.delete(index);
  }
  if (revealed.value.has(index)) {
    const next = new Set(revealed.value);
    next.delete(index);
    revealed.value = next;
  }
}

function toggle(index: number) {
  if (revealed.value.has(index)) {
    clear(index);
    return;
  }
  const next = new Set(revealed.value);
  next.add(index);
  revealed.value = next;
  // Temporary by design: an address hides itself again after 20 seconds.
  timers.set(
    index,
    window.setTimeout(() => clear(index), 20000),
  );
}

function reset() {
  for (const index of [...timers.keys()]) clear(index);
  revealed.value = new Set();
  timers.clear();
}

const addresses = computed(() => usableAddresses(props.ips));

watch(() => props.nodeId, reset);
watch(addresses, reset);
onBeforeUnmount(reset);
</script>

<template>
  <div v-if="addresses.length > 0" class="addrs">
    <button
      v-for="(ip, index) in addresses"
      :key="`${index}-${addressFamily(ip)}`"
      type="button"
      class="addr"
      :aria-pressed="revealed.has(index)"
      :aria-label="`${revealed.has(index) ? 'Hide' : 'Show'} ${addressFamily(ip)} address ${index + 1}`"
      @click="toggle(index)"
    >
      <span class="tag">{{ addressFamily(ip) }}</span>
      <span class="mono val">{{ revealed.has(index) ? ip : maskedAddress(ip) }}</span>
      <span class="act">{{ revealed.has(index) ? "Hide" : "Show" }}</span>
    </button>
  </div>
  <p v-else class="faint" style="font-size: 0.82rem">No addresses recorded for this node.</p>
</template>
