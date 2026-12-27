<script setup lang="ts">
import { computed, ref, watch } from "vue";
import { initialsOf, isLogoSlug, logoPath } from "../asset";

const props = withDefaults(
  defineProps<{
    slug?: string | null;
    name?: string | null;
    size?: number;
  }>(),
  { slug: null, name: null, size: 28 },
);

const failed = ref(false);

// A new slug deserves a new attempt; a failed one keeps the fallback mark.
watch(
  () => props.slug,
  () => {
    failed.value = false;
  },
);

const showImage = computed(() => isLogoSlug(props.slug) && !failed.value);
const src = computed(() => (isLogoSlug(props.slug) ? logoPath(props.slug) : ""));
const mark = computed(() => initialsOf(props.name ?? props.slug ?? "?"));
</script>

<template>
  <span class="logo" :style="{ width: `${size}px`, height: `${size}px` }" aria-hidden="true">
    <img v-if="showImage" :src="src" alt="" decoding="async" @error="failed = true" />
    <span v-else class="logo-fallback">{{ mark }}</span>
  </span>
</template>
