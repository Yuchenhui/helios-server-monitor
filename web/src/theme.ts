import { onBeforeUnmount, ref } from "vue";
import type { ThemePreference } from "./types";

const STORAGE_KEY = "helios.theme";

function isPreference(value: string | null): value is ThemePreference {
  return value === "system" || value === "light" || value === "dark";
}

function systemDark(): boolean {
  return window.matchMedia("(prefers-color-scheme: dark)").matches;
}

function apply(preference: ThemePreference): "light" | "dark" {
  const resolved =
    preference === "system" ? (systemDark() ? "dark" : "light") : preference;
  document.documentElement.dataset.theme = resolved;
  document.documentElement.style.colorScheme = resolved;
  return resolved;
}

/**
 * Theme preference with a system default. The resolved value is tracked so
 * charts (which cannot read CSS variables through canvas) re-render on change.
 */
export function useTheme() {
  const stored = window.localStorage.getItem(STORAGE_KEY);
  const preference = ref<ThemePreference>(isPreference(stored) ? stored : "system");
  const resolved = ref<"light" | "dark">(apply(preference.value));

  const media = window.matchMedia("(prefers-color-scheme: dark)");
  const onSystemChange = () => {
    if (preference.value === "system") resolved.value = apply("system");
  };
  media.addEventListener("change", onSystemChange);

  function set(next: ThemePreference) {
    preference.value = next;
    window.localStorage.setItem(STORAGE_KEY, next);
    resolved.value = apply(next);
  }

  function toggle() {
    set(resolved.value === "dark" ? "light" : "dark");
  }

  onBeforeUnmount(() => media.removeEventListener("change", onSystemChange));

  return { preference, resolved, set, toggle };
}

/** Reads a design token so canvas charts follow the CSS theme. */
export function token(name: string): string {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
}
