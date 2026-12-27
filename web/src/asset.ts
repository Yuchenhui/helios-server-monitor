import type { Asset } from "./types";

/**
 * The logo route only accepts a slug. Anything that could escape it — a
 * scheme, a host, a path, an encoded separator, uppercase — is rejected here
 * rather than being handed to the browser as a URL.
 */
const slugPattern = /^[a-z0-9][a-z0-9-]{1,31}$/;

export function isLogoSlug(value: string | null | undefined): value is string {
  return typeof value === "string" && slugPattern.test(value);
}

export function logoPath(slug: string): string {
  return `/api/v1/provider-logos/${slug}`;
}

/** Fallback mark: at most two letters from the display name. */
export function initialsOf(name: string): string {
  const words = name
    .replace(/[^A-Za-z0-9 .-]/g, " ")
    .split(/[\s.-]+/)
    .filter((word) => word.length > 0);
  if (words.length === 0) return "?";
  if (words.length === 1) return words[0].slice(0, 2).toUpperCase();
  return (words[0][0] + words[1][0]).toUpperCase();
}

function mib(bytes: number): string {
  const gib = bytes / 1024;
  return gib >= 1 ? `${Number(gib.toFixed(gib >= 10 ? 0 : 1))} GiB` : `${Math.round(bytes)} MiB`;
}

/** "2 vCPU · 2 GiB · 40 GiB", skipping fields that were not configured. */
export function planSummary(asset: Asset | null | undefined): string {
  if (!asset) return "";
  const parts: string[] = [];
  if (typeof asset.vcpus === "number" && asset.vcpus > 0) parts.push(`${asset.vcpus} vCPU`);
  if (typeof asset.ram_mib === "number" && asset.ram_mib > 0) parts.push(mib(asset.ram_mib));
  if (typeof asset.disk_gib === "number" && asset.disk_gib > 0) parts.push(`${asset.disk_gib} GiB disk`);
  return parts.join(" · ");
}

/** "provider · region", skipping blanks. */
export function placeSummary(asset: Asset | null | undefined): string {
  if (!asset) return "";
  return [asset.provider, asset.region].filter((value) => value && value.length > 0).join(" · ");
}

export type AddressFamily = "IPv4" | "IPv6" | "other";

export function addressFamily(value: string): AddressFamily {
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(value)) return "IPv4";
  if (value.includes(":")) return "IPv6";
  return "other";
}

/** Masked text shown by default. The real value only exists in memory. */
export function maskedAddress(value: string): string {
  switch (addressFamily(value)) {
    case "IPv4":
      return "•••.•••.•••.•••";
    case "IPv6":
      return "••••:••••:••••:••••";
    default:
      return "••••••••";
  }
}

/** Addresses worth showing: non-empty strings, deduplicated, order kept. */
export function usableAddresses(ips: string[] | undefined): string[] {
  if (!ips) return [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const value of ips) {
    const trimmed = value.trim();
    if (trimmed.length === 0 || seen.has(trimmed)) continue;
    seen.add(trimmed);
    out.push(trimmed);
  }
  return out;
}
