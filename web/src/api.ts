import type {
  BanTextResponse,
  InspectionRecord,
  LatestResponse,
  MetricInfo,
  NodesResponse,
  OverviewResponse,
  PatrolResponse,
  SecurityResponse,
  Series,
  Session,
} from "./types";

export class Unauthorized extends Error {}
export class Timeout extends Error {}

interface RequestOptions {
  signal?: AbortSignal;
  timeoutMs?: number;
  method?: string;
  body?: unknown;
  headers?: Record<string, string>;
  cache?: RequestCache;
}

async function request<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const controller = new AbortController();
  const timeoutMs = options.timeoutMs ?? 15000;
  const timer = window.setTimeout(() => controller.abort(), timeoutMs);
  const detach = forwardAbort(options.signal, controller);
  try {
    const response = await fetch(path, {
      method: options.method ?? "GET",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", ...(options.headers ?? {}) },
      cache: options.cache,
      body: options.body === undefined ? undefined : JSON.stringify(options.body),
      signal: controller.signal,
    });
    if (response.status === 401) throw new Unauthorized("unauthorized");
    if (!response.ok) throw new HttpError(path, response.status);
    if (response.status === 204) return undefined as T;
    return (await response.json()) as T;
  } catch (err) {
    if (controller.signal.aborted && !options.signal?.aborted) throw new Timeout(`${path} timed out`);
    throw err;
  } finally {
    window.clearTimeout(timer);
    detach();
  }
}

/** GET bans.txt without caching and without parsing an error body as a list. */
async function requestBanText(path: string, signal?: AbortSignal): Promise<BanTextResponse> {
  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), 15000);
  const detach = forwardAbort(signal, controller);
  try {
    const response = await fetch(path, {
      method: "GET",
      credentials: "same-origin",
      cache: "no-store",
      headers: { "Cache-Control": "no-store" },
      signal: controller.signal,
    });
    if (response.status === 401) throw new Unauthorized("unauthorized");
    if (!response.ok) throw new HttpError(path, response.status);
    const text = await response.text();
    const parseCount = (name: string): number | null => {
      const raw = response.headers.get(name);
      if (raw === null || raw.trim() === "") return null;
      const value = Number(raw);
      return Number.isInteger(value) && value >= 0 ? value : null;
    };
    return {
      text,
      coveredNodes: parseCount("X-Helios-Covered-Nodes"),
      banCount: parseCount("X-Helios-Ban-Count"),
    };
  } catch (err) {
    if (controller.signal.aborted && !signal?.aborted) throw new Timeout(`${path} timed out`);
    throw err;
  } finally {
    window.clearTimeout(timer);
    detach();
  }
}

export class HttpError extends Error {
  constructor(
    readonly path: string,
    readonly status: number,
  ) {
    super(`${path}: ${status}`);
  }
}

function forwardAbort(source: AbortSignal | undefined, target: AbortController): () => void {
  if (!source) return () => undefined;
  if (source.aborted) {
    target.abort();
    return () => undefined;
  }
  const listener = () => target.abort();
  source.addEventListener("abort", listener, { once: true });
  return () => source.removeEventListener("abort", listener);
}

export const api = {
  session: (signal?: AbortSignal) => request<Session>("/api/v1/session", { signal }),
  login: (password: string) =>
    request<Session>("/api/v1/login", { method: "POST", body: { password } }),
  logout: (csrf: string) =>
    request<void>("/api/v1/logout", { method: "POST", headers: { "X-Helios-CSRF": csrf } }),
  overview: (signal?: AbortSignal) => request<OverviewResponse>("/api/v1/overview", { signal }),
  /** Fleet-wide patrol summaries. Session required; never fetched before login. */
  patrol: (signal?: AbortSignal) => request<PatrolResponse>("/api/v1/patrol", { signal }),
  /** On-demand, redacted fleet security summary. Session required; never cached. */
  security: (signal?: AbortSignal) =>
    request<SecurityResponse>("/api/v1/security", { signal, cache: "no-store" }),
  /** On-demand single-node banned-address list. Fetched only from an explicit user action. */
  banList: (node: string, signal?: AbortSignal) =>
    requestBanText(`/api/v1/bans.txt?node=${encodeURIComponent(node)}`, signal),
  nodes: (signal?: AbortSignal) => request<NodesResponse>("/api/v1/nodes", { signal }),
  latest: (node: string, signal?: AbortSignal) =>
    request<LatestResponse>(`/api/v1/latest?node=${encodeURIComponent(node)}`, { signal }),
  metrics: (node: string, signal?: AbortSignal) =>
    request<{ metrics: MetricInfo[] }>(`/api/v1/metrics?node=${encodeURIComponent(node)}`, { signal }),
  series: (node: string, metric: string, fromMs: number, toMs: number, signal?: AbortSignal) => {
    const params = new URLSearchParams({
      node,
      metric,
      from: String(Math.floor(fromMs / 1000)),
      to: String(Math.ceil(toMs / 1000)),
    });
    return request<Series>(`/api/v1/series?${params}`, { signal });
  },
  inspections: (node: string, limit = 20, signal?: AbortSignal) =>
    request<{ inspections: InspectionRecord[]; note: string }>(
      `/api/v1/inspections?node=${encodeURIComponent(node)}&limit=${limit}`,
      { signal },
    ),
  inspection: (id: number, signal?: AbortSignal) =>
    request<{ inspection: InspectionRecord; note: string }>(`/api/v1/inspections/${id}`, { signal }),
};
