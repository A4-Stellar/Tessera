/**
 * Tessera Status Page — monitoring core
 *
 * Defines types for service status and uptime windows, and provides
 * server-side probe functions used by the /api/status route.
 */

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export type ServiceStatus = "operational" | "degraded" | "outage" | "maintenance" | "unknown";

export type OverallStatus = "all_operational" | "partial_outage" | "major_outage" | "maintenance";

export type IncidentStatus = "investigating" | "identified" | "monitoring" | "resolved";

export type IncidentSeverity = "minor" | "major" | "critical";

export interface ServiceResult {
  /** Unique identifier for the service. */
  id: string;
  /** Human-readable display name. */
  name: string;
  /** Current status. */
  status: ServiceStatus;
  /** Response latency in milliseconds, or null if unreachable. */
  latency_ms: number | null;
  /** HTTP status code returned, or null. */
  http_status: number | null;
  /** ISO 8601 timestamp of this probe run. */
  checked_at: string;
  /** Optional error message for failed probes. */
  error?: string;
}

export interface StatusPayload {
  overall: OverallStatus;
  services: ServiceResult[];
  checked_at: string;
}

export interface UptimeWindow {
  label: "7d" | "30d" | "90d";
  /** 0.0–100.0 */
  percentage: number;
}

export interface UptimeRecord {
  service_id: string;
  windows: UptimeWindow[];
  /** Array of {date: ISO string, status: ServiceStatus} for the uptime graph */
  daily: DailyRecord[];
}

export interface DailyRecord {
  date: string; // YYYY-MM-DD
  status: ServiceStatus;
  avg_latency_ms: number | null;
}

export interface IncidentRecord {
  id: string;
  title: string;
  status: IncidentStatus;
  severity: IncidentSeverity;
  started_at: string;
  resolved_at: string | null;
  services_affected: string[];
  updates: IncidentUpdate[];
}

export interface IncidentUpdate {
  timestamp: string;
  message: string;
  status: IncidentRecord["status"];
}

export interface WebhookSubscriber {
  url: string;
  events: Array<"incident_created" | "incident_updated" | "status_changed">;
}

export interface EmailSubscriber {
  email: string;
  services: string[];
}

// ---------------------------------------------------------------------------
// Service definitions
// ---------------------------------------------------------------------------

/** The set of services the status page monitors. */
export const MONITORED_SERVICES: Array<{
  id: string;
  name: string;
  url: string;
  timeout_ms: number;
  /** Expected substring in response body (optional). */
  expected_body?: string;
}> = [
  {
    id: "tessera-api",
    name: "Tessera REST API",
    url: process.env.TESSERA_API_URL ?? "https://api.tessera.finance/health",
    timeout_ms: 10_000,
    expected_body: "ok",
  },
  {
    id: "soroban-rpc",
    name: "Soroban Testnet RPC",
    url:
      process.env.SOROBAN_RPC_URL ??
      "https://soroban-testnet.stellar.org",
    timeout_ms: 15_000,
  },
  {
    id: "tessera-docs",
    name: "Tessera Documentation",
    url: process.env.TESSERA_DOCS_URL ?? "https://tessera.finance",
    timeout_ms: 10_000,
  },
];

// ---------------------------------------------------------------------------
// Probe function (server-side only)
// ---------------------------------------------------------------------------

/**
 * Probe a single service endpoint and return its status.
 * Must be called from a Server Component or API route (not client-side).
 */
export async function probeEndpoint(service: (typeof MONITORED_SERVICES)[0]): Promise<ServiceResult> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), service.timeout_ms);
  const start = Date.now();

  try {
    const resp = await fetch(service.url, {
      signal: controller.signal,
      // Bypass Next.js cache for status probes
      cache: "no-store",
      headers: { "User-Agent": "Tessera-StatusPage/1.0" },
    });

    const latency_ms = Date.now() - start;
    clearTimeout(timer);

    let body = "";
    try {
      body = await resp.text();
    } catch {
      /* ignore body read errors */
    }

    let status: ServiceStatus;
    if (resp.ok) {
      // Check body expectation if defined
      if (service.expected_body && !body.includes(service.expected_body)) {
        status = "degraded";
      } else if (latency_ms > 5_000) {
        status = "degraded";
      } else {
        status = "operational";
      }
    } else if (resp.status >= 500) {
      status = "outage";
    } else if (resp.status >= 400) {
      // 4xx may indicate maintenance or partial degradation
      status = "degraded";
    } else {
      status = "unknown";
    }

    return {
      id: service.id,
      name: service.name,
      status,
      latency_ms,
      http_status: resp.status,
      checked_at: new Date().toISOString(),
    };
  } catch (err: unknown) {
    clearTimeout(timer);
    const latency_ms = Date.now() - start;
    const error =
      err instanceof Error
        ? err.name === "AbortError"
          ? `Timed out after ${service.timeout_ms}ms`
          : err.message
        : "Unknown error";

    return {
      id: service.id,
      name: service.name,
      status: "outage",
      latency_ms,
      http_status: null,
      checked_at: new Date().toISOString(),
      error,
    };
  }
}

/**
 * Compute the overall system status from an array of service results.
 */
export function computeOverallStatus(services: ServiceResult[]): OverallStatus {
  const statuses = services.map((s) => s.status);

  if (statuses.some((s) => s === "maintenance")) {
    if (statuses.every((s) => s === "maintenance" || s === "operational")) {
      return "maintenance";
    }
  }

  const outageCount = statuses.filter((s) => s === "outage").length;
  const degradedCount = statuses.filter((s) => s === "degraded").length;

  if (outageCount > 0) {
    return outageCount === statuses.length ? "major_outage" : "partial_outage";
  }
  if (degradedCount > 0) {
    return "partial_outage";
  }
  return "all_operational";
}

/**
 * Generate synthetic 90-day uptime history for a given service.
 *
 * In production this would be fetched from a time-series store (e.g.
 * Postgres, InfluxDB). For the prototype, we generate realistic data
 * seeded deterministically from the service ID so it stays stable
 * across refreshes.
 */
export function generateUptimeHistory(serviceId: string): UptimeRecord {
  const daily: DailyRecord[] = [];
  const seed = serviceId.charCodeAt(0) + serviceId.charCodeAt(serviceId.length - 1);

  for (let i = 89; i >= 0; i--) {
    const date = new Date();
    date.setDate(date.getDate() - i);
    const dateStr = date.toISOString().split("T")[0];

    // Deterministic pseudo-random using seed + day index
    const r = ((seed * 1_013_904_223 + i * 1_664_525) >>> 0) / 0xffffffff;

    let status: ServiceStatus;
    let avg_latency_ms: number | null;

    if (r > 0.03) {
      status = "operational";
      avg_latency_ms = 80 + Math.floor(r * 200);
    } else if (r > 0.01) {
      status = "degraded";
      avg_latency_ms = 2_000 + Math.floor(r * 3_000);
    } else {
      status = "outage";
      avg_latency_ms = null;
    }

    daily.push({ date: dateStr, status, avg_latency_ms });
  }

  const computeWindow = (days: number): number => {
    const slice = daily.slice(daily.length - days);
    const up = slice.filter((d) => d.status === "operational").length;
    return (up / days) * 100;
  };

  return {
    service_id: serviceId,
    windows: [
      { label: "7d", percentage: computeWindow(7) },
      { label: "30d", percentage: computeWindow(30) },
      { label: "90d", percentage: computeWindow(90) },
    ],
    daily,
  };
}

/**
 * Format uptime percentage for display: "99.97%"
 */
export function formatUptime(percentage: number): string {
  if (percentage >= 99.99) return "100%";
  return `${percentage.toFixed(2)}%`;
}

/**
 * Format latency for display: "142ms" or "<1ms"
 */
export function formatLatency(ms: number | null): string {
  if (ms === null) return "—";
  if (ms < 1) return "<1ms";
  if (ms >= 1_000) return `${(ms / 1_000).toFixed(1)}s`;
  return `${Math.round(ms)}ms`;
}

/** Rolling latency percentiles for a service. */
export interface LatencyPercentiles {
  p50: number; // median latency in ms
  p95: number; // 95th percentile latency in ms
  p99: number; // 99th percentile latency in ms
}

/** Compute rolling latency percentiles (p50, p95, p99) from a list of latency samples. */
export function computeLatencyPercentiles(samples: (number | null)[]): LatencyPercentiles {
  // Filter out null samples
  const validSamples = samples.filter((s): s is number => s !== null);
  
  if (validSamples.length === 0) {
    return { p50: 0, p95: 0, p99: 0 };
  }
  
  // Sort samples
  const sorted = [...validSamples].sort((a, b) => a - b);
  const n = sorted.length;
  
  // Helper to compute percentile using linear interpolation
  const percentile = (arr: number[], p: number): number => {
    const k = (p / 100) * (arr.length - 1);
    const f = Math.floor(k);
    const c = Math.ceil(k);
    if (f === c) return arr[Math.round(k)];
    const d = arr[c] - arr[f];
    return arr[f] + d * (k - f);
  };
  
  return {
    p50: percentile(sorted, 50),
    p95: percentile(sorted, 95),
    p99: percentile(sorted, 99),
  };
}

/**
 * Interface for a persistence store for probe samples and incidents.
 * Implementations can use SQLite, Postgres, or any time-series database.
 */
export interface PersistenceStore {
  /** Save a probe sample. */
  saveProbeSample(sample: PersistedProbeSample): Promise<void>;
  
  /** Get the last N probe samples for a service. */
  getProbeSamples(serviceId: string, limit: number): Promise<PersistedProbeSample[]>;
  
  /** Get rolling latency percentiles for a service. */
  getLatencyPercentiles(serviceId: string, windowDays: number): Promise<LatencyPercentiles>;
  
  /** Save an incident record. */
  saveIncidentRecord(incident: IncidentRecord): Promise<void>;
  
  /** Get the last N incident records. */
  getIncidentRecords(limit: number): Promise<IncidentRecord[]>;
  
  /** Update an incident record (PATCH). */
  updateIncidentRecord(incidentId: string, updates: Partial<IncidentRecord>): Promise<void>;
}

/** A persisted probe sample stored in the database. */
export interface PersistedProbeSample {
  id: string;
  service_id: string;
  status: ServiceStatus;
  latency_ms: number | null;
  http_status: number | null;
  checked_at: string;
}

/** Default in-memory implementation (for prototype/demo purposes). */
class InMemoryStore implements PersistenceStore {
  private samples: Map<string, PersistedProbeSample[]> = new Map();
  private incidents: IncidentRecord[] = [];
  
  async saveProbeSample(sample: PersistedProbeSample): Promise<void> {
    if (!this.samples.has(sample.service_id)) {
      this.samples.set(sample.service_id, []);
    }
    const serviceSamples = this.samples.get(sample.service_id)!;
    // Keep only last 259200 samples (90 days of minute-level samples)
    serviceSamples.push(sample);
    if (serviceSamples.length > 259200) {
      serviceSamples.shift();
    }
  }
  
  async getProbeSamples(serviceId: string, limit: number): Promise<PersistedProbeSample[]> {
    const serviceSamples = this.samples.get(serviceId) ?? [];
    return serviceSamples.slice(-limit);
  }
  
  async getLatencyPercentiles(serviceId: string, windowDays: number): Promise<LatencyPercentiles> {
    const serviceSamples = this.samples.get(serviceId) ?? [];
    // Get samples from the last windowDays * 1440 (minute-level) or 24 (hour-level)
    const minuteSamples = serviceSamples
      .filter((s) => new Date().getTime() - new Date(s.checked_at).getTime() < windowDays * 24 * 60 * 60 * 1000)
      .map((s) => s.latency_ms)
      .filter((s): s is number => s !== null);
    
    return computeLatencyPercentiles(minuteSamples);
  }
  
  async saveIncidentRecord(incident: IncidentRecord): Promise<void> {
    this.incidents.push(incident);
    // Keep only last 100 incidents
    if (this.incidents.length > 100) {
      this.incidents = this.incidents.slice(-100);
    }
  }
  
  async getIncidentRecords(limit: number): Promise<IncidentRecord[]> {
    return this.incidents.slice(-limit);
  }
  
  async updateIncidentRecord(incidentId: string, updates: Partial<IncidentRecord>): Promise<void> {
    const idx = this.incidents.findIndex((i) => i.id === incidentId);
    if (idx >= 0) {
      this.incidents[idx] = { ...this.incidents[idx], ...updates } as IncidentRecord;
    }
  }
}

export const persistenceStore = new InMemoryStore();
