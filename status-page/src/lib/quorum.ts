/**
 * Tessera Status Page — multi-region probe quorum (#92)
 *
 * A single probe location cannot tell a real outage apart from a blip in its
 * own ISP or egress. Synthetic monitors run in several regions and push their
 * results here; a service is only reported as `outage` (and subscribers only
 * alerted) when at least `quorum` regions report it down in each of
 * `confirmWindows` consecutive probe windows. Anything less is shown as
 * `degraded`.
 *
 * Everything in this module except the in-memory store is pure, so the
 * evaluation can be unit-tested with synthetic telemetry.
 */

import type { ServiceStatus } from "./monitor";

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/** One probe result for one service, as reported by one region. */
export interface RegionProbeResult {
  region: string;
  service_id: string;
  status: ServiceStatus;
  latency_ms: number | null;
  /** ISO 8601 time the probe ran in the region. */
  checked_at: string;
  /** Latest ledger seen by the region (Soroban RPC only). */
  ledger_sequence?: number | null;
  error?: string;
}

export interface QuorumConfig {
  /** Regions expected to report. Missing regions are shown as `unknown`. */
  regions: string[];
  /** Regions that must agree on `outage` within one window. */
  quorum: number;
  /** Consecutive outage windows needed before the outage is confirmed. */
  confirmWindows: number;
  /** Length of one probe window in milliseconds. */
  windowMs: number;
  /** Reports older than this are ignored for the current view. */
  staleAfterMs: number;
  /** Ledgers a region may trail the cross-region median before it counts as degraded. */
  maxLedgerLag: number;
}

/** Latest state of one region for one service. */
export interface RegionView {
  region: string;
  status: ServiceStatus;
  latency_ms: number | null;
  checked_at: string | null;
  ledger_sequence: number | null;
  /** True when the region has not reported within `staleAfterMs`. */
  stale: boolean;
  error?: string;
}

export interface QuorumServiceResult {
  service_id: string;
  /** Status after applying the quorum rule. */
  status: ServiceStatus;
  /** True once `quorum` regions reported outage for `confirmWindows` windows in a row. */
  confirmed_outage: boolean;
  /** Regions currently reporting `outage`. */
  outage_regions: string[];
  /** Regions with a fresh report. */
  reporting_regions: number;
  /** Consecutive windows (ending with the latest one) that met the quorum. */
  consecutive_outage_windows: number;
  /** Median latency across fresh, reachable regions. */
  latency_ms: number | null;
  /** Median ledger sequence across regions, when regions report one. */
  ledger_consensus: number | null;
  regions: RegionView[];
}

export type QuorumTransition = "outage_confirmed" | "outage_cleared";

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

export const DEFAULT_PROBE_REGIONS = ["us-east", "eu-west", "ap-southeast"];

const positiveInt = (raw: string | undefined, fallback: number): number => {
  const n = raw === undefined ? NaN : Number.parseInt(raw, 10);
  return Number.isFinite(n) && n > 0 ? n : fallback;
};

/** Reads the quorum settings from the environment, with safe defaults. */
export function loadQuorumConfig(env: Record<string, string | undefined> = process.env): QuorumConfig {
  const regions = (env.STATUS_PROBE_REGIONS ?? "")
    .split(",")
    .map((r) => r.trim())
    .filter(Boolean);
  const effectiveRegions = regions.length > 0 ? regions : DEFAULT_PROBE_REGIONS;
  // Synthetic monitors probe every 5 minutes by default.
  const windowMs = positiveInt(env.STATUS_PROBE_WINDOW_MS, 300_000);
  // A quorum of 1 would bring back single-location false positives.
  const quorum = Math.min(
    Math.max(2, positiveInt(env.STATUS_PROBE_QUORUM, 2)),
    Math.max(2, effectiveRegions.length),
  );
  return {
    regions: effectiveRegions,
    quorum,
    confirmWindows: positiveInt(env.STATUS_PROBE_CONFIRM_WINDOWS, 2),
    windowMs,
    staleAfterMs: positiveInt(env.STATUS_PROBE_STALE_MS, windowMs * 2),
    maxLedgerLag: positiveInt(env.STATUS_PROBE_MAX_LEDGER_LAG, 10),
  };
}

// ---------------------------------------------------------------------------
// Evaluation
// ---------------------------------------------------------------------------

const windowOf = (iso: string, windowMs: number): number =>
  Math.floor(Date.parse(iso) / windowMs);

const median = (values: number[]): number | null => {
  if (values.length === 0) return null;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 1 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
};

/** Latest report per region from `reports` (which may be in any order). */
function latestByRegion(reports: RegionProbeResult[]): Map<string, RegionProbeResult> {
  const latest = new Map<string, RegionProbeResult>();
  for (const r of reports) {
    const prev = latest.get(r.region);
    if (!prev || Date.parse(r.checked_at) >= Date.parse(prev.checked_at)) {
      latest.set(r.region, r);
    }
  }
  return latest;
}

/**
 * Evaluates the quorum rule for one service.
 *
 * `history` holds recent reports from every region for this service. A
 * window counts towards an outage when, taking each region's latest report
 * inside that window, at least `quorum` regions say `outage`. A region that
 * did not report in a window does not count towards the outage, so missing
 * data can never cause a false alarm.
 */
export function evaluateQuorum(
  serviceId: string,
  history: RegionProbeResult[],
  config: QuorumConfig,
  now: number = Date.now(),
): QuorumServiceResult {
  const reports = history.filter(
    (r) => r.service_id === serviceId && Number.isFinite(Date.parse(r.checked_at)),
  );

  // --- current per-region view -------------------------------------------
  const fresh = Array.from(latestByRegion(reports).values()).filter(
    (r) => now - Date.parse(r.checked_at) <= config.staleAfterMs,
  );

  const ledgers = fresh
    .map((r) => r.ledger_sequence)
    .filter((s): s is number => typeof s === "number" && Number.isFinite(s));
  const ledgerConsensus = ledgers.length >= 2 ? median(ledgers) : null;

  const views = new Map<string, RegionView>();
  for (const r of fresh) {
    let status = r.status;
    let error = r.error;
    const seq = typeof r.ledger_sequence === "number" ? r.ledger_sequence : null;
    // A region that is reachable but behind the others is serving stale chain
    // data: show it as degraded rather than operational.
    if (
      status === "operational" &&
      ledgerConsensus !== null &&
      seq !== null &&
      ledgerConsensus - seq > config.maxLedgerLag
    ) {
      status = "degraded";
      error = `Ledger ${seq} is ${Math.round(ledgerConsensus - seq)} behind the cross-region consensus`;
    }
    views.set(r.region, {
      region: r.region,
      status,
      latency_ms: r.latency_ms,
      checked_at: r.checked_at,
      ledger_sequence: seq,
      stale: false,
      ...(error ? { error } : {}),
    });
  }
  const regionNames = Array.from(new Set(config.regions.concat(Array.from(views.keys()))));
  const regionViews: RegionView[] = regionNames.map(
    (region) =>
      views.get(region) ?? {
        region,
        status: "unknown",
        latency_ms: null,
        checked_at: null,
        ledger_sequence: null,
        stale: true,
      },
  );

  // --- window quorum -----------------------------------------------------
  const byWindow = new Map<number, RegionProbeResult[]>();
  for (const r of reports) {
    const w = windowOf(r.checked_at, config.windowMs);
    const bucket = byWindow.get(w);
    if (bucket) bucket.push(r);
    else byWindow.set(w, [r]);
  }
  const outageCount = (w: number): number =>
    Array.from(latestByRegion(byWindow.get(w) ?? []).values()).filter((r) => r.status === "outage").length;

  const currentWindow = Math.floor(now / config.windowMs);
  const windows = Array.from(byWindow.keys()).filter((w) => w <= currentWindow);
  const latestWindow = windows.length > 0 ? Math.max(...windows) : null;

  let streak = 0;
  // Only a recent window can confirm an outage; old telemetry is ignored.
  if (latestWindow !== null && currentWindow - latestWindow <= 1) {
    for (let w = latestWindow; outageCount(w) >= config.quorum; w--) {
      streak++;
    }
  }
  const confirmed = streak >= config.confirmWindows;

  // --- overall service status --------------------------------------------
  const freshViews = regionViews.filter((v) => !v.stale);
  const outageRegions = freshViews.filter((v) => v.status === "outage").map((v) => v.region);

  let status: ServiceStatus;
  if (confirmed) {
    status = "outage";
  } else if (freshViews.length === 0) {
    status = "unknown";
  } else if (freshViews.every((v) => v.status === "maintenance")) {
    status = "maintenance";
  } else if (freshViews.some((v) => v.status !== "operational")) {
    // Includes a single region in outage, or a quorum that has not yet held
    // for enough windows.
    status = "degraded";
  } else {
    status = "operational";
  }

  const latencies = freshViews
    .filter((v) => v.status !== "outage")
    .map((v) => v.latency_ms)
    .filter((l): l is number => typeof l === "number");

  return {
    service_id: serviceId,
    status,
    confirmed_outage: confirmed,
    outage_regions: outageRegions,
    reporting_regions: freshViews.length,
    consecutive_outage_windows: streak,
    latency_ms: median(latencies),
    ledger_consensus: ledgerConsensus,
    regions: regionViews,
  };
}

// ---------------------------------------------------------------------------
// Alert gate
// ---------------------------------------------------------------------------

/**
 * Remembers which services have a confirmed outage so that each transition
 * is reported once, however many requests evaluate the same telemetry.
 */
export class QuorumAlertGate {
  private readonly confirmed = new Map<string, boolean>();

  observe(result: QuorumServiceResult): QuorumTransition | null {
    const was = this.confirmed.get(result.service_id) ?? false;
    const is = result.confirmed_outage;
    this.confirmed.set(result.service_id, is);
    if (is && !was) return "outage_confirmed";
    if (!is && was) return "outage_cleared";
    return null;
  }
}

// ---------------------------------------------------------------------------
// In-memory telemetry store
// ---------------------------------------------------------------------------

/** Bounded per-(service, region) history of pushed probe reports. */
export class RegionalTelemetryStore {
  private readonly reports = new Map<string, RegionProbeResult[]>();

  constructor(private readonly maxPerRegion = 32) {}

  record(report: RegionProbeResult): void {
    const key = `${report.service_id}\u0000${report.region}`;
    const list = this.reports.get(key) ?? [];
    list.push(report);
    list.sort((a, b) => Date.parse(a.checked_at) - Date.parse(b.checked_at));
    if (list.length > this.maxPerRegion) list.splice(0, list.length - this.maxPerRegion);
    this.reports.set(key, list);
  }

  history(serviceId: string): RegionProbeResult[] {
    const out: RegionProbeResult[] = [];
    this.reports.forEach((list, key) => {
      if (key.startsWith(`${serviceId}\u0000`)) out.push(...list);
    });
    return out;
  }

  hasData(serviceId: string): boolean {
    return this.history(serviceId).length > 0;
  }

  clear(): void {
    this.reports.clear();
  }
}

export const regionalTelemetry = new RegionalTelemetryStore();
export const quorumAlertGate = new QuorumAlertGate();
