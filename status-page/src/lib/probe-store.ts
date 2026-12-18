/**
 * Server-side store of regional probe reports and the quorum evaluator (#92).
 *
 * Synthetic monitors in each region POST to `/api/probes`; `/api/status`
 * evaluates the latest report from each region once per probe window.
 *
 * State lives in this server process (kept on `globalThis` so dev hot
 * reloads do not reset it). Run one status-page instance, or put a shared
 * store behind these functions, when deploying more than one.
 */

import { DEFAULT_REGIONS, QuorumEvaluator, windowIdFor, type QuorumEvaluation, type RegionProbe } from "./quorum";

function intEnv(name: string, fallback: number, min: number): number {
  const value = Number.parseInt(process.env[name] ?? "", 10);
  return Number.isFinite(value) && value >= min ? value : fallback;
}

export function quorumSettings() {
  const regions = (process.env.STATUS_REGIONS ?? DEFAULT_REGIONS.join(","))
    .split(",")
    .map((r) => r.trim())
    .filter(Boolean);
  return {
    regions,
    quorum: Math.min(intEnv("STATUS_QUORUM", 2, 1), regions.length),
    confirmWindows: intEnv("STATUS_CONFIRM_WINDOWS", 2, 1),
    /** Matches the synthetic monitor's CHECK_INTERVAL_SECONDS default. */
    windowMs: intEnv("PROBE_WINDOW_SECONDS", 300, 10) * 1000,
    staleAfterMs: intEnv("PROBE_STALE_SECONDS", 900, 10) * 1000,
    ledgerLagTolerance: intEnv("SOROBAN_LEDGER_LAG_TOLERANCE", 10, 0),
  };
}

interface Store {
  /** Latest probe per `${region}/${service_id}`. */
  probes: Map<string, RegionProbe>;
  evaluator: QuorumEvaluator | null;
}

const holder = globalThis as typeof globalThis & { __tesseraProbeStore?: Store };

function store(): Store {
  holder.__tesseraProbeStore ??= { probes: new Map(), evaluator: null };
  return holder.__tesseraProbeStore;
}

export function recordProbes(probes: RegionProbe[]): void {
  const { probes: latest } = store();
  for (const probe of probes) {
    const key = `${probe.region}/${probe.service_id}`;
    const current = latest.get(key);
    if (!current || Date.parse(current.checked_at) <= Date.parse(probe.checked_at)) {
      latest.set(key, probe);
    }
  }
}

/**
 * Evaluates the current window, or returns null when no region has
 * reported yet (the page then falls back to its own local probe).
 */
export function evaluateRegional(serviceIds: string[], nowMs = Date.now()): QuorumEvaluation | null {
  const s = store();
  if (s.probes.size === 0) return null;
  const settings = quorumSettings();
  s.evaluator ??= new QuorumEvaluator(settings);
  return s.evaluator.evaluate(
    windowIdFor(nowMs, settings.windowMs),
    Array.from(s.probes.values()),
    serviceIds,
    nowMs
  );
}
