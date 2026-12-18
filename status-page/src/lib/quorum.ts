/**
 * Multi-region probe quorum (#92).
 *
 * A single probe location cannot tell a real outage from a blip in its own
 * ISP or egress path. Synthetic monitors in several regions (see
 * `scripts/synthetic-monitor`) report what they see, and this module only
 * declares a service down when a quorum of regions agree for several
 * consecutive probe windows:
 *
 * - at least `quorum` regions (default 2 of 3) report `outage` in a window,
 * - in `confirmWindows` consecutive windows (default 2).
 *
 * Until then a failing region only makes the service `degraded`, and no
 * subscriber notification is sent. Recovery is symmetric: a confirmed
 * outage is cleared after `confirmWindows` consecutive windows without a
 * quorum, so a flapping region cannot toggle the banner either.
 *
 * Soroban RPC also gets a consensus check: a region whose latest ledger
 * lags the most advanced region by more than `ledgerLagTolerance` is serving
 * stale data, so its vote is downgraded from `operational` to `degraded`.
 *
 * Pure and deterministic (no clock, network or env access) so it can be
 * unit tested with `node --test`.
 */

import type { OverallStatus, ServiceStatus } from "./monitor";
import { computeOverallStatus } from "./status.ts";

export const DEFAULT_REGIONS = ["us-east", "eu-west", "ap-southeast"] as const;

/** The service id the ledger consensus check applies to. */
export const SOROBAN_SERVICE_ID = "soroban-rpc";

/** One region's view of one service in one probe run. */
export interface RegionProbe {
  region: string;
  service_id: string;
  status: ServiceStatus;
  latency_ms: number | null;
  /** ISO 8601 time the region ran the probe. */
  checked_at: string;
  /** Latest ledger the region's Soroban RPC returned, for consensus checks. */
  ledger_sequence?: number;
  error?: string;
}

export interface QuorumConfig {
  /** Regions whose votes count. Probes from other regions are ignored. */
  regions: readonly string[];
  /** Regions that must report `outage` in one window. */
  quorum: number;
  /** Consecutive quorum windows before an outage is confirmed (and cleared). */
  confirmWindows: number;
  /** Probes older than this are not counted. */
  staleAfterMs: number;
  /** Ledgers a region may lag the most advanced region by. */
  ledgerLagTolerance: number;
}

export const DEFAULT_QUORUM_CONFIG: QuorumConfig = {
  regions: DEFAULT_REGIONS,
  quorum: 2,
  confirmWindows: 2,
  staleAfterMs: 15 * 60_000,
  ledgerLagTolerance: 10,
};

export interface RegionVote extends RegionProbe {
  /** The status that counted, after the ledger consensus check. */
  effective_status: ServiceStatus;
  /** Ledgers behind the most advanced region, for Soroban RPC. */
  ledger_lag?: number;
}

export interface ServiceVerdict {
  service_id: string;
  /** Confirmed status shown on the page. */
  status: ServiceStatus;
  /** Regions with a fresh probe in this window. */
  regions_reporting: number;
  /** Regions that voted `outage` in this window. */
  outage_votes: number;
  quorum_met: boolean;
  /** Consecutive windows that met (or, while in outage, missed) quorum. */
  streak: number;
  /** Median latency across reporting regions. */
  median_latency_ms: number | null;
  regions: RegionVote[];
}

export interface StatusTransition {
  service_id: string;
  from: ServiceStatus;
  to: ServiceStatus;
  window_id: number;
  /** True only when a confirmed outage starts or ends. */
  notify: boolean;
}

export interface QuorumEvaluation {
  window_id: number;
  overall: OverallStatus;
  services: ServiceVerdict[];
  transitions: StatusTransition[];
}

interface ServiceState {
  /** Confirmed status before the current window. */
  confirmed: ServiceStatus;
  /** Streak of quorum windows (or non-quorum windows while in outage) before the current window. */
  streak: number;
  /** The window last evaluated, and the state it produced. */
  windowId: number | null;
  result: { confirmed: ServiceStatus; streak: number } | null;
}

/** The probe window a timestamp falls in. */
export function windowIdFor(timeMs: number, windowMs: number): number {
  return Math.floor(timeMs / windowMs);
}

function median(values: number[]): number | null {
  if (values.length === 0) return null;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 ? sorted[mid] : Math.round((sorted[mid - 1] + sorted[mid]) / 2);
}

export class QuorumEvaluator {
  private readonly config: QuorumConfig;
  private readonly state = new Map<string, ServiceState>();

  constructor(config: Partial<QuorumConfig> = {}) {
    this.config = { ...DEFAULT_QUORUM_CONFIG, ...config };
    if (this.config.quorum < 1 || this.config.quorum > this.config.regions.length) {
      throw new Error(
        `quorum must be between 1 and the number of regions (${this.config.regions.length})`
      );
    }
    if (this.config.confirmWindows < 1) {
      throw new Error("confirmWindows must be at least 1");
    }
  }

  /**
   * Evaluate one probe window.
   *
   * Calling this again with the same `windowId` (e.g. on every page load)
   * re-evaluates that window with the latest probes without counting it
   * twice. Windows must be evaluated in increasing order.
   */
  evaluate(
    windowId: number,
    probes: RegionProbe[],
    serviceIds: string[],
    nowMs: number
  ): QuorumEvaluation {
    const services: ServiceVerdict[] = [];
    const transitions: StatusTransition[] = [];

    for (const serviceId of serviceIds) {
      const votes = this.votesFor(serviceId, probes, nowMs);
      const state = this.stateFor(serviceId, windowId);
      const outageVotes = votes.filter((v) => v.effective_status === "outage").length;
      const quorumMet = outageVotes >= this.config.quorum;

      let confirmed = state.confirmed;
      let streak: number;
      if (state.confirmed === "outage") {
        // Clear only after confirmWindows consecutive windows without quorum.
        streak = quorumMet ? 0 : state.streak + 1;
        if (streak >= this.config.confirmWindows) {
          confirmed = this.provisional(votes);
          streak = 0;
        }
      } else {
        streak = quorumMet ? state.streak + 1 : 0;
        if (streak >= this.config.confirmWindows) {
          confirmed = "outage";
          // From here the streak counts windows without quorum.
          streak = 0;
        } else {
          confirmed = this.provisional(votes);
        }
      }

      // What this window last reported, so re-evaluating it does not repeat a transition.
      const shown =
        state.windowId === windowId && state.result ? state.result.confirmed : state.confirmed;
      state.windowId = windowId;
      state.result = { confirmed, streak };

      if (confirmed !== shown) {
        transitions.push({
          service_id: serviceId,
          from: shown,
          to: confirmed,
          window_id: windowId,
          notify: confirmed === "outage" || shown === "outage",
        });
      }

      services.push({
        service_id: serviceId,
        status: confirmed,
        regions_reporting: votes.length,
        outage_votes: outageVotes,
        quorum_met: quorumMet,
        streak,
        median_latency_ms: median(
          votes.map((v) => v.latency_ms).filter((ms): ms is number => ms !== null)
        ),
        regions: votes,
      });
    }

    return {
      window_id: windowId,
      overall: computeOverallStatus(services),
      services,
      transitions,
    };
  }

  /**
   * Status for a window that does not confirm an outage: one failing
   * region is `degraded`, never `outage`.
   */
  private provisional(votes: RegionVote[]): ServiceStatus {
    if (votes.length === 0) return "unknown";
    const count = (status: ServiceStatus) =>
      votes.filter((v) => v.effective_status === status).length;
    if (count("maintenance") >= this.config.quorum) return "maintenance";
    if (count("outage") > 0 || count("degraded") > 0) return "degraded";
    if (count("operational") === 0) return "unknown";
    return "operational";
  }

  /** The latest fresh probe from each configured region, with consensus applied. */
  private votesFor(serviceId: string, probes: RegionProbe[], nowMs: number): RegionVote[] {
    const latest = new Map<string, RegionProbe>();
    for (const probe of probes) {
      if (probe.service_id !== serviceId || !this.config.regions.includes(probe.region)) continue;
      const at = Date.parse(probe.checked_at);
      if (!Number.isFinite(at) || nowMs - at > this.config.staleAfterMs) continue;
      const current = latest.get(probe.region);
      if (!current || Date.parse(current.checked_at) < at) latest.set(probe.region, probe);
    }

    const votes: RegionVote[] = this.config.regions
      .filter((region) => latest.has(region))
      .map((region) => {
        const probe = latest.get(region)!;
        return { ...probe, effective_status: probe.status };
      });

    if (serviceId === SOROBAN_SERVICE_ID) {
      const sequences = votes
        .map((v) => v.ledger_sequence)
        .filter((s): s is number => typeof s === "number");
      if (sequences.length > 1) {
        const head = Math.max(...sequences);
        for (const vote of votes) {
          if (typeof vote.ledger_sequence !== "number") continue;
          vote.ledger_lag = head - vote.ledger_sequence;
          if (vote.ledger_lag > this.config.ledgerLagTolerance && vote.status === "operational") {
            vote.effective_status = "degraded";
          }
        }
      }
    }
    return votes;
  }

  private stateFor(serviceId: string, windowId: number): ServiceState {
    let state = this.state.get(serviceId);
    if (!state) {
      state = { confirmed: "unknown", streak: 0, windowId: null, result: null };
      this.state.set(serviceId, state);
    }
    if (state.windowId !== null && windowId < state.windowId) {
      throw new Error(`window ${windowId} is older than the last evaluated window ${state.windowId}`);
    }
    if (state.windowId !== null && windowId > state.windowId && state.result) {
      // A new window: the previous window's result becomes the baseline.
      state.confirmed = state.result.confirmed;
      state.streak = state.result.streak;
    }
    // Same window: keep the baseline from before it, so it counts once.
    return state;
  }
}

const STATUSES: readonly ServiceStatus[] = ["operational", "degraded", "outage", "maintenance", "unknown"];

/**
 * Validates a regional probe report posted by a synthetic monitor:
 *
 * ```json
 * { "region": "eu-west", "checked_at": "2026-12-18T12:00:00Z",
 *   "results": [{ "service_id": "soroban-rpc", "status": "operational",
 *                 "latency_ms": 142, "ledger_sequence": 6321027 }] }
 * ```
 *
 * Returns the probes, or an error message for a 400 response.
 */
export function parseProbeReport(
  body: unknown,
  regions: readonly string[],
  serviceIds: readonly string[]
): { probes: RegionProbe[] } | { error: string } {
  if (typeof body !== "object" || body === null) return { error: "body must be a JSON object" };
  const report = body as Record<string, unknown>;
  const region = report.region;
  if (typeof region !== "string" || !regions.includes(region)) {
    return { error: `region must be one of: ${regions.join(", ")}` };
  }
  const checkedAt = report.checked_at;
  if (typeof checkedAt !== "string" || !Number.isFinite(Date.parse(checkedAt))) {
    return { error: "checked_at must be an ISO 8601 timestamp" };
  }
  if (!Array.isArray(report.results) || report.results.length === 0 || report.results.length > 50) {
    return { error: "results must be a non-empty array of at most 50 entries" };
  }

  const probes: RegionProbe[] = [];
  for (let i = 0; i < report.results.length; i++) {
    const raw: unknown = report.results[i];
    if (typeof raw !== "object" || raw === null) return { error: `results[${i}] must be an object` };
    const r = raw as Record<string, unknown>;
    if (typeof r.service_id !== "string" || !serviceIds.includes(r.service_id)) {
      return { error: `results[${i}].service_id must be one of: ${serviceIds.join(", ")}` };
    }
    if (typeof r.status !== "string" || !STATUSES.includes(r.status as ServiceStatus)) {
      return { error: `results[${i}].status must be one of: ${STATUSES.join(", ")}` };
    }
    const latency = r.latency_ms ?? null;
    if (latency !== null && (typeof latency !== "number" || !Number.isFinite(latency) || latency < 0)) {
      return { error: `results[${i}].latency_ms must be a non-negative number or null` };
    }
    const ledger = r.ledger_sequence;
    if (ledger !== undefined && (typeof ledger !== "number" || !Number.isSafeInteger(ledger) || ledger < 0)) {
      return { error: `results[${i}].ledger_sequence must be a non-negative integer` };
    }
    probes.push({
      region,
      service_id: r.service_id,
      status: r.status as ServiceStatus,
      latency_ms: latency,
      checked_at: new Date(checkedAt).toISOString(),
      ...(ledger !== undefined ? { ledger_sequence: ledger } : {}),
      ...(typeof r.error === "string" ? { error: r.error.slice(0, 300) } : {}),
    });
  }
  return { probes };
}
