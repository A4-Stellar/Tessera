/**
 * Glue between the quorum evaluator, the status API and notifications (#92).
 */

import type { ServiceResult, ServiceStatus } from "./monitor";
import {
  evaluateQuorum,
  loadQuorumConfig,
  quorumAlertGate,
  regionalTelemetry,
  type QuorumAlertGate,
  type QuorumConfig,
  type QuorumServiceResult,
  type QuorumTransition,
  type RegionalTelemetryStore,
  type RegionView,
} from "./quorum";
import { notifySubscribers, webhookSubscribersFromEnv, type WebhookPayload } from "./notifications";

/** How a service's status was decided, returned with every service result. */
export interface QuorumSummary {
  /** `regional` when region telemetry is available, else `local` (single probe). */
  mode: "regional" | "local";
  required_regions: number;
  required_windows: number;
  reporting_regions: number;
  outage_regions: string[];
  consecutive_outage_windows: number;
  confirmed_outage: boolean;
  ledger_consensus: number | null;
}

export type RegionalServiceResult = ServiceResult & {
  regions?: RegionView[];
  quorum: QuorumSummary;
};

/**
 * Combines the status page's own probe with the regional quorum result.
 *
 * With fresh region telemetry the quorum decides the status and latency. With
 * none, the local probe is used as before, but a local `outage` is shown as
 * `degraded`: one location on its own is exactly the signal the quorum rule
 * exists to distrust.
 */
export function applyQuorum(
  local: ServiceResult,
  quorum: QuorumServiceResult | null,
  config: QuorumConfig,
): RegionalServiceResult {
  if (!quorum || quorum.reporting_regions === 0) {
    const status: ServiceStatus = local.status === "outage" ? "degraded" : local.status;
    return {
      ...local,
      status,
      quorum: {
        mode: "local",
        required_regions: config.quorum,
        required_windows: config.confirmWindows,
        reporting_regions: 0,
        outage_regions: [],
        consecutive_outage_windows: 0,
        confirmed_outage: false,
        ledger_consensus: null,
      },
    };
  }

  const offline = quorum.regions.filter((r) => !r.stale && r.status === "outage");
  return {
    ...local,
    status: quorum.status,
    latency_ms: quorum.latency_ms ?? local.latency_ms,
    error:
      quorum.status === "operational"
        ? undefined
        : offline.length > 0
          ? `Unreachable from ${offline.map((r) => r.region).join(", ")}`
          : local.error,
    regions: quorum.regions,
    quorum: {
      mode: "regional",
      required_regions: config.quorum,
      required_windows: config.confirmWindows,
      reporting_regions: quorum.reporting_regions,
      outage_regions: quorum.outage_regions,
      consecutive_outage_windows: quorum.consecutive_outage_windows,
      confirmed_outage: quorum.confirmed_outage,
      ledger_consensus: quorum.ledger_consensus,
    },
  };
}

/** Builds the webhook body sent when a quorum transition happens. */
export function buildQuorumWebhookPayload(
  result: QuorumServiceResult,
  transition: QuorumTransition,
  now: Date = new Date(),
): WebhookPayload {
  return {
    event: "status_changed",
    service_ids: [result.service_id],
    timestamp: now.toISOString(),
    source: "tessera-status-page",
    quorum: {
      transition,
      status: result.status,
      outage_regions: result.outage_regions,
      consecutive_outage_windows: result.consecutive_outage_windows,
    },
  };
}

export interface EvaluateDeps {
  store?: RegionalTelemetryStore;
  gate?: QuorumAlertGate;
  config?: QuorumConfig;
  now?: number;
  notify?: (payload: WebhookPayload) => Promise<unknown>;
}

const defaultNotify = (payload: WebhookPayload): Promise<unknown> =>
  notifySubscribers(webhookSubscribersFromEnv(), payload);

/**
 * Evaluates every service that has region telemetry and sends a webhook for
 * each confirmed outage or recovery. Services without telemetry are left out.
 */
export async function evaluateRegionalServices(
  serviceIds: string[],
  deps: EvaluateDeps = {},
): Promise<Map<string, QuorumServiceResult>> {
  const store = deps.store ?? regionalTelemetry;
  const gate = deps.gate ?? quorumAlertGate;
  const config = deps.config ?? loadQuorumConfig();
  const now = deps.now ?? Date.now();
  const notify = deps.notify ?? defaultNotify;

  const results = new Map<string, QuorumServiceResult>();
  for (const id of serviceIds) {
    if (!store.hasData(id)) continue;
    const result = evaluateQuorum(id, store.history(id), config, now);
    results.set(id, result);
    const transition = gate.observe(result);
    if (transition) {
      try {
        await notify(buildQuorumWebhookPayload(result, transition, new Date(now)));
      } catch {
        // A failing subscriber must not break the status response.
      }
    }
  }
  return results;
}
