/**
 * Validation for region probe reports pushed to `POST /api/probes` (#92).
 */

import { createHash, timingSafeEqual } from "node:crypto";
import type { ServiceStatus } from "./monitor";
import type { QuorumConfig, RegionProbeResult } from "./quorum";

const STATUSES: readonly ServiceStatus[] = [
  "operational",
  "degraded",
  "outage",
  "maintenance",
  "unknown",
];

/** Reports dated further ahead than this are rejected (clock skew guard). */
const MAX_FUTURE_SKEW_MS = 60_000;
const MAX_REPORTS_PER_REQUEST = 50;

export type IngestParseResult =
  | { ok: true; reports: RegionProbeResult[] }
  | { ok: false; error: string };

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

/**
 * Checks a request body of the form
 * `{ region, reports: [{ service_id, status, latency_ms, checked_at, ledger_sequence?, error? }] }`.
 * Only configured regions and monitored services are accepted.
 */
export function parseProbeReport(
  body: unknown,
  config: QuorumConfig,
  serviceIds: readonly string[],
  now: number = Date.now(),
): IngestParseResult {
  if (!isRecord(body)) return { ok: false, error: "Body must be a JSON object" };
  const { region, reports } = body;
  if (typeof region !== "string" || !config.regions.includes(region)) {
    return { ok: false, error: `region must be one of: ${config.regions.join(", ")}` };
  }
  if (!Array.isArray(reports) || reports.length === 0) {
    return { ok: false, error: "reports must be a non-empty array" };
  }
  if (reports.length > MAX_REPORTS_PER_REQUEST) {
    return { ok: false, error: `At most ${MAX_REPORTS_PER_REQUEST} reports per request` };
  }

  const parsed: RegionProbeResult[] = [];
  for (let i = 0; i < reports.length; i++) {
    const raw: unknown = reports[i];
    if (!isRecord(raw)) return { ok: false, error: `reports[${i}] must be an object` };
    const { service_id, status, latency_ms, checked_at, ledger_sequence, error } = raw;
    if (typeof service_id !== "string" || !serviceIds.includes(service_id)) {
      return { ok: false, error: `reports[${i}].service_id is not a monitored service` };
    }
    if (typeof status !== "string" || !STATUSES.includes(status as ServiceStatus)) {
      return { ok: false, error: `reports[${i}].status is invalid` };
    }
    if (
      latency_ms !== null &&
      (typeof latency_ms !== "number" || !Number.isFinite(latency_ms) || latency_ms < 0)
    ) {
      return { ok: false, error: `reports[${i}].latency_ms must be a non-negative number or null` };
    }
    const ts = typeof checked_at === "string" ? Date.parse(checked_at) : NaN;
    if (!Number.isFinite(ts) || ts - now > MAX_FUTURE_SKEW_MS) {
      return { ok: false, error: `reports[${i}].checked_at must be a past ISO 8601 time` };
    }
    if (
      ledger_sequence !== undefined &&
      ledger_sequence !== null &&
      (typeof ledger_sequence !== "number" || !Number.isInteger(ledger_sequence) || ledger_sequence < 0)
    ) {
      return { ok: false, error: `reports[${i}].ledger_sequence must be a non-negative integer` };
    }
    parsed.push({
      region,
      service_id,
      status: status as ServiceStatus,
      latency_ms: latency_ms as number | null,
      checked_at: new Date(ts).toISOString(),
      ...(typeof ledger_sequence === "number" ? { ledger_sequence } : {}),
      ...(typeof error === "string" && error ? { error: error.slice(0, 500) } : {}),
    });
  }
  return { ok: true, reports: parsed };
}

/**
 * Compares a `Bearer` header against the configured ingest token in constant
 * time. Returns false when no token is configured, so ingestion is off by
 * default.
 */
export function isAuthorizedIngest(header: string | null, token: string | undefined): boolean {
  if (!token) return false;
  const match = /^Bearer\s+(.+)$/i.exec(header ?? "");
  if (!match) return false;
  const digest = (v: string) => createHash("sha256").update(v).digest();
  return timingSafeEqual(digest(match[1].trim()), digest(token));
}
