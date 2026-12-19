/**
 * POST /api/probes
 *
 * Receives probe results from the synthetic monitors running in each region
 * (#92). Requires `Authorization: Bearer $STATUS_PROBE_INGEST_TOKEN`; when the
 * token is not configured, ingestion is disabled and the endpoint returns 503.
 *
 * Every accepted report is stored, the quorum is re-evaluated for the affected
 * services, and subscribers are notified only when an outage is confirmed or
 * cleared.
 */

import { NextResponse } from "next/server";
import { MONITORED_SERVICES } from "@/lib/monitor";
import { loadQuorumConfig, regionalTelemetry } from "@/lib/quorum";
import { isAuthorizedIngest, parseProbeReport } from "@/lib/probe-ingest";
import { evaluateRegionalServices } from "@/lib/regional-status";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const NO_STORE = { "Cache-Control": "no-store" };

export async function POST(request: Request): Promise<NextResponse> {
  const token = process.env.STATUS_PROBE_INGEST_TOKEN;
  if (!token) {
    return NextResponse.json(
      { error: "Probe ingestion is disabled (STATUS_PROBE_INGEST_TOKEN is not set)" },
      { status: 503, headers: NO_STORE },
    );
  }
  if (!isAuthorizedIngest(request.headers.get("authorization"), token)) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401, headers: NO_STORE });
  }

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return NextResponse.json({ error: "Body must be valid JSON" }, { status: 400, headers: NO_STORE });
  }

  const config = loadQuorumConfig();
  const serviceIds = MONITORED_SERVICES.map((s) => s.id);
  const parsed = parseProbeReport(body, config, serviceIds);
  if (!parsed.ok) {
    return NextResponse.json({ error: parsed.error }, { status: 400, headers: NO_STORE });
  }

  for (const report of parsed.reports) regionalTelemetry.record(report);

  const affected = Array.from(new Set(parsed.reports.map((r) => r.service_id)));
  const results = await evaluateRegionalServices(affected, { config });

  return NextResponse.json(
    {
      accepted: parsed.reports.length,
      services: Array.from(results.values()).map((r) => ({
        service_id: r.service_id,
        status: r.status,
        confirmed_outage: r.confirmed_outage,
        outage_regions: r.outage_regions,
      })),
    },
    { status: 202, headers: NO_STORE },
  );
}
