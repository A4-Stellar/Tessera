/**
 * POST /api/probes
 *
 * Ingests one regional probe report from a synthetic monitor (#92). The
 * body format is documented on `parseProbeReport` in `@/lib/quorum`.
 *
 * Requires `Authorization: Bearer $PROBE_INGEST_TOKEN`. The endpoint is
 * disabled (503) when `PROBE_INGEST_TOKEN` is not set.
 */

import { timingSafeEqual } from "node:crypto";
import { NextResponse } from "next/server";
import { MONITORED_SERVICES } from "@/lib/monitor";
import { parseProbeReport } from "@/lib/quorum";
import { quorumSettings, recordProbes } from "@/lib/probe-store";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const MAX_BODY_BYTES = 16 * 1024;

function authorized(header: string | null, token: string): boolean {
  const expected = Buffer.from(`Bearer ${token}`);
  const actual = Buffer.from(header ?? "");
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

export async function POST(request: Request): Promise<NextResponse> {
  const token = process.env.PROBE_INGEST_TOKEN;
  if (!token) {
    return NextResponse.json({ error: "probe ingest is not configured" }, { status: 503 });
  }
  if (!authorized(request.headers.get("authorization"), token)) {
    return NextResponse.json({ error: "unauthorized" }, { status: 401 });
  }

  const text = await request.text();
  if (text.length > MAX_BODY_BYTES) {
    return NextResponse.json({ error: "body too large" }, { status: 413 });
  }
  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch {
    return NextResponse.json({ error: "body must be JSON" }, { status: 400 });
  }

  const parsed = parseProbeReport(
    body,
    quorumSettings().regions,
    MONITORED_SERVICES.map((s) => s.id)
  );
  if ("error" in parsed) {
    return NextResponse.json({ error: parsed.error }, { status: 400 });
  }
  recordProbes(parsed.probes);
  return NextResponse.json({ accepted: parsed.probes.length }, { status: 202 });
}
