/**
 * GET /api/status
 *
 * Server-side route that returns a structured `StatusPayload` JSON
 * response. Called by the client page every 60 seconds.
 *
 * When synthetic monitors in several regions report to `/api/probes`, a
 * service's status comes from the multi-region quorum (#92): it is only
 * `outage` when at least `STATUS_QUORUM` regions agree for
 * `STATUS_CONFIRM_WINDOWS` consecutive probe windows, and only those
 * confirmed transitions are sent to `STATUS_WEBHOOK_URLS`. Without regional
 * reports the route falls back to probing from this server alone and sends
 * no notifications.
 *
 * Response is not cached by Next.js (`no-store`).
 */

import { NextResponse } from "next/server";
import {
  MONITORED_SERVICES,
  ServiceResult,
  StatusPayload,
  computeOverallStatus,
  probeEndpoint,
  generateUptimeHistory,
  IncidentRecord,
  IncidentStatus,
  IncidentSeverity,
  PersistenceStore,
  persistenceStore,
} from "@/lib/monitor";
import { evaluateRegional, quorumSettings } from "@/lib/probe-store";
import { notifyConfirmedTransitions } from "@/lib/notifications";

export const runtime = "nodejs";
// Never cache — always probe live
export const revalidate = 0;
export const dynamic = "force-dynamic";

type StatusResponse = StatusPayload & {
  probe_duration_ms: number;
  uptime: ReturnType<typeof generateUptimeHistory>[];
  quorum: { active: boolean; regions: string[]; quorum: number; confirm_windows: number };
};

function webhookSubscribers() {
  return (process.env.STATUS_WEBHOOK_URLS ?? "")
    .split(",")
    .map((url) => url.trim())
    .filter(Boolean)
    .map((url) => ({ url, events: ["status_changed" as const] }));
}

export async function GET(): Promise<NextResponse<StatusResponse>> {
  const probeStart = Date.now();

  // Probe all services concurrently from this server (fallback and HTTP detail).
  const local = await Promise.all(MONITORED_SERVICES.map(probeEndpoint));
  const regional = evaluateRegional(MONITORED_SERVICES.map((s) => s.id));

  const services: ServiceResult[] = local.map((result) => {
    const verdict = regional?.services.find((v) => v.service_id === result.id);
    if (!verdict || verdict.regions_reporting === 0) {
      return { ...result, source: "local" };
    }
    return {
      ...result,
      status: verdict.status,
      latency_ms: verdict.median_latency_ms,
      error: verdict.status === "operational" ? undefined : result.error,
      source: "quorum",
      regions: verdict.regions.map((v) => ({
        region: v.region,
        status: v.effective_status,
        latency_ms: v.latency_ms,
        checked_at: v.checked_at,
        ...(v.ledger_lag !== undefined ? { ledger_lag: v.ledger_lag } : {}),
      })),
    };
  });

  if (regional) {
    // Only quorum-confirmed outages and recoveries reach subscribers.
    await notifyConfirmedTransitions(webhookSubscribers(), regional.transitions);
  }

  const settings = quorumSettings();
  const payload: StatusResponse = {
    overall: computeOverallStatus(services),
    services,
    checked_at: new Date().toISOString(),
    probe_duration_ms: Date.now() - probeStart,
    uptime: MONITORED_SERVICES.map((s) => generateUptimeHistory(s.id)),
    quorum: {
      active: regional !== null,
      regions: settings.regions,
      quorum: settings.quorum,
      confirm_windows: settings.confirmWindows,
    },
  };

  return NextResponse.json(payload, {
    headers: {
      "Cache-Control": "no-store, no-cache, must-revalidate",
      "X-Content-Type-Options": "nosniff",
    },
  });
}

/** POST /api/incidents - Create a new incident record */
export async function POST(request: Request): Promise<NextResponse<IncidentRecord>> {
  const body = await request.json();

  const incident: IncidentRecord = {
    id: `inc-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`,
    title: body.title || "Unknown incident",
    status: "investigating",
    severity: body.severity || "minor",
    started_at: new Date().toISOString(),
    resolved_at: null,
    services_affected: body.services_affected || [],
    updates: [
      {
        timestamp: new Date().toISOString(),
        message: body.title ? `Incident created: ${body.title}` : "Incident created",
        status: "investigating",
      },
    ],
  };

  // Persist the incident record
  await persistenceStore.saveIncidentRecord(incident);

  // Trigger webhooks (Grafana OnCall, PagerDuty, etc.)
  // In production, this would be async and include signature verification
  const webhookUrls = process.env.WEBHOOK_SUBSCRIBERS
    ? process.env.WEBHOOK_SUBSCRIBERS.split(",")
    : [];
  for (const url of webhookUrls) {
    if (url) {
      try {
        await fetch(url, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            type: "incident_created",
            incident,
          }),
        });
      } catch {
        // Continue even if one webhook fails
      }
    }
  }

  return NextResponse.json(incident, {
    headers: {
      "Cache-Control": "no-store, no-cache, must-revalidate",
    },
  });
}

/** PATCH /api/incidents/:id - Update an incident record */
export async function PATCH(
  request: Request,
  { params }: { params: { id: string } }
): Promise<NextResponse<IncidentRecord>> {
  const incidentId = params.id;
  const body = await request.json();

  // Update the incident record in the persistence store
  await persistenceStore.updateIncidentRecord(incidentId, {
    status: body.status,
    severity: body.severity,
    title: body.title,
    services_affected: body.services_affected,
    resolved_at: body.status === "resolved" ? new Date().toISOString() : undefined,
  });

  // Get the updated incident
  const allIncidents = await persistenceStore.getIncidentRecords(100);
  const updatedIncident = allIncidents.find((i) => i.id === incidentId);

  if (!updatedIncident) {
    return NextResponse.json({ error: "Incident not found" }, { status: 404 });
  }

  // Trigger webhooks on status change
  if (body.status && body.status === "resolved") {
    const webhookUrls = process.env.WEBHOOK_SUBSCRIBERS
      ? process.env.WEBHOOK_SUBSCRIBERS.split(",")
      : [];
    for (const url of webhookUrls) {
      if (url) {
        try {
          await fetch(url, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              type: "status_changed",
              incident: updatedIncident,
            }),
          });
        } catch {
          // Continue even if one webhook fails
        }
      }
    }
  }

  return NextResponse.json(updatedIncident, {
    headers: {
      "Cache-Control": "no-store, no-cache, must-revalidate",
    },
  });
}
