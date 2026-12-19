/**
 * GET /api/status
 *
 * Server-side route that probes all monitored endpoints and returns a
 * structured `StatusPayload` JSON response.  Called by the client page
 * every 60 seconds.
 *
 * Response is not cached by Next.js (`no-store`) so every request
 * triggers a fresh set of probes.
 */

import { NextResponse } from "next/server";
import {
  MONITORED_SERVICES,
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
import { loadQuorumConfig } from "@/lib/quorum";
import {
  applyQuorum,
  evaluateRegionalServices,
  type RegionalServiceResult,
} from "@/lib/regional-status";

export const runtime = "nodejs";
// Never cache — always probe live
export const revalidate = 0;
export const dynamic = "force-dynamic";

export async function GET(): Promise<
  NextResponse<
    Omit<StatusPayload, "services"> & {
      services: RegionalServiceResult[];
      uptime: ReturnType<typeof generateUptimeHistory>[];
    }
  >
> {
  const probeStart = Date.now();

  // Probe all services concurrently from this location
  const localResults = await Promise.all(MONITORED_SERVICES.map(probeEndpoint));

  // Combine with the multi-region quorum (#92). Only a confirmed regional
  // outage reaches `outage`, and only a quorum transition notifies subscribers.
  const quorumConfig = loadQuorumConfig();
  const regional = await evaluateRegionalServices(
    MONITORED_SERVICES.map((s) => s.id),
    { config: quorumConfig },
  );
  const results = localResults.map((local) =>
    applyQuorum(local, regional.get(local.id) ?? null, quorumConfig),
  );

  const overall = computeOverallStatus(results);

  // Generate uptime history for each service
  const uptime = MONITORED_SERVICES.map((s) => generateUptimeHistory(s.id));

  const payload = {
    overall,
    services: results,
    checked_at: new Date().toISOString(),
    probe_duration_ms: Date.now() - probeStart,
    uptime,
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
): Promise<NextResponse<IncidentRecord | { error: string }>> {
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
