/**
 * Pure status helpers shared by the single-location probe path
 * (`monitor.ts`) and the multi-region quorum path (`quorum.ts`).
 *
 * This module has no runtime imports so it can be loaded directly by
 * `node --test` as well as by Next.js.
 */

import type { OverallStatus, ServiceStatus } from "./monitor";

/**
 * Compute the overall system status from per-service statuses.
 */
export function computeOverallStatus(services: Array<{ status: ServiceStatus }>): OverallStatus {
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
