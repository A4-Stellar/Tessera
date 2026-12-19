/**
 * GET /api/rss
 *
 * Returns an RSS 2.0 feed of recent Tessera incidents.
 *
 * Subscribe in your feed reader or use as a webhook trigger source:
 *   https://status.tessera.finance/api/rss
 */

import { NextResponse } from "next/server";
import { generateRssFeed } from "@/lib/notifications";
import type { IncidentRecord } from "@/lib/monitor";
import { persistenceStore } from "@/lib/monitor";

export const runtime = "nodejs";
export const revalidate = 300; // re-generate feed at most every 5 minutes

export async function GET(request: Request): Promise<Response> {
  const baseUrl =
    process.env.NEXT_PUBLIC_STATUS_URL ??
    `${new URL(request.url).protocol}//${new URL(request.url).host}`;

  // Load recent incidents from the persistence store
  const recentIncidents = await persistenceStore.getIncidentRecords(50);

  const xml = generateRssFeed(recentIncidents, baseUrl);

  return new Response(xml, {
    headers: {
      "Content-Type": "application/rss+xml; charset=UTF-8",
      "Cache-Control": "public, max-age=300, s-maxage=300",
      "X-Content-Type-Options": "nosniff",
    },
  });
}
