/**
 * Region reporter (#92).
 *
 * Each synthetic monitor deployment runs in one region (`PROBE_REGION`). After
 * every cycle it turns its probe results into per-service status reports and
 * pushes them to the status page (`POST /api/probes`), which only declares an
 * outage when a quorum of regions agree across consecutive windows.
 */

/** Probes that decide each status-page service, keyed by service id. */
const SERVICE_PROBES = {
  'tessera-api': {
    primary: 'tessera_api_health',
    secondary: ['tessera_api_version', 'tessera_api_stats', 'tessera_api_assets']
  },
  'soroban-rpc': {
    primary: 'soroban_rpc_health',
    secondary: ['soroban_rpc_latest_ledger', 'soroban_rpc_contract_events', 'soroban_rpc_simulated_read']
  }
};

const failed = (result) => Boolean(result) && !result.skipped && !result.success;

/**
 * Builds the status-page report for one cycle.
 *
 * A failing primary probe means the service is unreachable from this region
 * (`outage`). A failing secondary probe means it answers but misbehaves
 * (`degraded`).
 *
 * @param {Array<object>} results Probe results from `SyntheticMonitor.runCycle`
 * @param {{ region: string, now?: Date }} options
 * @returns {{ region: string, reports: Array<object> }}
 */
export function buildRegionReport(results, { region, now = new Date() }) {
  const byName = new Map(results.map((r) => [r.name, r]));
  const checkedAt = now.toISOString();
  const reports = [];

  for (const [serviceId, { primary, secondary }] of Object.entries(SERVICE_PROBES)) {
    const main = byName.get(primary);
    if (!main || main.skipped) continue;

    const failingSecondary = secondary.map((name) => byName.get(name)).filter(failed);
    let status = 'operational';
    let error;
    if (failed(main)) {
      status = 'outage';
      error = main.error;
    } else if (failingSecondary.length > 0) {
      status = 'degraded';
      error = failingSecondary.map((r) => `${r.name}: ${r.error ?? 'failed'}`).join('; ');
    }

    const report = {
      service_id: serviceId,
      status,
      latency_ms: status === 'outage' ? null : Number.isFinite(main.latencyMs) ? main.latencyMs : null,
      checked_at: checkedAt
    };
    if (serviceId === 'soroban-rpc') {
      const sequence = byName.get('soroban_rpc_latest_ledger')?.details?.sequence;
      if (Number.isInteger(sequence)) report.ledger_sequence = sequence;
    }
    if (error) report.error = String(error).slice(0, 500);
    reports.push(report);
  }

  return { region, reports };
}

/**
 * Sends a region report to the status page. Never throws: a status page that
 * is down must not stop the monitor.
 *
 * @param {{ statusPageIngestUrl: string, statusPageIngestToken: string, timeoutMs: number }} config
 * @param {{ region: string, reports: Array<object> }} report
 * @param {typeof fetch} [fetchImpl]
 * @returns {Promise<{ sent: boolean, status?: number, error?: string }>}
 */
export async function pushRegionReport(config, report, fetchImpl = fetch) {
  if (!config.statusPageIngestUrl || !config.statusPageIngestToken || report.reports.length === 0) {
    return { sent: false, error: 'not configured or nothing to report' };
  }
  try {
    const response = await fetchImpl(config.statusPageIngestUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${config.statusPageIngestToken}`,
        'User-Agent': 'Tessera-Synthetic-Monitor/1.0'
      },
      body: JSON.stringify(report),
      signal: AbortSignal.timeout(config.timeoutMs)
    });
    return response.ok
      ? { sent: true, status: response.status }
      : { sent: false, status: response.status, error: `HTTP ${response.status}` };
  } catch (err) {
    return { sent: false, error: err instanceof Error ? err.message : String(err) };
  }
}
