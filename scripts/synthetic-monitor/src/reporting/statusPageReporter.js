/**
 * Regional status-page reporter (#92).
 *
 * Each synthetic monitor runs in one region (`MONITOR_REGION`, e.g.
 * `us-east`, `eu-west`, `ap-southeast`) and, after every cycle, posts what it
 * saw to the status page's `POST /api/probes`. The status page only declares
 * an outage when a quorum of regions agree for consecutive windows, so one
 * region's ISP or egress blip cannot raise a false outage banner.
 */

/** Latency above which a successful probe counts as degraded (matches the status page). */
export const SLOW_PROBE_MS = 5_000;

const SOROBAN_BASELINE = ['soroban_rpc_health', 'soroban_rpc_latest_ledger'];
const SOROBAN_ALL = [...SOROBAN_BASELINE, 'soroban_rpc_contract_events', 'soroban_rpc_simulated_read'];
const API_BASELINE = ['tessera_api_health'];
const API_ALL = [...API_BASELINE, 'tessera_api_version', 'tessera_api_stats', 'tessera_api_assets'];

/**
 * Roll one service's probes up into a status-page status:
 * every baseline probe failed -> outage; any probe failed or slow -> degraded.
 */
function rollUp(byName, baseline, all) {
  const ran = all.map((name) => byName.get(name)).filter((r) => r && !r.skipped);
  if (ran.length === 0) return null;

  const baselineRan = baseline.map((name) => byName.get(name)).filter((r) => r && !r.skipped);
  const baselineFailed = baselineRan.length > 0 && baselineRan.every((r) => !r.success);
  const primary = baselineRan[0] ?? ran[0];
  const latency = typeof primary.latencyMs === 'number' ? primary.latencyMs : null;

  let status = 'operational';
  if (baselineFailed) status = 'outage';
  else if (ran.some((r) => !r.success) || (latency !== null && latency > SLOW_PROBE_MS)) status = 'degraded';

  const error = ran.find((r) => !r.success)?.error;
  return {
    status,
    latency_ms: status === 'outage' ? null : latency,
    ...(error ? { error: String(error).slice(0, 300) } : {})
  };
}

/**
 * Build the `/api/probes` report for one monitoring cycle.
 * @param {string} region
 * @param {Array<object>} results probe results from `SyntheticMonitor.runCycle`
 * @param {Date} [checkedAt]
 */
export function buildProbeReport(region, results, checkedAt = new Date()) {
  const byName = new Map(results.map((r) => [r.name, r]));
  const report = { region, checked_at: checkedAt.toISOString(), results: [] };

  const soroban = rollUp(byName, SOROBAN_BASELINE, SOROBAN_ALL);
  if (soroban) {
    const sequence = byName.get('soroban_rpc_latest_ledger')?.details?.sequence;
    report.results.push({
      service_id: 'soroban-rpc',
      ...soroban,
      ...(Number.isSafeInteger(sequence) ? { ledger_sequence: sequence } : {})
    });
  }

  const api = rollUp(byName, API_BASELINE, API_ALL);
  if (api) report.results.push({ service_id: 'tessera-api', ...api });

  return report;
}

/**
 * Post a cycle's report to the status page. Never throws: a status page
 * outage must not stop the monitor.
 * @returns {Promise<{sent: boolean, status?: number, error?: string}>}
 */
export async function reportToStatusPage(config, results, fetchImpl = fetch) {
  const { statusPageIngestUrl, statusPageIngestToken, region, timeoutMs } = config;
  if (!statusPageIngestUrl) return { sent: false, error: 'STATUS_PAGE_INGEST_URL not set' };

  const report = buildProbeReport(region, results);
  if (report.results.length === 0) return { sent: false, error: 'no probe results to report' };

  try {
    const response = await fetchImpl(statusPageIngestUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'User-Agent': 'Tessera-Synthetic-Monitor/1.0',
        ...(statusPageIngestToken ? { Authorization: `Bearer ${statusPageIngestToken}` } : {})
      },
      body: JSON.stringify(report),
      signal: AbortSignal.timeout(timeoutMs ?? 10_000)
    });
    if (!response.ok) {
      return { sent: false, status: response.status, error: `status page answered ${response.status}` };
    }
    return { sent: true, status: response.status };
  } catch (err) {
    return { sent: false, error: err instanceof Error ? err.message : String(err) };
  }
}
