import { test, describe } from 'node:test';
import assert from 'node:assert/strict';

import { buildRegionReport, pushRegionReport } from '../src/reporting/regionReporter.js';
import { loadConfig } from '../src/config.js';

const NOW = new Date('2026-12-19T12:00:00.000Z');

const ok = (name, extra = {}) => ({ name, success: true, latencyMs: 120, ...extra });
const fail = (name, error = 'boom') => ({ name, success: false, latencyMs: 0, error });

const healthyResults = () => [
  ok('soroban_rpc_health'),
  ok('soroban_rpc_latest_ledger', { details: { sequence: 54321 } }),
  { name: 'soroban_rpc_contract_events', success: true, skipped: true },
  ok('soroban_rpc_simulated_read'),
  ok('tessera_api_health', { latencyMs: 80 }),
  ok('tessera_api_version'),
  ok('tessera_api_stats'),
  ok('tessera_api_assets'),
  ok('indexer_gap_detection')
];

const replace = (results, replacement) =>
  results.map((r) => (r.name === replacement.name ? replacement : r));

describe('buildRegionReport (#92)', () => {
  test('reports both services as operational, with latency and ledger', () => {
    const report = buildRegionReport(healthyResults(), { region: 'eu-west', now: NOW });
    assert.equal(report.region, 'eu-west');
    assert.deepEqual(report.reports, [
      { service_id: 'tessera-api', status: 'operational', latency_ms: 80, checked_at: NOW.toISOString() },
      {
        service_id: 'soroban-rpc',
        status: 'operational',
        latency_ms: 120,
        checked_at: NOW.toISOString(),
        ledger_sequence: 54321
      }
    ]);
  });

  test('a failing primary probe is an outage from this region', () => {
    const results = replace(healthyResults(), fail('tessera_api_health', 'connect ETIMEDOUT'));
    const api = buildRegionReport(results, { region: 'us-east', now: NOW }).reports.find(
      (r) => r.service_id === 'tessera-api'
    );
    assert.equal(api.status, 'outage');
    assert.equal(api.latency_ms, null);
    assert.equal(api.error, 'connect ETIMEDOUT');
  });

  test('a failing secondary probe is degraded, not an outage', () => {
    const results = replace(healthyResults(), fail('soroban_rpc_latest_ledger', 'stale'));
    const rpc = buildRegionReport(results, { region: 'us-east', now: NOW }).reports.find(
      (r) => r.service_id === 'soroban-rpc'
    );
    assert.equal(rpc.status, 'degraded');
    assert.match(rpc.error, /soroban_rpc_latest_ledger: stale/);
    assert.equal('ledger_sequence' in rpc, false);
  });

  test('skipped secondary probes are ignored and missing primaries are omitted', () => {
    const results = healthyResults().filter((r) => !r.name.startsWith('tessera_api_health'));
    const report = buildRegionReport(results, { region: 'ap-southeast', now: NOW });
    assert.deepEqual(
      report.reports.map((r) => r.service_id),
      ['soroban-rpc']
    );
  });
});

describe('pushRegionReport (#92)', () => {
  const config = {
    statusPageIngestUrl: 'https://status.example/api/probes',
    statusPageIngestToken: 'token-123',
    timeoutMs: 1000
  };
  const report = buildRegionReport(healthyResults(), { region: 'eu-west', now: NOW });

  test('POSTs the report with the bearer token', async () => {
    let seen;
    const fakeFetch = async (url, init) => {
      seen = { url, init };
      return { ok: true, status: 202 };
    };
    const result = await pushRegionReport(config, report, fakeFetch);
    assert.deepEqual(result, { sent: true, status: 202 });
    assert.equal(seen.url, config.statusPageIngestUrl);
    assert.equal(seen.init.method, 'POST');
    assert.equal(seen.init.headers.Authorization, 'Bearer token-123');
    assert.deepEqual(JSON.parse(seen.init.body), report);
  });

  test('reports HTTP failures without throwing', async () => {
    const result = await pushRegionReport(config, report, async () => ({ ok: false, status: 401 }));
    assert.deepEqual(result, { sent: false, status: 401, error: 'HTTP 401' });
  });

  test('reports network failures without throwing', async () => {
    const result = await pushRegionReport(config, report, async () => {
      throw new Error('ECONNREFUSED');
    });
    assert.equal(result.sent, false);
    assert.equal(result.error, 'ECONNREFUSED');
  });

  test('does nothing when not configured', async () => {
    let called = false;
    const result = await pushRegionReport({ ...config, statusPageIngestToken: '' }, report, async () => {
      called = true;
      return { ok: true, status: 202 };
    });
    assert.equal(result.sent, false);
    assert.equal(called, false);
  });
});

describe('loadConfig region settings (#92)', () => {
  test('reads region and status-page ingest settings', () => {
    const config = loadConfig({
      PROBE_REGION: ' us-east ',
      STATUS_PAGE_INGEST_URL: 'https://status.example/api/probes',
      STATUS_PROBE_INGEST_TOKEN: 'abc'
    });
    assert.equal(config.region, 'us-east');
    assert.equal(config.statusPageIngestUrl, 'https://status.example/api/probes');
    assert.equal(config.statusPageIngestToken, 'abc');
  });

  test('region reporting is off by default', () => {
    const config = loadConfig({});
    assert.equal(config.region, '');
    assert.equal(config.statusPageIngestUrl, '');
  });
});
