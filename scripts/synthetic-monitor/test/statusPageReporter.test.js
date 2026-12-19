import { test, describe } from 'node:test';
import assert from 'node:assert/strict';

import { buildProbeReport, reportToStatusPage } from '../src/reporting/statusPageReporter.js';
import { loadConfig } from '../src/config.js';

const ok = (name, latencyMs = 120, details) => ({ name, success: true, latencyMs, ...(details ? { details } : {}) });
const fail = (name, error = 'fetch failed') => ({ name, success: false, latencyMs: 10_000, error });
const at = new Date('2026-12-18T12:00:00Z');

describe('buildProbeReport', () => {
  test('healthy probes report operational with the ledger sequence', () => {
    const report = buildProbeReport('eu-west', [
      ok('soroban_rpc_health', 140),
      ok('soroban_rpc_latest_ledger', 150, { sequence: 6321027 }),
      { name: 'soroban_rpc_contract_events', success: true, skipped: true },
      ok('tessera_api_health', 80),
      ok('tessera_api_stats')
    ], at);
    assert.deepEqual(report, {
      region: 'eu-west',
      checked_at: '2026-12-18T12:00:00.000Z',
      results: [
        { service_id: 'soroban-rpc', status: 'operational', latency_ms: 140, ledger_sequence: 6321027 },
        { service_id: 'tessera-api', status: 'operational', latency_ms: 80 }
      ]
    });
  });

  test('every baseline probe failing is an outage; a secondary failure is degraded', () => {
    const report = buildProbeReport('us-east', [
      fail('soroban_rpc_health'),
      fail('soroban_rpc_latest_ledger'),
      ok('tessera_api_health'),
      fail('tessera_api_assets', 'HTTP 500')
    ], at);
    const [rpc, api] = report.results;
    assert.equal(rpc.status, 'outage');
    assert.equal(rpc.latency_ms, null);
    assert.equal(api.status, 'degraded');
    assert.equal(api.error, 'HTTP 500');
  });

  test('a slow but successful probe is degraded', () => {
    const report = buildProbeReport('ap-southeast', [ok('tessera_api_health', 7_000)], at);
    assert.equal(report.results[0].status, 'degraded');
  });
});

describe('reportToStatusPage', () => {
  const results = [ok('tessera_api_health')];

  test('posts the report with the bearer token', async () => {
    const calls = [];
    const fetchImpl = async (url, init) => {
      calls.push({ url, init });
      return new Response(null, { status: 202 });
    };
    const config = loadConfig({
      MONITOR_REGION: 'eu-west',
      STATUS_PAGE_INGEST_URL: 'https://status.example.test/api/probes',
      STATUS_PAGE_INGEST_TOKEN: 'secret'
    });
    const outcome = await reportToStatusPage(config, results, fetchImpl);
    assert.deepEqual(outcome, { sent: true, status: 202 });
    assert.equal(calls[0].url, 'https://status.example.test/api/probes');
    assert.equal(calls[0].init.headers.Authorization, 'Bearer secret');
    assert.equal(JSON.parse(calls[0].init.body).region, 'eu-west');
  });

  test('is disabled without an ingest URL and never throws on network errors', async () => {
    assert.equal((await reportToStatusPage(loadConfig({}), results)).sent, false);
    const config = loadConfig({ STATUS_PAGE_INGEST_URL: 'https://status.example.test/api/probes' });
    const outcome = await reportToStatusPage(config, results, async () => {
      throw new Error('ENOTFOUND');
    });
    assert.deepEqual(outcome, { sent: false, error: 'ENOTFOUND' });
  });
});
