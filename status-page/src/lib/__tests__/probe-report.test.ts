/**
 * Probe report validation and notification gating (#92).
 */
import { afterEach, describe, test } from "node:test";
import assert from "node:assert/strict";

import { QuorumEvaluator, parseProbeReport, type RegionProbe } from "../quorum.ts";
import { notifyConfirmedTransitions } from "../notifications.ts";

const REGIONS = ["us-east", "eu-west", "ap-southeast"];
const SERVICES = ["tessera-api", "soroban-rpc"];

describe("parseProbeReport", () => {
  const valid = {
    region: "eu-west",
    checked_at: "2026-12-18T12:00:00Z",
    results: [
      { service_id: "soroban-rpc", status: "operational", latency_ms: 142, ledger_sequence: 6321027 },
      { service_id: "tessera-api", status: "outage", latency_ms: null, error: "ECONNRESET" },
    ],
  };

  test("accepts a well-formed report", () => {
    const parsed = parseProbeReport(valid, REGIONS, SERVICES);
    assert.ok("probes" in parsed);
    assert.equal(parsed.probes.length, 2);
    assert.deepEqual(parsed.probes[0], {
      region: "eu-west",
      service_id: "soroban-rpc",
      status: "operational",
      latency_ms: 142,
      checked_at: "2026-12-18T12:00:00.000Z",
      ledger_sequence: 6321027,
    });
    assert.equal(parsed.probes[1].error, "ECONNRESET");
  });

  for (const [name, body] of [
    ["unknown region", { ...valid, region: "mars-1" }],
    ["bad timestamp", { ...valid, checked_at: "yesterday" }],
    ["no results", { ...valid, results: [] }],
    ["unknown service", { ...valid, results: [{ service_id: "x", status: "operational" }] }],
    ["unknown status", { ...valid, results: [{ service_id: "tessera-api", status: "down" }] }],
    ["negative latency", { ...valid, results: [{ service_id: "tessera-api", status: "operational", latency_ms: -1 }] }],
    ["fractional ledger", { ...valid, results: [{ service_id: "soroban-rpc", status: "operational", ledger_sequence: 1.5 }] }],
    ["not an object", "hello"],
  ] as const) {
    test(`rejects ${name}`, () => {
      assert.ok("error" in parseProbeReport(body, REGIONS, SERVICES));
    });
  }
});

describe("notifyConfirmedTransitions", () => {
  const realFetch = globalThis.fetch;
  afterEach(() => {
    globalThis.fetch = realFetch;
  });

  function recordFetches(): unknown[] {
    const sent: unknown[] = [];
    globalThis.fetch = (async (_url: string, init: RequestInit) => {
      sent.push(JSON.parse(String(init.body)));
      return new Response(null, { status: 204 });
    }) as typeof fetch;
    return sent;
  }

  const subscribers = [{ url: "https://hooks.example.test/status", events: ["status_changed" as const] }];
  const at = (region: string, status: "operational" | "outage"): RegionProbe => ({
    region,
    service_id: "tessera-api",
    status,
    latency_ms: status === "outage" ? null : 90,
    checked_at: "2026-12-18T12:00:00.000Z",
  });
  const now = Date.parse("2026-12-18T12:00:30Z");

  test("a single-region blackhole sends no webhooks", async () => {
    const sent = recordFetches();
    const quorum = new QuorumEvaluator();
    for (let w = 1; w <= 4; w++) {
      const result = quorum.evaluate(
        w,
        [at("us-east", "operational"), at("eu-west", "outage"), at("ap-southeast", "operational")],
        SERVICES,
        now
      );
      await notifyConfirmedTransitions(subscribers, result.transitions);
    }
    assert.deepEqual(sent, []);
  });

  test("a confirmed two-region outage sends one status_changed webhook", async () => {
    const sent = recordFetches();
    const quorum = new QuorumEvaluator();
    const probes = [at("us-east", "outage"), at("eu-west", "outage"), at("ap-southeast", "operational")];
    for (let w = 1; w <= 3; w++) {
      const result = quorum.evaluate(w, probes, SERVICES, now);
      await notifyConfirmedTransitions(subscribers, result.transitions);
    }
    assert.equal(sent.length, 1);
    const payload = sent[0] as Record<string, unknown>;
    assert.equal(payload.event, "status_changed");
    assert.deepEqual(payload.service_ids, ["tessera-api"]);
    assert.deepEqual(payload.transition, { service_id: "tessera-api", from: "degraded", to: "outage" });
  });
});
