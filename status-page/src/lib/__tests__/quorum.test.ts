/**
 * Quorum tests (#92). Run with `npm test` (node --test, type stripping).
 */
import { describe, test } from "node:test";
import assert from "node:assert/strict";

import { QuorumEvaluator, type RegionProbe } from "../quorum.ts";
import type { ServiceStatus } from "../monitor";

const NOW = Date.parse("2026-12-18T12:00:00Z");
const SERVICES = ["tessera-api", "soroban-rpc"];

function probe(
  region: string,
  status: ServiceStatus,
  extra: Partial<RegionProbe> = {}
): RegionProbe {
  return {
    region,
    service_id: "tessera-api",
    status,
    latency_ms: status === "outage" ? null : 120,
    checked_at: new Date(NOW).toISOString(),
    ...extra,
  };
}

/** All three regions healthy except the listed ones, for tessera-api. */
function window(overrides: Record<string, ServiceStatus>): RegionProbe[] {
  return ["us-east", "eu-west", "ap-southeast"].map((region) =>
    probe(region, overrides[region] ?? "operational")
  );
}

function api(evaluation: ReturnType<QuorumEvaluator["evaluate"]>) {
  return evaluation.services.find((s) => s.service_id === "tessera-api")!;
}

describe("QuorumEvaluator", () => {
  test("a single-region blackhole stays degraded and never notifies", () => {
    const quorum = new QuorumEvaluator();
    const notified = [];
    for (let w = 1; w <= 5; w++) {
      const result = quorum.evaluate(w, window({ "eu-west": "outage" }), SERVICES, NOW);
      assert.equal(api(result).status, "degraded", `window ${w}`);
      assert.equal(api(result).outage_votes, 1);
      assert.equal(api(result).quorum_met, false);
      assert.notEqual(result.overall, "major_outage");
      notified.push(...result.transitions.filter((t) => t.notify));
    }
    assert.deepEqual(notified, []);
  });

  test("a two-region failure is confirmed as an outage on the second window", () => {
    const quorum = new QuorumEvaluator();
    const failing = { "us-east": "outage", "ap-southeast": "outage" } as const;

    const first = quorum.evaluate(1, window(failing), SERVICES, NOW);
    assert.equal(api(first).quorum_met, true);
    assert.equal(api(first).status, "degraded", "one quorum window is not enough");
    assert.deepEqual(first.transitions.filter((t) => t.notify), []);

    const second = quorum.evaluate(2, window(failing), SERVICES, NOW);
    assert.equal(api(second).status, "outage");
    assert.equal(second.overall, "partial_outage");
    const alerts = second.transitions.filter((t) => t.notify);
    assert.equal(alerts.length, 1);
    assert.deepEqual(
      { service: alerts[0].service_id, from: alerts[0].from, to: alerts[0].to },
      { service: "tessera-api", from: "degraded", to: "outage" }
    );
  });

  test("quorum windows must be consecutive", () => {
    const quorum = new QuorumEvaluator();
    const failing = { "us-east": "outage", "eu-west": "outage" } as const;
    quorum.evaluate(1, window(failing), SERVICES, NOW);
    quorum.evaluate(2, window({ "us-east": "outage" }), SERVICES, NOW);
    const third = quorum.evaluate(3, window(failing), SERVICES, NOW);
    assert.equal(api(third).status, "degraded");
  });

  test("re-evaluating the same window counts it once and does not repeat alerts", () => {
    const quorum = new QuorumEvaluator();
    const failing = { "us-east": "outage", "eu-west": "outage" } as const;
    for (let i = 0; i < 4; i++) {
      const result = quorum.evaluate(7, window(failing), SERVICES, NOW);
      assert.equal(api(result).status, "degraded");
      assert.equal(api(result).streak, 1);
    }
    const confirmed = quorum.evaluate(8, window(failing), SERVICES, NOW);
    assert.equal(confirmed.transitions.filter((t) => t.notify).length, 1);
    const again = quorum.evaluate(8, window(failing), SERVICES, NOW);
    assert.equal(api(again).status, "outage");
    assert.deepEqual(again.transitions, []);
  });

  test("a confirmed outage clears after two windows without quorum, with one recovery alert", () => {
    const quorum = new QuorumEvaluator();
    const failing = { "us-east": "outage", "eu-west": "outage" } as const;
    quorum.evaluate(1, window(failing), SERVICES, NOW);
    quorum.evaluate(2, window(failing), SERVICES, NOW);

    const firstHealthy = quorum.evaluate(3, window({}), SERVICES, NOW);
    assert.equal(api(firstHealthy).status, "outage", "one healthy window does not clear it");

    const secondHealthy = quorum.evaluate(4, window({}), SERVICES, NOW);
    assert.equal(api(secondHealthy).status, "operational");
    const alerts = secondHealthy.transitions.filter((t) => t.notify);
    assert.deepEqual(
      alerts.map((t) => [t.from, t.to]),
      [["outage", "operational"]]
    );
  });

  test("stale probes and unknown regions do not vote", () => {
    const quorum = new QuorumEvaluator();
    const stale = new Date(NOW - 60 * 60_000).toISOString();
    const probes = [
      probe("us-east", "outage", { checked_at: stale }),
      probe("mars-1", "outage"),
      probe("eu-west", "outage"),
      probe("ap-southeast", "operational"),
    ];
    for (let w = 1; w <= 3; w++) {
      const result = quorum.evaluate(w, probes, SERVICES, NOW);
      assert.equal(api(result).regions_reporting, 2);
      assert.equal(api(result).status, "degraded");
    }
  });

  test("a region lagging the Soroban ledger head is downgraded to degraded", () => {
    const quorum = new QuorumEvaluator({ ledgerLagTolerance: 10 });
    const soroban = (region: string, ledger_sequence: number) =>
      probe(region, "operational", { service_id: "soroban-rpc", ledger_sequence });
    const result = quorum.evaluate(
      1,
      [soroban("us-east", 1000), soroban("eu-west", 998), soroban("ap-southeast", 950)],
      SERVICES,
      NOW
    );
    const rpc = result.services.find((s) => s.service_id === "soroban-rpc")!;
    const lagging = rpc.regions.find((r) => r.region === "ap-southeast")!;
    assert.equal(lagging.ledger_lag, 50);
    assert.equal(lagging.effective_status, "degraded");
    assert.equal(rpc.regions.find((r) => r.region === "eu-west")!.effective_status, "operational");
    assert.equal(rpc.status, "degraded");
  });

  test("no reports means unknown, and median latency spans the reporting regions", () => {
    const quorum = new QuorumEvaluator();
    const result = quorum.evaluate(
      1,
      [
        probe("us-east", "operational", { latency_ms: 100 }),
        probe("eu-west", "operational", { latency_ms: 300 }),
        probe("ap-southeast", "operational", { latency_ms: 200 }),
      ],
      SERVICES,
      NOW
    );
    assert.equal(api(result).median_latency_ms, 200);
    assert.equal(result.services.find((s) => s.service_id === "soroban-rpc")!.status, "unknown");
  });

  test("rejects a quorum larger than the region count", () => {
    assert.throws(() => new QuorumEvaluator({ quorum: 4 }));
  });
});
