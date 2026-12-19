import { describe, expect, it, vi } from "vitest";
import type { ServiceResult, ServiceStatus } from "@/lib/monitor";
import {
  QuorumAlertGate,
  RegionalTelemetryStore,
  evaluateQuorum,
  loadQuorumConfig,
  type QuorumConfig,
  type RegionProbeResult,
} from "@/lib/quorum";
import { applyQuorum, evaluateRegionalServices } from "@/lib/regional-status";
import { isAuthorizedIngest, parseProbeReport } from "@/lib/probe-ingest";
import { computeOverallStatus } from "@/lib/monitor";
import type { WebhookPayload } from "@/lib/notifications";

const WINDOW = 60_000;
const CONFIG: QuorumConfig = {
  regions: ["us-east", "eu-west", "ap-southeast"],
  quorum: 2,
  confirmWindows: 2,
  windowMs: WINDOW,
  staleAfterMs: WINDOW * 2,
  maxLedgerLag: 10,
};
const SERVICE = "tessera-api";
// Start of a window, so offsets inside a window stay inside it.
const T0 = Date.UTC(2026, 11, 19, 12, 0, 0);

const report = (
  region: string,
  status: ServiceStatus,
  at: number,
  extra: Partial<RegionProbeResult> = {},
): RegionProbeResult => ({
  region,
  service_id: SERVICE,
  status,
  latency_ms: status === "outage" ? null : 120,
  checked_at: new Date(at).toISOString(),
  ...extra,
});

/** One probe round: every region reports at `windowIndex`. */
const round = (windowIndex: number, statuses: Record<string, ServiceStatus>) =>
  Object.entries(statuses).map(([region, status]) =>
    report(region, status, T0 + windowIndex * WINDOW + 5_000),
  );

const healthy = { "us-east": "operational", "eu-west": "operational", "ap-southeast": "operational" } as const;
const blackholeUsEast = { ...healthy, "us-east": "outage" } as const;
const twoRegionsDown = { ...healthy, "us-east": "outage", "eu-west": "outage" } as const;

const localResult = (status: ServiceStatus): ServiceResult => ({
  id: SERVICE,
  name: "Tessera REST API",
  status,
  latency_ms: 90,
  http_status: status === "outage" ? null : 200,
  checked_at: new Date(T0).toISOString(),
});

async function simulate(rounds: Array<Record<string, ServiceStatus>>) {
  const store = new RegionalTelemetryStore();
  const gate = new QuorumAlertGate();
  const notify = vi.fn(async (_payload: WebhookPayload) => undefined);
  const snapshots = [];
  for (let i = 0; i < rounds.length; i++) {
    const statuses = rounds[i];
    for (const r of round(i, statuses)) store.record(r);
    const now = T0 + i * WINDOW + 10_000;
    const results = await evaluateRegionalServices([SERVICE], { store, gate, config: CONFIG, now, notify });
    snapshots.push(results.get(SERVICE)!);
  }
  return { snapshots, notify };
}

describe("quorum acceptance (#92)", () => {
  it("single-region packet blackhole stays degraded and sends no alert", async () => {
    const { snapshots, notify } = await simulate([blackholeUsEast, blackholeUsEast, blackholeUsEast, blackholeUsEast]);

    for (const s of snapshots) {
      expect(s.status).toBe("degraded");
      expect(s.confirmed_outage).toBe(false);
      expect(s.outage_regions).toEqual(["us-east"]);
    }
    expect(notify).not.toHaveBeenCalled();

    // The page-level overall status is a partial outage, never a major one.
    const merged = applyQuorum(localResult("outage"), snapshots.at(-1)!, CONFIG);
    expect(merged.status).toBe("degraded");
    expect(computeOverallStatus([merged])).toBe("partial_outage");
  });

  it("two-region failure across two consecutive windows triggers outage and one alert", async () => {
    const { snapshots, notify } = await simulate([twoRegionsDown, twoRegionsDown, twoRegionsDown]);

    // First window: quorum met once, not yet confirmed.
    expect(snapshots[0].status).toBe("degraded");
    expect(snapshots[0].consecutive_outage_windows).toBe(1);
    // Second consecutive window: confirmed.
    expect(snapshots[1].status).toBe("outage");
    expect(snapshots[1].confirmed_outage).toBe(true);
    expect(snapshots[1].outage_regions.sort()).toEqual(["eu-west", "us-east"]);
    expect(snapshots[2].status).toBe("outage");

    // Exactly one notification, for the transition.
    expect(notify).toHaveBeenCalledTimes(1);
    const payload = notify.mock.calls[0][0];
    expect(payload.event).toBe("status_changed");
    expect(payload.service_ids).toEqual([SERVICE]);
    expect(payload.quorum?.transition).toBe("outage_confirmed");

    const merged = applyQuorum(localResult("operational"), snapshots[1], CONFIG);
    expect(merged.status).toBe("outage");
    expect(computeOverallStatus([merged])).toBe("major_outage");
  });

  it("sends a single recovery alert when the regions come back", async () => {
    const { snapshots, notify } = await simulate([twoRegionsDown, twoRegionsDown, healthy, healthy]);
    expect(snapshots[2].status).toBe("operational");
    expect(notify).toHaveBeenCalledTimes(2);
    expect(notify.mock.calls[1][0].quorum?.transition).toBe("outage_cleared");
  });

  it("does not confirm when the failing quorum is interrupted by a healthy window", async () => {
    const { snapshots, notify } = await simulate([twoRegionsDown, blackholeUsEast, twoRegionsDown]);
    expect(snapshots.map((s) => s.confirmed_outage)).toEqual([false, false, false]);
    expect(notify).not.toHaveBeenCalled();
  });

  it("does not confirm when two different single regions fail in consecutive windows", async () => {
    const euOnly = { ...healthy, "eu-west": "outage" } as const;
    const { snapshots } = await simulate([blackholeUsEast, euOnly]);
    expect(snapshots[1].status).toBe("degraded");
    expect(snapshots[1].confirmed_outage).toBe(false);
  });
});

describe("evaluateQuorum", () => {
  it("uses each region's latest report within a window", () => {
    const history = [
      report("us-east", "outage", T0 + 1_000),
      report("us-east", "operational", T0 + 20_000), // recovered within window 0
      report("eu-west", "outage", T0 + 2_000),
      report("us-east", "outage", T0 + WINDOW + 1_000),
      report("eu-west", "outage", T0 + WINDOW + 2_000),
    ];
    const result = evaluateQuorum(SERVICE, history, CONFIG, T0 + WINDOW + 5_000);
    expect(result.consecutive_outage_windows).toBe(1);
    expect(result.confirmed_outage).toBe(false);
  });

  it("ignores old telemetry and reports unknown when nothing is fresh", () => {
    const history = [...round(0, twoRegionsDown), ...round(1, twoRegionsDown)];
    const result = evaluateQuorum(SERVICE, history, CONFIG, T0 + 10 * WINDOW);
    expect(result.confirmed_outage).toBe(false);
    expect(result.status).toBe("unknown");
    expect(result.reporting_regions).toBe(0);
    expect(result.regions.every((r) => r.stale)).toBe(true);
  });

  it("lists silent regions as stale/unknown and does not count them towards outage", () => {
    const history = [report("us-east", "outage", T0 + 1_000), report("us-east", "outage", T0 + WINDOW + 1_000)];
    const result = evaluateQuorum(SERVICE, history, CONFIG, T0 + WINDOW + 5_000);
    expect(result.confirmed_outage).toBe(false);
    expect(result.status).toBe("degraded");
    const silent = result.regions.find((r) => r.region === "ap-southeast");
    expect(silent).toMatchObject({ status: "unknown", stale: true, latency_ms: null });
  });

  it("marks a region that trails the Soroban ledger consensus as degraded", () => {
    const at = T0 + 1_000;
    const history = [
      report("us-east", "operational", at, { service_id: "soroban-rpc", ledger_sequence: 1_000 }),
      report("eu-west", "operational", at, { service_id: "soroban-rpc", ledger_sequence: 1_001 }),
      report("ap-southeast", "operational", at, { service_id: "soroban-rpc", ledger_sequence: 950 }),
    ];
    const result = evaluateQuorum("soroban-rpc", history, CONFIG, at + 1_000);
    expect(result.ledger_consensus).toBe(1_000);
    expect(result.status).toBe("degraded");
    const lagging = result.regions.find((r) => r.region === "ap-southeast")!;
    expect(lagging.status).toBe("degraded");
    expect(lagging.error).toMatch(/50 behind/);
    expect(result.confirmed_outage).toBe(false);
  });

  it("returns the median latency of reachable regions", () => {
    const at = T0 + 1_000;
    const history = [
      report("us-east", "operational", at, { latency_ms: 100 }),
      report("eu-west", "operational", at, { latency_ms: 300 }),
      report("ap-southeast", "outage", at, { latency_ms: null }),
    ];
    expect(evaluateQuorum(SERVICE, history, CONFIG, at).latency_ms).toBe(200);
  });

  it("reports maintenance when every fresh region does", () => {
    const history = round(0, { "us-east": "maintenance", "eu-west": "maintenance", "ap-southeast": "maintenance" });
    expect(evaluateQuorum(SERVICE, history, CONFIG, T0 + 10_000).status).toBe("maintenance");
  });
});

describe("applyQuorum", () => {
  it("falls back to the local probe but never reports a local-only outage", () => {
    const merged = applyQuorum(localResult("outage"), null, CONFIG);
    expect(merged.status).toBe("degraded");
    expect(merged.quorum.mode).toBe("local");
    expect(merged.quorum.confirmed_outage).toBe(false);
  });

  it("keeps a healthy local result unchanged when there is no telemetry", () => {
    const merged = applyQuorum(localResult("operational"), null, CONFIG);
    expect(merged.status).toBe("operational");
    expect(merged.latency_ms).toBe(90);
  });
});

describe("loadQuorumConfig", () => {
  it("defaults to 2 of 3 regions over 2 windows", () => {
    const c = loadQuorumConfig({});
    expect(c.regions).toEqual(["us-east", "eu-west", "ap-southeast"]);
    expect(c.quorum).toBe(2);
    expect(c.confirmWindows).toBe(2);
    expect(c.staleAfterMs).toBe(c.windowMs * 2);
  });

  it("never allows a quorum of one region", () => {
    expect(loadQuorumConfig({ STATUS_PROBE_QUORUM: "1" }).quorum).toBe(2);
  });

  it("caps the quorum at the number of regions", () => {
    const c = loadQuorumConfig({ STATUS_PROBE_REGIONS: "a,b,c", STATUS_PROBE_QUORUM: "5" });
    expect(c.quorum).toBe(3);
  });
});

describe("RegionalTelemetryStore", () => {
  it("bounds history per region and keeps it ordered", () => {
    const store = new RegionalTelemetryStore(3);
    for (let i = 5; i >= 0; i--) store.record(report("us-east", "operational", T0 + i * 1_000));
    const history = store.history(SERVICE);
    expect(history).toHaveLength(3);
    expect(history.map((r) => Date.parse(r.checked_at) - T0)).toEqual([3_000, 4_000, 5_000]);
    expect(store.hasData("soroban-rpc")).toBe(false);
  });
});

describe("probe ingestion", () => {
  const services = ["tessera-api", "soroban-rpc", "tessera-docs"];
  const now = T0 + 30_000;
  const valid = {
    region: "eu-west",
    reports: [
      { service_id: "tessera-api", status: "operational", latency_ms: 140, checked_at: new Date(T0).toISOString() },
      {
        service_id: "soroban-rpc",
        status: "outage",
        latency_ms: null,
        checked_at: new Date(T0).toISOString(),
        ledger_sequence: 12,
        error: "timeout",
      },
    ],
  };

  it("accepts a valid report and tags it with the region", () => {
    const parsed = parseProbeReport(valid, CONFIG, services, now);
    expect(parsed.ok).toBe(true);
    if (parsed.ok) {
      expect(parsed.reports).toHaveLength(2);
      expect(parsed.reports[1]).toMatchObject({ region: "eu-west", ledger_sequence: 12, error: "timeout" });
    }
  });

  it.each([
    [{ ...valid, region: "mars" }, /region/],
    [{ ...valid, reports: [] }, /non-empty/],
    [{ ...valid, reports: [{ ...valid.reports[0], service_id: "other" }] }, /service_id/],
    [{ ...valid, reports: [{ ...valid.reports[0], status: "down" }] }, /status/],
    [{ ...valid, reports: [{ ...valid.reports[0], latency_ms: -1 }] }, /latency_ms/],
    [{ ...valid, reports: [{ ...valid.reports[0], checked_at: "yesterday" }] }, /checked_at/],
    [{ ...valid, reports: [{ ...valid.reports[0], checked_at: new Date(now + 3_600_000).toISOString() }] }, /checked_at/],
    [{ ...valid, reports: [{ ...valid.reports[0], ledger_sequence: 1.5 }] }, /ledger_sequence/],
    ["not an object", /JSON object/],
  ])("rejects invalid input %#", (body, message) => {
    const parsed = parseProbeReport(body, CONFIG, services, now);
    expect(parsed.ok).toBe(false);
    if (!parsed.ok) expect(parsed.error).toMatch(message);
  });

  it("requires the configured bearer token", () => {
    expect(isAuthorizedIngest("Bearer s3cret", "s3cret")).toBe(true);
    expect(isAuthorizedIngest("Bearer wrong", "s3cret")).toBe(false);
    expect(isAuthorizedIngest(null, "s3cret")).toBe(false);
    expect(isAuthorizedIngest("s3cret", "s3cret")).toBe(false);
    // Disabled when no token is configured.
    expect(isAuthorizedIngest("Bearer anything", undefined)).toBe(false);
  });
});
