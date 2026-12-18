"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { parseOpenApi } = require("../lib/openapi.cjs");
const { compareField, diffModels, diffWideIntegers, diffEndpoints, fingerprint } = require("../lib/diff.cjs");
const { extractRoutes, normalizeRoute } = require("../lib/sdk-endpoints.cjs");

const OPENAPI = JSON.stringify({
  openapi: "3.0.0",
  paths: {
    "/v1/assets/{id}": { get: { operationId: "getAsset" } },
    "/v1/assets/{id}/holders": { get: { operationId: "getHolders" } },
    "/v1/stats": { get: { operationId: "getStats" } },
  },
  components: {
    schemas: {
      Asset: {
        type: "object",
        properties: {
          id: { type: "integer", format: "int64" },
          total_supply: { type: "string", description: "i128 as decimal string" },
          valuation_usd: { type: "number" },
          active: { type: "boolean" },
          index_error: { type: ["string", "null"] },
        },
      },
    },
  },
});

const STR = { kind: "string" };

test("compareField: string-encoded amounts decoded as numbers are critical", () => {
  const f = compareField({ kind: "string" }, { kind: "number", raw: "f64" });
  assert.equal(f.code, "DECIMAL_STRING_MISMATCH");
  assert.equal(f.severity, "critical");
  assert.equal(compareField({ kind: "string" }, { kind: "integer", raw: "u64" }).severity, "critical");
  assert.equal(compareField({ kind: "string" }, { kind: "decimal", raw: "BigInteger" }), null);
});

test("compareField: integer narrowing, integer vs float and arrays", () => {
  assert.equal(compareField({ kind: "integer", bits: 64 }, { kind: "integer", bits: 32 }).code, "INTEGER_WIDTH");
  assert.equal(compareField({ kind: "integer", bits: 32 }, { kind: "integer", bits: 64 }), null);
  assert.equal(compareField({ kind: "integer" }, { kind: "number" }).code, "TYPE_MISMATCH");
  assert.equal(compareField({ kind: "number" }, { kind: "integer" }).code, "TYPE_MISMATCH");
  const arr = compareField({ kind: "array", items: STR }, { kind: "array", items: { kind: "number" } });
  assert.equal(arr.severity, "critical");
  assert.match(arr.message, /^array items/);
  assert.equal(compareField({ kind: "object" }, { kind: "any" }), null);
});

test("diffModels: missing model, missing field, type drift and SDK-only extras", () => {
  const openapi = parseOpenApi(OPENAPI);
  const models = {
    Asset: {
      fields: {
        id: { kind: "integer", bits: 32, raw: "int" },
        total_supply: { kind: "number", raw: "float64" },
        valuation_usd: { kind: "number", raw: "f64" },
        index_error: { kind: "string", nullable: true },
        extra: STR,
      },
    },
  };
  const codes = diffModels(openapi, "go", models, {}).map((f) => `${f.code}:${f.field || ""}`).sort();
  assert.deepEqual(codes, [
    "DECIMAL_STRING_MISMATCH:total_supply",
    "EXTRA_FIELD:extra",
    "INTEGER_WIDTH:id",
    "MISSING_FIELD:active",
  ]);
  const missing = diffModels(openapi, "rust", {}, {});
  assert.equal(missing[0].code, "MISSING_MODEL");
  assert.deepEqual(diffModels(openapi, "java", {}, { ignoreSchemas: ["Asset"] }), []);
  assert.equal(diffModels(openapi, "java", { JAsset: models.Asset }, { modelAliases: { Asset: { java: "JAsset" } } }).some((f) => f.code === "MISSING_MODEL"), false);
});

test("diffWideIntegers: flags any SDK or API field sharing a name with an i128 ABI param", () => {
  const abis = [{ contract: "asset-token", methods: [{ name: "transfer", inputs: [{ name: "amount", type: "i128" }, { name: "ledger", type: "u32" }] }] }];
  const openapi = parseOpenApi(JSON.stringify({ components: { schemas: { Transfer: { properties: { amount: { type: "integer" } } } } } }));
  const findings = diffWideIntegers(abis, openapi, { python: { Payout: { fields: { amount: { kind: "number", raw: "float" }, ledger: { kind: "integer" } } } } }, {});
  assert.deepEqual(findings.map((f) => `${f.sdk}:${f.field}:${f.severity}`).sort(), ["openapi:amount:critical", "python:amount:critical"]);
  assert.deepEqual(diffWideIntegers(abis, openapi, {}, { wideIntegerExemptFields: ["amount"] }), []);
});

test("diffEndpoints: missing and undocumented routes", () => {
  const openapi = parseOpenApi(OPENAPI);
  const routes = new Set(["/v1/assets/{}", "/v1/simulate"]);
  const findings = diffEndpoints(openapi, "go", routes, { endpointPrefix: "/v1/", ignoreEndpoints: ["/v1/stats"] });
  assert.deepEqual(findings.map((f) => `${f.code}:${f.path}`).sort(), ["MISSING_ENDPOINT:/v1/assets/{id}/holders", "UNDOCUMENTED_ENDPOINT:/v1/simulate"]);
});

test("fingerprint is stable and excludes message text", () => {
  assert.equal(fingerprint({ code: "MISSING_FIELD", sdk: "go", model: "Asset", field: "active", message: "x" }), "MISSING_FIELD|go|Asset|active");
  assert.equal(fingerprint({ code: "MISSING_ENDPOINT", sdk: "go", path: "/v1/stats" }), "MISSING_ENDPOINT|go|/v1/stats|");
});

test("parseOpenApi: falls back to tolerant extraction when braces are unbalanced", () => {
  const broken = `{
  "paths": {
    "/v1/a/{id}": {"post": {"operationId": "postA", "responses": {"200": {}}, "get": {"operationId": "getA"}}},
    "/v1/b": {"get": {"operationId": "getB"}}
  },
  "components": {
    "schemas": {
      "Thing": {"type": "object", "properties": {"amount": {"type": "string"}}}
    }
  }
`;
  const doc = parseOpenApi(broken);
  assert.equal(doc.warnings.length, 1);
  assert.deepEqual(doc.operations.map((o) => `${o.method} ${o.path}`), ["POST /v1/a/{id}", "GET /v1/a/{id}", "GET /v1/b"]);
  assert.equal(doc.schemas.Thing.fields.amount.kind, "string");
});

test("extractRoutes: literal, interpolation, printf, concatenation and query suffixes", () => {
  const src = `
    // GET /v1/documented/:id is a comment, not a call
    c.get("/v1/stats")
    fmt.Sprintf("/v1/assets/%d/holders", id)
    format!("/v1/assets/{}/events", id)
    f"{self.base_url}/v1/holders/{address}/compliance"
    $"/v1/assets/{Id(assetId)}{new QueryString().Add("fields", fields)}"
    get("/v1/assets/" + id(assetId) + "/dividends" + (page == null ? "" : page.toQueryString()))
    \`/v1/audit/entries/\${seq}?verbose=1\`
    "/v1/assets" + (query == null ? "" : query.toQueryString())
  `;
  assert.deepEqual([...extractRoutes(src)].sort(), [
    "/v1/assets",
    "/v1/assets/{}",
    "/v1/assets/{}/dividends",
    "/v1/assets/{}/events",
    "/v1/assets/{}/holders",
    "/v1/audit/entries/{}",
    "/v1/holders/{}/compliance",
    "/v1/stats",
  ]);
  assert.deepEqual([...extractRoutes(`self._get(f"/assets/{asset_id}")\nx.rstrip("/")`, "/v1/", "/v1")], ["/v1/assets/{}"]);
  assert.equal(normalizeRoute("no route here"), null);
});
