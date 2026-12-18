"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { generateContractWrappers, tsInputType, tsOutputType, normalizeAbi } = require("../lib/contract-wrappers.cjs");
const { wrapperDrift } = require("../../sdk-schema-check.cjs");

const ABI = {
  contract: "asset-token",
  generated_at: "2026-01-01T00:00:00.000Z",
  methods: [
    {
      name: "transfer",
      doc: "Moves */ tokens.",
      inputs: [
        { name: "env", type: "Env" },
        { name: "from", type: "Address" },
        { name: "to", type: "Address" },
        { name: "amount", type: "i128" },
      ],
      output: "()",
    },
    { name: "transfer", doc: "duplicate", inputs: [], output: "()" },
    { name: "balance", doc: "", inputs: [{ name: "id", type: "Address" }], output: "i128" },
    { name: "version", doc: "", inputs: [], output: "u32" },
  ],
};

test("Soroban integer types never map to JS number above 32 bits", () => {
  for (const t of ["i64", "u64", "i128", "u128", "i256", "u256"]) {
    assert.equal(tsInputType(t), "BigIntInput", t);
    assert.equal(tsOutputType(t), "DecimalString", t);
  }
  assert.equal(tsInputType("u32"), "number");
  assert.equal(tsInputType("Option<i128>"), "BigIntInput | null");
  assert.equal(tsInputType("Vec<(Address, i128)>"), "Array<[string, BigIntInput]>");
  assert.equal(tsInputType("BytesN<32>"), "BytesInput");
  assert.equal(tsInputType("&soroban_sdk::Address"), "string");
  assert.equal(tsInputType("AssetEntry"), "unknown");
  assert.equal(tsOutputType("(u32, i128)"), "[number, DecimalString]");
  assert.equal(tsOutputType("()"), "void");
});

test("normalizeAbi drops Env params and duplicate methods", () => {
  const abi = normalizeAbi(ABI);
  assert.deepEqual(abi.methods.map((m) => m.name), ["transfer", "balance", "version"]);
  assert.deepEqual(abi.methods[0].inputs.map((i) => i.name), ["from", "to", "amount"]);
});

test("generated module is typed and deterministic", () => {
  const a = generateContractWrappers([ABI]);
  const b = generateContractWrappers([{ ...ABI, generated_at: "2030-01-01T00:00:00.000Z" }]);
  assert.deepEqual(a, b, "timestamps in the ABI must not change the output");
  assert.deepEqual(Object.keys(a).sort(), ["asset-token.ts", "index.ts", "runtime.ts"]);

  const mod = a["asset-token.ts"];
  assert.match(mod, /export interface AssetTokenTransferArgs \{[\s\S]*amount: BigIntInput;/);
  assert.match(mod, /balance: \{ args: AssetTokenBalanceArgs; returns: DecimalString \}/);
  assert.match(mod, /export type AssetTokenVersionArgs = Record<string, never>;/);
  assert.match(mod, /Moves \*\\\/ tokens\./, "doc comments must not terminate early");
  assert.doesNotMatch(mod, /amount: number/);
  assert.match(a["index.ts"], /export \* as assetToken from "\.\/asset-token";/);
  assert.match(a["runtime.ts"], /not a number \(precision loss above 2\^53\)/);
});

test("wrapperDrift reports missing, stale and orphaned files", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "sdk-wrappers-"));
  try {
    const files = generateContractWrappers([ABI]);
    assert.equal(wrapperDrift(dir, files).length, Object.keys(files).length);
    for (const [name, content] of Object.entries(files)) fs.writeFileSync(path.join(dir, name), content);
    assert.deepEqual(wrapperDrift(dir, files), []);
    fs.appendFileSync(path.join(dir, "asset-token.ts"), "// hand edit\n");
    fs.writeFileSync(path.join(dir, "removed-contract.ts"), "");
    assert.deepEqual(wrapperDrift(dir, files).map((d) => `${d.file}:${d.reason}`).sort(), [
      "asset-token.ts:out of date",
      "removed-contract.ts:no longer generated",
    ]);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("committed wrappers match the committed ABIs", () => {
  const root = path.resolve(__dirname, "../../..");
  const config = JSON.parse(fs.readFileSync(path.join(__dirname, "..", "config.json"), "utf8"));
  const abiDir = path.join(root, config.abiDir);
  const abis = fs.readdirSync(abiDir).filter((f) => f.endsWith(".abi.json")).map((f) => JSON.parse(fs.readFileSync(path.join(abiDir, f), "utf8")));
  assert.deepEqual(wrapperDrift(path.join(root, config.wrapperOutDir), generateContractWrappers(abis)), []);
});
