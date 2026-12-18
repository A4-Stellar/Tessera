#!/usr/bin/env node
/**
 * Unified SDK schema-diff & contract codegen check (Issue #79).
 *
 * Compares docs/public/openapi.json and contracts/abi/*.abi.json against the
 * hand-written models and clients of every SDK (Rust, Go, Python, C#, Java,
 * TypeScript) and regenerates the typed TypeScript contract wrappers.
 *
 * Usage:
 *   node scripts/sdk-schema-check.cjs                     check (CI mode)
 *   node scripts/sdk-schema-check.cjs --write             regenerate contract wrappers
 *   node scripts/sdk-schema-check.cjs --update-baseline   accept current drift as the baseline
 *   node scripts/sdk-schema-check.cjs --json              machine-readable report on stdout
 *   node scripts/sdk-schema-check.cjs --summary FILE      append a Markdown report (e.g. $GITHUB_STEP_SUMMARY)
 *   node scripts/sdk-schema-check.cjs --verbose           also list baselined and info findings
 *
 * Exit codes: 0 clean, 1 new drift or stale generated wrappers, 2 usage/internal error.
 *
 * Findings that already exist are recorded in scripts/sdk-codegen/baseline.json
 * so the check can land without first fixing every SDK; any finding not in the
 * baseline (other than `info`) fails CI. When drift is fixed, the stale baseline
 * entry is reported so it can be removed with --update-baseline.
 */

"use strict";

const fs = require("node:fs");
const path = require("node:path");

const { loadOpenApi } = require("./sdk-codegen/lib/openapi.cjs");
const { PARSERS } = require("./sdk-codegen/lib/sdk-models.cjs");
const { extractRoutes } = require("./sdk-codegen/lib/sdk-endpoints.cjs");
const { diffModels, diffWideIntegers, diffEndpoints, fingerprint, sortFindings } = require("./sdk-codegen/lib/diff.cjs");
const { generateContractWrappers } = require("./sdk-codegen/lib/contract-wrappers.cjs");

const ROOT = path.resolve(__dirname, "..");
const CONFIG_PATH = path.join(__dirname, "sdk-codegen", "config.json");

function parseArgs(argv) {
  const opts = { write: false, updateBaseline: false, json: false, verbose: false, summary: null, root: ROOT, config: CONFIG_PATH };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--write") opts.write = true;
    else if (a === "--update-baseline") opts.updateBaseline = true;
    else if (a === "--json") opts.json = true;
    else if (a === "--verbose" || a === "-v") opts.verbose = true;
    else if (a === "--summary") opts.summary = argv[++i];
    else if (a === "--root") opts.root = path.resolve(argv[++i]);
    else if (a === "--config") opts.config = path.resolve(argv[++i]);
    else if (a === "--help" || a === "-h") opts.help = true;
    else throw new Error(`unknown argument: ${a}`);
  }
  return opts;
}

/** Expands a path that may contain `*` in its last segment (no recursive globs). */
function expand(root, pattern) {
  const full = path.join(root, pattern);
  if (!pattern.includes("*")) return fs.existsSync(full) ? [full] : [];
  const dir = path.dirname(full);
  if (!fs.existsSync(dir)) return [];
  const re = new RegExp("^" + path.basename(full).replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*") + "$");
  return fs
    .readdirSync(dir)
    .filter((f) => re.test(f) && !/_test\.go$|\.test\.ts$/.test(f))
    .sort()
    .map((f) => path.join(dir, f));
}

function readAll(root, patterns) {
  return patterns.flatMap((p) => expand(root, p)).map((f) => ({ file: f, text: fs.readFileSync(f, "utf8") }));
}

function loadAbis(dir) {
  if (!fs.existsSync(dir)) return [];
  return fs
    .readdirSync(dir)
    .filter((f) => f.endsWith(".abi.json"))
    .sort()
    .map((f) => JSON.parse(fs.readFileSync(path.join(dir, f), "utf8")));
}

/** Compares generated wrappers with what is on disk. Returns drift entries. */
function wrapperDrift(outDir, files) {
  const drift = [];
  for (const [name, content] of Object.entries(files)) {
    const target = path.join(outDir, name);
    if (!fs.existsSync(target)) drift.push({ file: name, reason: "missing" });
    else if (fs.readFileSync(target, "utf8") !== content) drift.push({ file: name, reason: "out of date" });
  }
  if (fs.existsSync(outDir)) {
    for (const name of fs.readdirSync(outDir)) {
      if (name.endsWith(".ts") && !(name in files)) drift.push({ file: name, reason: "no longer generated" });
    }
  }
  return drift;
}

function writeWrappers(outDir, files) {
  fs.mkdirSync(outDir, { recursive: true });
  for (const name of fs.readdirSync(outDir)) {
    if (name.endsWith(".ts") && !(name in files)) fs.unlinkSync(path.join(outDir, name));
  }
  for (const [name, content] of Object.entries(files)) fs.writeFileSync(path.join(outDir, name), content);
}

function run(opts) {
  const config = JSON.parse(fs.readFileSync(opts.config, "utf8"));
  const root = opts.root;

  const openapi = loadOpenApi(path.join(root, config.openapi));
  const abis = loadAbis(path.join(root, config.abiDir));

  const sdkModels = {};
  const findings = [];
  const coverage = {};
  for (const [sdk, sources] of Object.entries(config.sdks)) {
    const parser = PARSERS[sdk];
    const models = {};
    if (parser) {
      for (const { text } of readAll(root, sources.models || [])) Object.assign(models, parser(text));
      sdkModels[sdk] = models;
      if ((sources.models || []).length) findings.push(...diffModels(openapi, sdk, models, config));
    }
    const routes = new Set();
    for (const { text } of readAll(root, sources.clients || [])) {
      for (const r of extractRoutes(text, config.endpointPrefix, sources.implicitPrefix)) routes.add(r);
    }
    findings.push(...diffEndpoints(openapi, sdk, routes, config));
    coverage[sdk] = { models: Object.keys(models).length, routes: routes.size };
  }
  findings.push(...diffWideIntegers(abis, openapi, sdkModels, config));

  const outDir = path.join(root, config.wrapperOutDir);
  const generated = generateContractWrappers(abis);
  if (opts.write) writeWrappers(outDir, generated);
  const drift = wrapperDrift(outDir, generated);

  const baselinePath = path.join(root, config.baseline);
  const blocking = findings.filter((f) => f.severity !== "info");
  if (opts.updateBaseline) {
    const entries = [...new Set(blocking.map(fingerprint))].sort();
    fs.writeFileSync(baselinePath, JSON.stringify({ description: "Known SDK drift accepted by scripts/sdk-schema-check.cjs. Remove entries as they are fixed; regenerate with --update-baseline.", findings: entries }, null, 2) + "\n");
  }
  const baseline = new Set(fs.existsSync(baselinePath) ? JSON.parse(fs.readFileSync(baselinePath, "utf8")).findings : []);
  const current = new Set(blocking.map(fingerprint));

  const sorted = sortFindings(findings).map((f) => ({ ...f, baselined: baseline.has(fingerprint(f)) }));
  const fresh = sorted.filter((f) => f.severity !== "info" && !f.baselined);
  const resolved = [...baseline].filter((fp) => !current.has(fp)).sort();

  return {
    ok: fresh.length === 0 && drift.length === 0,
    warnings: openapi.warnings,
    stats: {
      schemas: Object.keys(openapi.schemas).length,
      operations: openapi.operations.length,
      contracts: abis.length,
      coverage,
    },
    findings: sorted,
    newFindings: fresh,
    resolvedBaseline: resolved,
    wrapperDrift: drift,
  };
}

function countBy(findings, key) {
  return findings.reduce((acc, f) => ((acc[f[key]] = (acc[f[key]] || 0) + 1), acc), {});
}

function formatText(report, verbose) {
  const lines = [];
  for (const w of report.warnings) lines.push(`warning: ${w}`);
  const s = report.stats;
  lines.push(`Checked ${s.schemas} OpenAPI schemas, ${s.operations} operations and ${s.contracts} contract ABIs against ${Object.keys(s.coverage).length} SDKs.`);
  for (const [sdk, c] of Object.entries(s.coverage)) lines.push(`  ${sdk.padEnd(11)} ${String(c.models).padStart(3)} models  ${String(c.routes).padStart(3)} routes`);

  const blocking = report.findings.filter((f) => f.severity !== "info");
  const bySev = countBy(blocking, "severity");
  lines.push("");
  lines.push(`Findings: ${["critical", "error", "warning"].map((k) => `${bySev[k] || 0} ${k}`).join(", ")} (${blocking.length - report.newFindings.length} baselined, ${report.newFindings.length} new)`);

  const show = verbose ? report.findings : report.newFindings;
  for (const f of show) {
    const tag = f.baselined ? " (baselined)" : f.severity === "info" ? "" : " (NEW)";
    lines.push(`  [${f.severity.toUpperCase()}] ${f.code} ${f.sdk}: ${f.message}${tag}`);
  }
  if (report.resolvedBaseline.length) {
    lines.push("");
    lines.push(`${report.resolvedBaseline.length} baseline entries are fixed; run with --update-baseline to drop them:`);
    for (const fp of report.resolvedBaseline) lines.push(`  - ${fp}`);
  }
  if (report.wrapperDrift.length) {
    lines.push("");
    lines.push("Generated contract wrappers are out of date; run `node scripts/sdk-schema-check.cjs --write`:");
    for (const d of report.wrapperDrift) lines.push(`  - ${d.file}: ${d.reason}`);
  }
  lines.push("");
  lines.push(report.ok ? "SDK schema check passed." : "SDK schema check FAILED.");
  return lines.join("\n");
}

function formatMarkdown(report) {
  const blocking = report.findings.filter((f) => f.severity !== "info");
  const bySev = countBy(blocking, "severity");
  let md = `## SDK schema drift ${report.ok ? "✅" : "❌"}\n\n`;
  md += `| Severity | Total | New |\n|---|---|---|\n`;
  for (const sev of ["critical", "error", "warning"]) {
    md += `| ${sev} | ${bySev[sev] || 0} | ${report.newFindings.filter((f) => f.severity === sev).length} |\n`;
  }
  if (report.newFindings.length) {
    md += `\n### New findings\n\n| Severity | Code | SDK | Detail |\n|---|---|---|---|\n`;
    for (const f of report.newFindings) md += `| ${f.severity} | \`${f.code}\` | ${f.sdk} | ${f.message.replace(/\|/g, "\\|")} |\n`;
  }
  if (report.wrapperDrift.length) {
    md += `\n### Stale generated wrappers\n\nRun \`node scripts/sdk-schema-check.cjs --write\`.\n\n`;
    for (const d of report.wrapperDrift) md += `- \`${d.file}\`: ${d.reason}\n`;
  }
  if (report.resolvedBaseline.length) {
    md += `\n${report.resolvedBaseline.length} baseline entries are now fixed; run \`--update-baseline\` to remove them.\n`;
  }
  return md;
}

function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(err.message);
    process.exit(2);
  }
  if (opts.help) {
    console.log(fs.readFileSync(__filename, "utf8").split("*/")[0].replace(/^#!.*\n\/\*\*\n?/, "").replace(/^ \* ?/gm, ""));
    return;
  }
  let report;
  try {
    report = run(opts);
  } catch (err) {
    console.error(`sdk-schema-check: ${err.stack || err.message}`);
    process.exit(2);
  }
  if (opts.summary) fs.appendFileSync(opts.summary, formatMarkdown(report) + "\n");
  console.log(opts.json ? JSON.stringify(report, null, 2) : formatText(report, opts.verbose));
  process.exitCode = report.ok ? 0 : 1;
}

if (require.main === module) main();

module.exports = { run, parseArgs, formatText, formatMarkdown, wrapperDrift };
