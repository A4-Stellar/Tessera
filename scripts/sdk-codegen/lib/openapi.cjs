"use strict";

/**
 * Loads `docs/public/openapi.json` into a normalized form:
 *
 *   { schemas: { Name: { fields: { wire: FieldType }, required: Set } },
 *     operations: [{ path, method, operationId }],
 *     warnings: [string] }
 *
 * The document is hand-maintained, so the loader is deliberately tolerant: when
 * the file is not valid JSON it falls back to extracting each path entry and
 * each component schema on its own, and reports a warning instead of failing
 * the whole check.
 */

const fs = require("node:fs");
const { matchBracket } = require("./source.cjs");

const HTTP_METHODS = ["get", "put", "post", "delete", "patch", "head", "options"];

/** Converts one OpenAPI property schema into the canonical FieldType. */
function openApiFieldType(prop) {
  if (!prop || typeof prop !== "object") return { kind: "any", nullable: true };
  if (prop.$ref) return { kind: "object", ref: prop.$ref.split("/").pop(), nullable: false };
  if (prop.allOf || prop.oneOf || prop.anyOf) return { kind: "any", nullable: true };

  let types = Array.isArray(prop.type) ? prop.type : prop.type ? [prop.type] : [];
  const nullable = prop.nullable === true || types.includes("null");
  types = types.filter((t) => t !== "null");
  const type = types[0];

  switch (type) {
    case "string":
      return { kind: "string", format: prop.format, nullable };
    case "integer": {
      const bits = prop.format === "int64" ? 64 : prop.format === "int32" ? 32 : null;
      return { kind: "integer", bits, format: prop.format, nullable };
    }
    case "number":
      return { kind: "number", format: prop.format, nullable };
    case "boolean":
      return { kind: "boolean", nullable };
    case "array":
      return { kind: "array", items: openApiFieldType(prop.items), nullable };
    case "object":
      return { kind: "object", nullable };
    default:
      return { kind: "any", nullable: true };
  }
}

function normalizeSchemas(rawSchemas) {
  const schemas = {};
  for (const [name, schema] of Object.entries(rawSchemas || {})) {
    if (!schema || typeof schema !== "object" || !schema.properties) continue;
    const fields = {};
    for (const [wire, prop] of Object.entries(schema.properties)) {
      fields[wire] = openApiFieldType(prop);
    }
    schemas[name] = { fields, required: new Set(schema.required || []) };
  }
  return schemas;
}

function operationsFromPaths(paths) {
  const operations = [];
  for (const [path, item] of Object.entries(paths || {})) {
    for (const method of HTTP_METHODS) {
      if (item && item[method]) {
        operations.push({ path, method: method.toUpperCase(), operationId: item[method].operationId || null });
      }
    }
  }
  return operations;
}

/**
 * Pulls the object value of `"key": { ... }` out of raw text. Returns null when
 * the key is missing or its braces never balance.
 */
function extractObjectText(text, key, from = 0) {
  const re = new RegExp(`"${key}"\\s*:\\s*\\{`, "g");
  re.lastIndex = from;
  const m = re.exec(text);
  if (!m) return null;
  const open = m.index + m[0].length - 1;
  const close = matchBracket(text, open);
  if (close === -1) return null;
  return { start: open, end: close, text: text.slice(open, close + 1) };
}

/** Parses `{ "A": {...}, "B": {...} }` member by member, keeping whichever parse. */
function parseMembersTolerantly(objectText, warnings, label) {
  const result = {};
  const keyRe = /"([^"\\]+)"\s*:\s*\{/g;
  let pos = 1;
  while (pos < objectText.length) {
    keyRe.lastIndex = pos;
    const m = keyRe.exec(objectText);
    if (!m) break;
    const open = m.index + m[0].length - 1;
    const close = matchBracket(objectText, open);
    if (close === -1) {
      warnings.push(`${label}: could not balance braces for "${m[1]}"; skipped`);
      break;
    }
    try {
      result[m[1]] = JSON.parse(objectText.slice(open, close + 1));
    } catch (err) {
      warnings.push(`${label}: "${m[1]}" is not valid JSON (${err.message}); skipped`);
    }
    pos = close + 1;
  }
  return result;
}

/**
 * Line-oriented path extraction for a document whose `paths` braces do not
 * balance: every `"/route": {` key starts a region that ends at the next route
 * key, and the HTTP method keys found inside that region belong to it.
 */
function operationsFromBrokenText(text) {
  const pathsStart = text.search(/"paths"\s*:\s*\{/);
  if (pathsStart === -1) return [];
  const componentsStart = text.search(/"components"\s*:\s*\{/);
  const region = text.slice(pathsStart, componentsStart > pathsStart ? componentsStart : text.length);

  const keyRe = /"(\/[^"\s]*)"\s*:\s*\{/g;
  const keys = [];
  let m;
  while ((m = keyRe.exec(region))) keys.push({ path: m[1], index: m.index });

  const operations = [];
  keys.forEach((key, i) => {
    const body = region.slice(key.index, i + 1 < keys.length ? keys[i + 1].index : region.length);
    const methodRe = new RegExp(`"(${HTTP_METHODS.join("|")})"\\s*:\\s*\\{`, "g");
    let mm;
    while ((mm = methodRe.exec(body))) {
      const after = body.slice(mm.index);
      const op = after.match(/"operationId"\s*:\s*"([^"]+)"/);
      operations.push({ path: key.path, method: mm[1].toUpperCase(), operationId: op ? op[1] : null });
    }
  });
  return operations;
}

function loadOpenApi(file) {
  const text = fs.readFileSync(file, "utf8");
  return parseOpenApi(text);
}

function parseOpenApi(text) {
  const warnings = [];
  try {
    const doc = JSON.parse(text);
    return {
      schemas: normalizeSchemas(doc.components && doc.components.schemas),
      operations: operationsFromPaths(doc.paths),
      warnings,
    };
  } catch (err) {
    warnings.push(`openapi.json is not valid JSON (${err.message}); using tolerant extraction`);
  }

  let rawSchemas = {};
  const schemasObj = extractObjectText(text, "schemas");
  if (schemasObj) {
    try {
      rawSchemas = JSON.parse(schemasObj.text);
    } catch {
      rawSchemas = parseMembersTolerantly(schemasObj.text, warnings, "components.schemas");
    }
  } else {
    warnings.push("components.schemas not found in openapi.json");
  }

  return { schemas: normalizeSchemas(rawSchemas), operations: operationsFromBrokenText(text), warnings };
}

module.exports = { loadOpenApi, parseOpenApi, openApiFieldType };
