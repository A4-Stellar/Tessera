"use strict";

/**
 * Compares the OpenAPI component schemas, the contract ABIs and every SDK's
 * models/routes and produces a flat list of findings:
 *
 *   { code, severity, sdk, model?, field?, path?, message }
 *
 * Severities: critical (silent data corruption, e.g. an i128 amount decoded as
 * a float), error (missing field or wrong type), warning (missing model or
 * endpoint, integer narrowing), info (SDK-only extras; never fails CI).
 */

const { normalizeOpenApiPath } = require("./sdk-endpoints.cjs");

const SEVERITY_ORDER = { critical: 0, error: 1, warning: 2, info: 3 };
const NUMERIC = new Set(["integer", "number"]);
const WIDE_INTS = new Set(["i128", "u128", "i256", "u256"]);

function describe(type) {
  return type.raw ? `${type.kind} (${type.raw.trim()})` : type.kind + (type.format ? `/${type.format}` : "");
}

/**
 * Compares one OpenAPI field with one SDK field. Returns a finding stub
 * ({ code, severity, message }) or null when compatible.
 */
function compareField(spec, sdk) {
  if (spec.kind === "any" || sdk.kind === "any") return null;

  if (spec.kind === "string") {
    if (sdk.kind === "string" || sdk.kind === "decimal") return null;
    if (NUMERIC.has(sdk.kind)) {
      return {
        code: "DECIMAL_STRING_MISMATCH",
        severity: "critical",
        message: `API sends a string-encoded number but SDK declares ${describe(sdk)}; i128 amounts lose precision or fail to decode`,
      };
    }
    return { code: "TYPE_MISMATCH", severity: "error", message: `expected string, SDK declares ${describe(sdk)}` };
  }

  if (spec.kind === "integer") {
    if (sdk.kind === "integer") {
      if (spec.bits && sdk.bits && sdk.bits < spec.bits) {
        return { code: "INTEGER_WIDTH", severity: "warning", message: `API declares ${describe(spec)} but SDK uses ${sdk.bits}-bit ${describe(sdk)}` };
      }
      return null;
    }
    if (sdk.kind === "number") {
      return { code: "TYPE_MISMATCH", severity: "error", message: `API declares integer, SDK declares floating-point ${describe(sdk)}` };
    }
    return { code: "TYPE_MISMATCH", severity: "error", message: `API declares integer, SDK declares ${describe(sdk)}` };
  }

  if (spec.kind === "number") {
    if (sdk.kind === "number" || sdk.kind === "decimal") return null;
    if (sdk.kind === "integer") {
      return { code: "TYPE_MISMATCH", severity: "error", message: `API declares a fractional number, SDK declares integer ${describe(sdk)}` };
    }
    return { code: "TYPE_MISMATCH", severity: "error", message: `API declares number, SDK declares ${describe(sdk)}` };
  }

  if (spec.kind === "boolean") {
    return sdk.kind === "boolean" ? null : { code: "TYPE_MISMATCH", severity: "error", message: `API declares boolean, SDK declares ${describe(sdk)}` };
  }

  if (spec.kind === "array") {
    if (sdk.kind !== "array") return { code: "TYPE_MISMATCH", severity: "error", message: `API declares array, SDK declares ${describe(sdk)}` };
    if (spec.items && sdk.items) {
      const inner = compareField(spec.items, sdk.items);
      if (inner) return { ...inner, message: `array items: ${inner.message}` };
    }
    return null;
  }

  if (spec.kind === "object") {
    return sdk.kind === "object" ? null : { code: "TYPE_MISMATCH", severity: "error", message: `API declares object, SDK declares ${describe(sdk)}` };
  }
  return null;
}

/** Field names whose ABI type is a 128/256-bit integer anywhere in the contracts. */
function wideIntegerNames(abis) {
  const names = new Map();
  for (const abi of abis) {
    for (const method of abi.methods || []) {
      for (const input of method.inputs || []) {
        const type = String(input.type).trim();
        if (WIDE_INTS.has(type)) {
          const name = String(input.name).replace(/^(mut\s+|_+)/, "");
          if (!names.has(name)) names.set(name, `${abi.contract}.${method.name}(${input.name}: ${type})`);
        }
      }
    }
  }
  return names;
}

function resolveModelName(schemaName, sdk, config) {
  const aliases = (config.modelAliases && config.modelAliases[schemaName]) || {};
  return aliases[sdk] || schemaName;
}

/** OpenAPI component schemas vs. one SDK's models. */
function diffModels(openapi, sdkName, models, config) {
  const findings = [];
  const ignored = new Set(config.ignoreSchemas || []);
  for (const [schemaName, schema] of Object.entries(openapi.schemas)) {
    if (ignored.has(schemaName)) continue;
    const modelName = resolveModelName(schemaName, sdkName, config);
    const model = models[modelName];
    if (!model) {
      findings.push({
        code: "MISSING_MODEL",
        severity: "warning",
        sdk: sdkName,
        model: schemaName,
        message: `no model for OpenAPI schema ${schemaName}${modelName !== schemaName ? ` (looked for ${modelName})` : ""}`,
      });
      continue;
    }
    for (const [wire, specField] of Object.entries(schema.fields)) {
      const sdkField = model.fields[wire];
      if (!sdkField) {
        findings.push({
          code: "MISSING_FIELD",
          severity: "error",
          sdk: sdkName,
          model: schemaName,
          field: wire,
          message: `${modelName} has no field for "${wire}" (${describe(specField)})`,
        });
        continue;
      }
      const mismatch = compareField(specField, sdkField);
      if (mismatch) findings.push({ ...mismatch, sdk: sdkName, model: schemaName, field: wire, message: `${modelName}.${wire}: ${mismatch.message}` });
    }
    for (const wire of Object.keys(model.fields)) {
      if (!(wire in schema.fields)) {
        findings.push({
          code: "EXTRA_FIELD",
          severity: "info",
          sdk: sdkName,
          model: schemaName,
          field: wire,
          message: `${modelName}.${wire} is not in the OpenAPI schema`,
        });
      }
    }
  }
  return findings;
}

/**
 * i128 precision guard independent of OpenAPI coverage: any SDK model field or
 * OpenAPI property sharing its name with an i128/u128 contract parameter must
 * be string-encoded (or an arbitrary-precision type), never a JSON number.
 */
function diffWideIntegers(abis, openapi, sdkModels, config) {
  const findings = [];
  const names = wideIntegerNames(abis);
  const exempt = new Set(config.wideIntegerExemptFields || []);

  for (const [schemaName, schema] of Object.entries(openapi.schemas)) {
    for (const [wire, field] of Object.entries(schema.fields)) {
      if (names.has(wire) && !exempt.has(wire) && NUMERIC.has(field.kind)) {
        findings.push({
          code: "I128_AS_JSON_NUMBER",
          severity: "critical",
          sdk: "openapi",
          model: schemaName,
          field: wire,
          message: `${schemaName}.${wire} is ${describe(field)} but the contract ABI types it as ${names.get(wire)}; it must be a decimal string`,
        });
      }
    }
  }

  for (const [sdkName, models] of Object.entries(sdkModels)) {
    for (const [modelName, model] of Object.entries(models)) {
      for (const [wire, field] of Object.entries(model.fields)) {
        if (names.has(wire) && !exempt.has(wire) && NUMERIC.has(field.kind)) {
          findings.push({
            code: "I128_AS_JSON_NUMBER",
            severity: "critical",
            sdk: sdkName,
            model: modelName,
            field: wire,
            message: `${modelName}.${wire} is ${describe(field)} but the contract ABI types it as ${names.get(wire)}; use a string or arbitrary-precision type`,
          });
        }
      }
    }
  }
  return findings;
}

/** OpenAPI operations vs. the routes one SDK client calls. */
function diffEndpoints(openapi, sdkName, routes, config) {
  const prefix = config.endpointPrefix || "/v1/";
  const ignored = (config.ignoreEndpoints || []).map(normalizeOpenApiPath);
  const byPath = new Map();
  for (const op of openapi.operations) {
    if (!op.path.startsWith(prefix)) continue;
    const key = normalizeOpenApiPath(op.path);
    if (ignored.includes(key)) continue;
    if (!byPath.has(key)) byPath.set(key, { path: op.path, methods: new Set() });
    byPath.get(key).methods.add(op.method);
  }

  const findings = [];
  for (const [key, { path, methods }] of byPath) {
    if (!routes.has(key)) {
      findings.push({
        code: "MISSING_ENDPOINT",
        severity: "warning",
        sdk: sdkName,
        path,
        message: `${[...methods].sort().join("/")} ${path} has no client method`,
      });
    }
  }
  for (const route of routes) {
    if (!byPath.has(route) && !ignored.includes(route)) {
      findings.push({ code: "UNDOCUMENTED_ENDPOINT", severity: "info", sdk: sdkName, path: route, message: `client calls ${route}, which openapi.json does not document` });
    }
  }
  return findings;
}

function fingerprint(f) {
  return [f.code, f.sdk, f.model || f.path || "", f.field || ""].join("|");
}

function sortFindings(findings) {
  return [...findings].sort(
    (a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] || fingerprint(a).localeCompare(fingerprint(b)),
  );
}

module.exports = {
  SEVERITY_ORDER,
  compareField,
  diffModels,
  diffWideIntegers,
  diffEndpoints,
  wideIntegerNames,
  fingerprint,
  sortFindings,
};
