"use strict";

/**
 * Parses each SDK's hand-written model definitions into one canonical shape so
 * they can be diffed against the OpenAPI component schemas:
 *
 *   { ModelName: { fields: { wire_name: FieldType } } }
 *
 * FieldType = { kind, bits?, nullable, raw, items?, ref? } where kind is one of
 * string | integer | number | decimal | boolean | array | object | any.
 * `decimal` marks arbitrary-precision types (BigInteger, BigDecimal, Decimal)
 * that are a safe representation of string-encoded i128 amounts.
 *
 * The parsers are regex/brace based rather than full compilers: they understand
 * exactly the declaration styles used in sdk/ today and ignore anything else.
 */

const { matchBracket, splitTopLevel, parseGeneric, toSnakeCase } = require("./source.cjs");

const t = (kind, raw, extra = {}) => ({ kind, raw, nullable: false, ...extra });

// ---------------------------------------------------------------------------
// Rust (serde structs)
// ---------------------------------------------------------------------------

const RUST_INT_BITS = { u8: 8, i8: 8, u16: 16, i16: 16, u32: 32, i32: 32, u64: 64, i64: 64, usize: 64, isize: 64, u128: 128, i128: 128 };

function rustType(raw) {
  const type = raw.trim().replace(/^&'?\w*\s*/, "");
  const g = parseGeneric(type);
  if (g) {
    const outer = g.outer.split("::").pop();
    if (outer === "Option") return { ...rustType(g.args[0]), nullable: true, raw };
    if (["Vec", "VecDeque", "HashSet", "BTreeSet"].includes(outer)) return t("array", raw, { items: rustType(g.args[0]) });
    if (["HashMap", "BTreeMap", "IndexMap"].includes(outer)) return t("object", raw);
    if (outer === "Box" || outer === "Arc") return rustType(g.args[0]);
    return t("object", raw, { ref: outer });
  }
  const base = type.split("::").pop();
  if (base === "String" || base === "str") return t("string", raw);
  if (base in RUST_INT_BITS) return t("integer", raw, { bits: RUST_INT_BITS[base] });
  if (base === "f32" || base === "f64") return t("number", raw);
  if (base === "bool") return t("boolean", raw);
  if (base === "Value") return t("any", raw);
  if (["DateTime", "NaiveDateTime", "NaiveDate"].includes(base)) return t("string", raw);
  if (base === "Decimal" || base === "BigInt" || base === "BigUint") return t("decimal", raw);
  return t("object", raw, { ref: base });
}

function rustRenameAll(attrs) {
  const m = attrs.match(/rename_all\s*=\s*"([^"]+)"/);
  return m ? m[1] : null;
}

function applyRenameAll(name, policy) {
  if (policy === "camelCase") return name.replace(/_([a-z0-9])/g, (_, c) => c.toUpperCase());
  if (policy === "PascalCase") return name.replace(/(^|_)([a-z0-9])/g, (_, __, c) => c.toUpperCase());
  if (policy === "SCREAMING_SNAKE_CASE") return name.toUpperCase();
  if (policy === "kebab-case") return name.replace(/_/g, "-");
  return name;
}

function parseRustModels(source) {
  const models = {};
  const structRe = /((?:#\[[^\]]*\]\s*)*)pub struct (\w+)\s*\{/g;
  let m;
  while ((m = structRe.exec(source))) {
    const policy = rustRenameAll(m[1]);
    const open = m.index + m[0].length - 1;
    const close = matchBracket(source, open);
    if (close === -1) continue;
    const body = source.slice(open + 1, close);
    const fields = {};
    let pendingAttrs = "";
    for (const line of body.split("\n")) {
      const s = line.trim();
      if (s.startsWith("#[")) {
        pendingAttrs += s;
        continue;
      }
      const fm = s.match(/^pub(?:\([^)]*\))?\s+(r#)?(\w+)\s*:\s*(.+?),?$/);
      if (fm) {
        if (!/flatten|skip(?!_serializing_if)/.test(pendingAttrs)) {
          const rename = pendingAttrs.match(/rename\s*=\s*"([^"]+)"/);
          const wire = rename ? rename[1] : applyRenameAll(fm[2], policy);
          fields[wire] = rustType(fm[3]);
        }
        pendingAttrs = "";
      } else if (s && !s.startsWith("//")) {
        pendingAttrs = "";
      }
    }
    models[m[2]] = { fields };
  }
  return models;
}

// ---------------------------------------------------------------------------
// Go (encoding/json structs)
// ---------------------------------------------------------------------------

const GO_INT_BITS = { int: 64, uint: 64, int8: 8, uint8: 8, int16: 16, uint16: 16, int32: 32, uint32: 32, int64: 64, uint64: 64 };

function goType(raw) {
  const type = raw.trim();
  if (type.startsWith("*")) return { ...goType(type.slice(1)), nullable: true, raw };
  if (type.startsWith("[]")) return t("array", raw, { items: goType(type.slice(2)) });
  if (type.startsWith("map[")) return t("object", raw);
  const base = type.split(".").pop();
  if (base === "string") return t("string", raw);
  if (base in GO_INT_BITS) return t("integer", raw, { bits: GO_INT_BITS[base] });
  if (base === "float32" || base === "float64") return t("number", raw);
  if (base === "bool") return t("boolean", raw);
  if (["RawMessage", "any", "interface{}"].includes(base)) return t("any", raw);
  if (base === "Time") return t("string", raw);
  if (base === "Int" && type.startsWith("big.")) return t("decimal", raw);
  return t("object", raw, { ref: base });
}

function parseGoModels(source) {
  const models = {};
  const structRe = /type (\w+) struct\s*\{/g;
  let m;
  while ((m = structRe.exec(source))) {
    const open = m.index + m[0].length - 1;
    const close = matchBracket(source, open);
    if (close === -1) continue;
    const fields = {};
    for (const line of source.slice(open + 1, close).split("\n")) {
      const fm = line.trim().match(/^(\w+)\s+([^`\s][^`]*?)\s*(?:`([^`]*)`)?\s*(?:\/\/.*)?$/);
      if (!fm || !/^[A-Z]/.test(fm[1])) continue;
      const tag = fm[3] && fm[3].match(/json:"([^"]*)"/);
      const wire = tag ? tag[1].split(",")[0] : fm[1];
      if (wire === "-") continue;
      const field = goType(fm[2]);
      if (tag && tag[1].split(",").includes("string")) field.kind = "string";
      fields[wire || fm[1]] = field;
    }
    models[m[1]] = { fields };
  }
  return models;
}

// ---------------------------------------------------------------------------
// Python (pydantic models, dataclasses, TypedDicts)
// ---------------------------------------------------------------------------

function pythonType(raw, aliases = {}) {
  let type = raw.trim();
  const unionParts = splitTopLevel(type, "|");
  if (unionParts.length > 1) {
    const rest = unionParts.filter((p) => p !== "None");
    const inner = rest.length === 1 ? pythonType(rest[0], aliases) : t("any", raw);
    return { ...inner, nullable: rest.length !== unionParts.length || inner.nullable, raw };
  }
  if (type in aliases) return { ...pythonType(aliases[type], aliases), raw };
  const g = type.match(/^([\w.]+)\[(.*)\]$/);
  if (g) {
    const outer = g[1].split(".").pop();
    const args = splitTopLevel(g[2]);
    if (outer === "Optional") return { ...pythonType(args[0], aliases), nullable: true, raw };
    if (outer === "Annotated") return { ...pythonType(args[0], aliases), raw };
    if (outer === "Union") return pythonType(args.join(" | "), aliases);
    if (["list", "List", "Sequence", "tuple", "Tuple", "set", "Set"].includes(outer)) {
      return t("array", raw, { items: pythonType(args[0], aliases) });
    }
    if (["dict", "Dict", "Mapping"].includes(outer)) return t("object", raw);
    if (outer === "Literal") return t(args[0] && /^["']/.test(args[0]) ? "string" : "any", raw);
    return t("object", raw, { ref: outer });
  }
  const base = type.split(".").pop();
  if (base === "str") return t("string", raw);
  if (base === "int" || base === "StrictInt") return t("integer", raw);
  if (base === "float" || base === "StrictFloat") return t("number", raw);
  if (base === "bool" || base === "StrictBool") return t("boolean", raw);
  if (base === "Decimal") return t("decimal", raw);
  if (base === "Any" || base === "object") return t("any", raw);
  if (["datetime", "date", "AwareDatetime"].includes(base)) return t("string", raw);
  return t("object", raw, { ref: base });
}

/** Splits `name: Type = default` at the first top-level `=`. */
function splitPythonAnnotation(text) {
  let depth = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if ("[({".includes(c)) depth++;
    else if ("])}".includes(c)) depth--;
    else if (c === "=" && depth === 0 && text[i + 1] !== "=" && text[i - 1] !== "!" && text[i - 1] !== "<" && text[i - 1] !== ">") {
      return [text.slice(0, i).trim(), text.slice(i + 1).trim()];
    }
  }
  return [text.trim(), null];
}

function parsePythonModels(source) {
  // Module-level type aliases such as `Uint32 = Annotated[int, Field(ge=0)]`.
  const aliases = {};
  for (const line of source.split("\n")) {
    const am = line.match(/^([A-Z]\w*)\s*(?::\s*TypeAlias\s*)?=\s*(Annotated\[.+\]|[\w.]+\s*\|.+|Optional\[.+\])\s*$/);
    if (am) aliases[am[1]] = am[2];
  }

  const models = {};
  const lines = source.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const cm = lines[i].match(/^class (\w+)(?:\(([^)]*)\))?\s*:/);
    if (!cm) continue;
    if (/\b(Enum|IntEnum|StrEnum|Exception|Protocol)\b/.test(cm[2] || "")) continue;
    const fields = {};
    for (let j = i + 1; j < lines.length; j++) {
      const line = lines[j];
      if (line.trim() === "") continue;
      if (!/^\s/.test(line)) break;
      const fm = line.match(/^ {4}([A-Za-z_]\w*)\s*:\s*(.+)$/);
      if (!fm || fm[1] === "model_config" || fm[1].startsWith("__")) continue;
      const [type, def] = splitPythonAnnotation(fm[2]);
      const alias = def && def.match(/alias\s*=\s*["']([^"']+)["']/);
      fields[alias ? alias[1] : fm[1]] = pythonType(type, aliases);
    }
    if (Object.keys(fields).length) models[cm[1]] = { fields };
  }
  return models;
}

// ---------------------------------------------------------------------------
// C# (System.Text.Json records/classes, SnakeCaseLower naming policy)
// ---------------------------------------------------------------------------

const CS_INT_BITS = { byte: 8, sbyte: 8, short: 16, ushort: 16, int: 32, uint: 32, long: 64, ulong: 64, Int32: 32, UInt32: 32, Int64: 64, UInt64: 64 };

function csharpType(raw) {
  let type = raw.trim();
  if (type.endsWith("?")) return { ...csharpType(type.slice(0, -1)), nullable: true, raw };
  if (type.endsWith("[]")) return t("array", raw, { items: csharpType(type.slice(0, -2)) });
  const g = parseGeneric(type);
  if (g) {
    const outer = g.outer.split(".").pop();
    if (/^(I?ReadOnly)?(List|Collection|Enumerable|Set|HashSet|IList|ICollection|IEnumerable|ImmutableArray|ImmutableList)$/.test(outer)) {
      return t("array", raw, { items: csharpType(g.args[0]) });
    }
    if (/Dictionary$/.test(outer)) return t("object", raw);
    if (outer === "Nullable") return { ...csharpType(g.args[0]), nullable: true, raw };
    return t("object", raw, { ref: outer });
  }
  const base = type.split(".").pop();
  if (base === "string" || base === "String") return t("string", raw);
  if (base in CS_INT_BITS) return t("integer", raw, { bits: CS_INT_BITS[base] });
  if (base === "double" || base === "float" || base === "decimal" || base === "Double") return t("number", raw);
  if (base === "bool" || base === "Boolean") return t("boolean", raw);
  if (base === "BigInteger") return t("decimal", raw);
  if (["JsonElement", "JsonNode", "object", "JsonDocument"].includes(base)) return t("any", raw);
  if (["DateTime", "DateTimeOffset", "DateOnly"].includes(base)) return t("string", raw);
  return t("object", raw, { ref: base });
}

function parseCSharpModels(source) {
  const models = {};
  const typeRe = /(?:public|internal)\s+(?:sealed\s+|abstract\s+|partial\s+)*(?:record|class)\s+(\w+)[^{;(]*\{/g;
  let m;
  while ((m = typeRe.exec(source))) {
    const open = m.index + m[0].length - 1;
    const close = matchBracket(source, open);
    if (close === -1) continue;
    const fields = {};
    let attrs = "";
    for (const line of source.slice(open + 1, close).split("\n")) {
      const s = line.trim();
      if (s.startsWith("[")) {
        attrs += s;
        continue;
      }
      const pm = s.match(/^public\s+(?!static|const|override|abstract|sealed|record|class)(?:required\s+)?([\w<>,.?\[\]\s]+?)\s+(\w+)\s*\{\s*get/);
      if (pm) {
        if (!/\[JsonIgnore\]/.test(attrs)) {
          const named = attrs.match(/JsonPropertyName\("([^"]+)"\)/);
          fields[named ? named[1] : toSnakeCase(pm[2])] = csharpType(pm[1]);
        }
        attrs = "";
      } else if (s && !s.startsWith("//")) {
        attrs = "";
      }
    }
    models[m[1]] = { fields };
  }
  return models;
}

// ---------------------------------------------------------------------------
// Java (Jackson records)
// ---------------------------------------------------------------------------

const JAVA_INT_BITS = { byte: 8, short: 16, int: 32, long: 64, Byte: 8, Short: 16, Integer: 32, Long: 64 };

function javaType(raw) {
  const type = raw.trim();
  if (type.endsWith("[]")) return t("array", raw, { items: javaType(type.slice(0, -2)) });
  const g = parseGeneric(type);
  if (g) {
    const outer = g.outer.split(".").pop();
    if (["List", "Set", "Collection", "Iterable"].includes(outer)) return t("array", raw, { items: javaType(g.args[0]) });
    if (outer.endsWith("Map")) return t("object", raw);
    if (outer === "Optional") return { ...javaType(g.args[0]), nullable: true, raw };
    return t("object", raw, { ref: outer });
  }
  const base = type.split(".").pop();
  if (base === "String") return t("string", raw);
  if (base in JAVA_INT_BITS) return t("integer", raw, { bits: JAVA_INT_BITS[base], nullable: /^[A-Z]/.test(base) });
  if (["double", "float", "Double", "Float"].includes(base)) return t("number", raw, { nullable: /^[A-Z]/.test(base) });
  if (base === "boolean" || base === "Boolean") return t("boolean", raw, { nullable: base === "Boolean" });
  if (base === "BigInteger" || base === "BigDecimal") return t("decimal", raw);
  if (["JsonNode", "Object", "ObjectNode"].includes(base)) return t("any", raw);
  if (["Instant", "OffsetDateTime", "LocalDate", "LocalDateTime", "ZonedDateTime"].includes(base)) return t("string", raw);
  return t("object", raw, { ref: base });
}

function parseJavaModels(source) {
  const models = {};
  const recordRe = /\brecord\s+(\w+)\s*(?:<[^>]*>)?\s*\(/g;
  let m;
  while ((m = recordRe.exec(source))) {
    const open = m.index + m[0].length - 1;
    const close = matchBracket(source, open);
    if (close === -1) continue;
    const fields = {};
    for (const component of splitTopLevel(source.slice(open + 1, close))) {
      const named = component.match(/@JsonProperty\(\s*(?:value\s*=\s*)?"([^"]+)"/);
      const bare = component.replace(/@\w+(\([^)]*\))?/g, "").trim();
      const cm = bare.match(/^(.+?)\s+(\w+)$/);
      if (!cm) continue;
      fields[named ? named[1] : cm[2]] = javaType(cm[1]);
    }
    models[m[1]] = { fields };
  }
  return models;
}

const PARSERS = {
  rust: parseRustModels,
  go: parseGoModels,
  python: parsePythonModels,
  csharp: parseCSharpModels,
  java: parseJavaModels,
};

module.exports = {
  PARSERS,
  parseRustModels,
  parseGoModels,
  parsePythonModels,
  parseCSharpModels,
  parseJavaModels,
  rustType,
  goType,
  pythonType,
  csharpType,
  javaType,
};
