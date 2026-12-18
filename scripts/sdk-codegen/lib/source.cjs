"use strict";

/**
 * Small, dependency-free helpers for scanning source text: brace matching that
 * skips string literals, top-level comma splitting for generic type lists, and
 * case conversion used to derive wire names.
 */

/**
 * Returns the index of the bracket that closes the one at `openIndex`, skipping
 * over double-quoted string literals. Returns -1 when the input is unbalanced.
 */
function matchBracket(text, openIndex) {
  const open = text[openIndex];
  const close = { "{": "}", "(": ")", "[": "]" }[open];
  if (!close) throw new Error(`matchBracket: '${open}' is not an opening bracket`);
  let depth = 0;
  let inString = false;
  let escaped = false;
  for (let i = openIndex; i < text.length; i++) {
    const c = text[i];
    if (inString) {
      if (escaped) escaped = false;
      else if (c === "\\") escaped = true;
      else if (c === '"') inString = false;
      continue;
    }
    if (c === '"') inString = true;
    else if (c === open) depth++;
    else if (c === close) {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

/** Splits `text` on `separator` characters that are not nested in <>, (), [] or {}. */
function splitTopLevel(text, separator = ",") {
  const parts = [];
  let depth = 0;
  let current = "";
  for (const c of text) {
    if ("<([{".includes(c)) depth++;
    else if (">)]}".includes(c)) depth--;
    if (c === separator && depth === 0) {
      parts.push(current);
      current = "";
    } else {
      current += c;
    }
  }
  if (current.trim()) parts.push(current);
  return parts.map((p) => p.trim()).filter(Boolean);
}

/**
 * Matches `Outer<Inner>` and returns { outer, args } where args are the
 * top-level generic arguments, or null when `type` is not generic.
 */
function parseGeneric(type) {
  const lt = type.indexOf("<");
  if (lt === -1 || !type.trim().endsWith(">")) return null;
  return {
    outer: type.slice(0, lt).trim(),
    args: splitTopLevel(type.trim().slice(lt + 1, -1)),
  };
}

/** PascalCase / camelCase to snake_case, matching System.Text.Json's SnakeCaseLower. */
function toSnakeCase(name) {
  return name
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2")
    .toLowerCase();
}

/** kebab-case or snake_case to PascalCase. */
function toPascalCase(name) {
  return name
    .split(/[-_\s]+/)
    .filter(Boolean)
    .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
    .join("");
}

/** kebab-case or snake_case to camelCase. */
function toCamelCase(name) {
  const pascal = toPascalCase(name);
  return pascal.charAt(0).toLowerCase() + pascal.slice(1);
}

module.exports = { matchBracket, splitTopLevel, parseGeneric, toSnakeCase, toPascalCase, toCamelCase };
