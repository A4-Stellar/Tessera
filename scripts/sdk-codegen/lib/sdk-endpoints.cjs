"use strict";

/**
 * Extracts the REST routes each SDK client calls, normalized to a template
 * where every path parameter is `{}`: `/v1/assets/{}/holders`.
 *
 * Understands the path-building styles used in sdk/: string literals, f-strings
 * and interpolated strings (`{id}`, `${id}`), printf verbs (`%d`, `%s`) and
 * concatenation (`"/v1/assets/" + id + "/holders"`). Query strings appended to
 * a path are dropped.
 */

const STRING_RE = /(["'`])((?:\\.|(?!\1)[^\\\n])*)\1/y;

/** Normalizes a raw route string to the `{}` template form. Returns null if not a route. */
function normalizeRoute(raw, prefix = "/v1/") {
  const at = raw.indexOf(prefix);
  if (at === -1) return null;
  let route = raw.slice(at);

  route = route.replace(/\$\{[^}]*\}/g, "{}");
  route = route.replace(/%[+#]?[sdvqx]/g, "{}");
  route = route.replace(/\/:[A-Za-z_]\w*/g, "/{}");
  let prev;
  do {
    prev = route;
    route = route.replace(/\{[^{}]+\}/g, "{}");
  } while (route !== prev);

  // Cut at a query string, whitespace, or an interpolation left unterminated
  // because it contained a nested string literal.
  route = route.replace(/[?#\s].*$/, "");
  const dangling = route.search(/\{(?!\})/);
  if (dangling !== -1) route = route.slice(0, dangling);

  // `{}` not directly after a `/` is a suffix (e.g. a query builder), not a segment.
  route = route.replace(/([^/])(\{\})+/g, "$1");
  route = route.replace(/\/+$/, "");
  return route || null;
}

/** Normalizes an OpenAPI path template the same way. */
function normalizeOpenApiPath(path) {
  return path.replace(/\{[^}]+\}/g, "{}").replace(/\/+$/, "") || "/";
}

/** Skips a non-string expression, stopping at a top-level `+ , ; )` or end of line. */
function skipExpression(line, pos) {
  let depth = 0;
  while (pos < line.length) {
    const c = line[pos];
    if (c === '"' || c === "'" || c === "`") {
      STRING_RE.lastIndex = pos;
      const m = STRING_RE.exec(line);
      pos = m ? pos + m[0].length : line.length;
      continue;
    }
    if ("([{".includes(c)) depth++;
    else if (")]}".includes(c)) {
      if (depth === 0) return pos;
      depth--;
    } else if (depth === 0 && "+,;".includes(c)) return pos;
    pos++;
  }
  return pos;
}

/**
 * Finds all routes on one source line, following `+` concatenation. When
 * `implicitPrefix` is set (a client that prepends e.g. `/v1` in a helper), a
 * literal that starts with `/<letter>` is treated as a route under that prefix.
 */
function routesInLine(line, prefix, implicitPrefix) {
  const routes = [];
  let pos = 0;
  while (pos < line.length) {
    const c = line[pos];
    if (c !== '"' && c !== "'" && c !== "`") {
      pos++;
      continue;
    }
    STRING_RE.lastIndex = pos;
    const m = STRING_RE.exec(line);
    if (!m) {
      pos++;
      continue;
    }
    pos += m[0].length;
    let raw;
    if (m[2].includes(prefix)) raw = m[2];
    else if (implicitPrefix && /^\/[A-Za-z]/.test(m[2])) raw = implicitPrefix.replace(/\/+$/, "") + m[2];
    else continue;

    for (;;) {
      const plus = line.slice(pos).match(/^\s*\+\s*/);
      if (!plus) break;
      let next = pos + plus[0].length;
      const nc = line[next];
      if (nc === '"' || nc === "'" || nc === "`") {
        STRING_RE.lastIndex = next;
        const sm = STRING_RE.exec(line);
        if (!sm) break;
        raw += sm[2];
        pos = next + sm[0].length;
      } else {
        if (!raw.endsWith("/")) break;
        raw += "{}";
        pos = skipExpression(line, next);
      }
    }
    const route = normalizeRoute(raw, prefix);
    if (route) routes.push(route);
  }
  return routes;
}

/** Comment lines document routes (often as `/v1/assets/:id`) without calling them. */
const COMMENT_LINE = /^\s*(\/\/|\/\*|\*|#(?![\w[]))/;

function extractRoutes(source, prefix = "/v1/", implicitPrefix = null) {
  const routes = new Set();
  for (const line of source.split("\n")) {
    if (COMMENT_LINE.test(line)) continue;
    for (const r of routesInLine(line, prefix, implicitPrefix)) routes.add(r);
  }
  return routes;
}

module.exports = { extractRoutes, normalizeRoute, normalizeOpenApiPath };
