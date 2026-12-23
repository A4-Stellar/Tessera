#!/usr/bin/env node

const fs = require("fs");
const path = require("path");

const migrationsDir = process.argv[2]
  ? path.resolve(process.argv[2])
  : path.resolve(__dirname, "../api/src/db/migrations");
const configPath = path.resolve(__dirname, "migration-production-tables.json");
const production = new Set(JSON.parse(fs.readFileSync(configPath, "utf8")).tables);
const violations = [];

function stripComments(sql) {
  return sql
    .replace(/--[^\n]*$/gm, "")
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/'(?:''|[^'])*'/g, "''");
}

function tableName(statement) {
  const match = /\b(?:ALTER\s+TABLE|DROP\s+TABLE|TRUNCATE(?:\s+TABLE)?|CREATE\s+(?:UNIQUE\s+)?INDEX(?:\s+CONCURRENTLY)?(?:\s+IF\s+NOT\s+EXISTS)?\s+\S+\s+ON(?:\s+ONLY)?|CREATE\s+(?:UNIQUE\s+)?INDEX(?:\s+CONCURRENTLY)?(?:\s+IF\s+NOT\s+EXISTS)?\s+\S+\s+ON)\s+([a-zA-Z_][\w.]*)/i.exec(statement);
  if (match) return match[1].replace(/.*\./, "").toLowerCase();
  const alter = /\bALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?([a-zA-Z_][\w.]*)/i.exec(statement);
  if (alter) return alter[1].replace(/.*\./, "").toLowerCase();
  const createIndex = /\bCREATE\s+(?:UNIQUE\s+)?INDEX(?:\s+CONCURRENTLY)?(?:\s+IF\s+NOT\s+EXISTS)?\s+\S+\s+ON\s+(?:ONLY\s+)?([a-zA-Z_][\w.]*)/i.exec(statement);
  return createIndex ? createIndex[1].replace(/.*\./, "").toLowerCase() : null;
}

function lineNumber(sql, index) {
  return sql.slice(0, index).split("\n").length;
}

for (const name of fs.readdirSync(migrationsDir).filter((n) => n.endsWith(".sql")).sort()) {
  const fullPath = path.join(migrationsDir, name);
  const sql = fs.readFileSync(fullPath, "utf8");
  const clean = stripComments(sql);
  const statements = clean.split(/;\s*/);
  let offset = 0;
  const createdTables = new Set(
    [...clean.matchAll(/\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-zA-Z_][\w.]*)/gi)]
      .map((match) => match[1].replace(/.*\./, "").toLowerCase())
  );

  for (const statement of statements) {
    const trimmed = statement.trim();
    if (!trimmed) continue;
    const table = tableName(trimmed);

    if (/^\s*TRUNCATE\b/i.test(trimmed) && (!table || production.has(table))) {
      violations.push({ name, line: lineNumber(sql, offset), operation: "TRUNCATE", table: table || "unknown", remediation: "Re-home data removal behind a controlled application migration or maintenance window." });
    }
    if (/^\s*DROP\s+(?:TABLE|COLUMN)\b/i.test(trimmed) && (!table || production.has(table))) {
      violations.push({ name, line: lineNumber(sql, offset), operation: "DROP", table: table || "unknown", remediation: "Use expand-and-contract: stop writes, deploy compatible code, then drop in a later migration." });
    }
    if (
      /^\s*ALTER\s+TABLE\b/i.test(trimmed)
      && production.has(table)
      && !createdTables.has(table)
    ) {
      if (/\bALTER\s+COLUMN\b[^;]*\bTYPE\b/i.test(trimmed)) {
        violations.push({ name, line: lineNumber(sql, offset), operation: "ALTER COLUMN TYPE", table, remediation: "Add a new column, backfill it, dual-write, switch reads, and remove the old column in later migrations." });
      }
      if (/(\bADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?\w+[^;]*\bNOT\s+NULL\b|\bALTER\s+COLUMN\s+\w+\s+SET\s+NOT\s+NULL\b)/i.test(trimmed)) {
        violations.push({ name, line: lineNumber(sql, offset), operation: "NOT NULL enforcement", table, remediation: "Add the column nullable, backfill in batches, validate/SET NOT NULL in a separate migration, and preserve old/new schema compatibility." });
      }
    }
    if (
      /^\s*CREATE\s+(?:UNIQUE\s+)?INDEX\b/i.test(trimmed)
      && production.has(table)
      && !createdTables.has(table)
    ) {
      if (!/\bCREATE\s+(?:UNIQUE\s+)?INDEX\s+CONCURRENTLY\b/i.test(trimmed)) {
        violations.push({ name, line: lineNumber(sql, offset), operation: "ordinary CREATE INDEX", table, remediation: "Use CREATE INDEX CONCURRENTLY and execute the migration outside a transaction block." });
      }
    }

    offset += statement.length + 1;
  }
}

if (violations.length) {
  console.error("PostgreSQL migration safety validation failed:");
  for (const item of violations) {
    console.error(`- ${item.name}:${item.line} ${item.operation} on ${item.table}: ${item.remediation}`);
  }
  process.exit(1);
}

console.log("PostgreSQL migration safety validation passed.");
