#!/usr/bin/env node

const fs = require("fs");
const path = require("path");

const migrationsDir = process.argv[2]
  ? path.resolve(process.argv[2])
  : path.resolve(__dirname, "../api/src/db/migrations");

const files = fs.readdirSync(migrationsDir).filter((name) => name.endsWith(".sql"));
const seen = new Map();
const errors = [];
let previous = -1;

for (const name of files.sort()) {
  const match = /^(\d{4})_(.+)\.sql$/.exec(name);
  if (!match) {
    errors.push(`${name}: invalid migration filename; expected NNNN_description.sql`);
    continue;
  }

  const version = Number(match[1]);
  if (!Number.isSafeInteger(version) || version < 1) {
    errors.push(`${name}: malformed migration version`);
    continue;
  }
  if (seen.has(version)) {
    errors.push(
      `${name}: duplicate migration version ${match[1]} (also used by ${seen.get(version)})`
    );
  } else {
    seen.set(version, name);
  }
  if (version <= previous) {
    errors.push(`${name}: migration version is not strictly increasing after ${previous}`);
  }
  previous = version;

  if (!/^[a-z0-9]+(?:_[a-z0-9]+)*$/.test(match[2])) {
    errors.push(`${name}: description must contain only lowercase snake-case identifiers`);
  }
}

if (previous < 0) {
  errors.push("no SQL migration files found");
}

if (errors.length) {
  console.error("Migration version validation failed:");
  for (const error of errors) console.error(`- ${error}`);
  process.exit(1);
}

console.log(`Migration version validation passed: ${seen.size} migrations, strictly monotonic.`);
