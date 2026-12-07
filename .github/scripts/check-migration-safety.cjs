#!/usr/bin/env node
"use strict";

// Fails a pull request whose SQL migration is not rollback-safe.
//
// Every merge to main deploys production, and a database change cannot be taken back
// by redeploying the previous commit. So a migration may only expand the schema
// (expand/contract): the release that stops using a table or column is never the
// release that drops or renames it, and a new column cannot be NOT NULL without a
// default, because the previous version keeps writing rows without it.
//
//   node .github/scripts/check-migration-safety.cjs <base-sha> [migration-dir ...]
//
// It reads the .sql files that the change adds or edits under the given directories
// (default: migrations/) and flags:
//   - DROP TABLE, DROP COLUMN, RENAME TABLE, RENAME COLUMN
//       allowed only when no code outside migrations and docs still names the table
//       or column, at the base commit (the live release) or at this change;
//   - ADD COLUMN ... NOT NULL with no DEFAULT, and ALTER COLUMN ... SET NOT NULL.
// A statement preceded by `-- rollback-safe: <reason>` is accepted as written; the
// reason is the review record (for example a table rebuild that keeps its name).

const { execFileSync } = require("node:child_process");
const fs = require("node:fs");

/** Splits SQL into statements, dropping comments, and notes `-- rollback-safe:` markers. */
function parseStatements(sql) {
  const statements = [];
  let text = "";
  let marked = false;
  let i = 0;
  const finish = () => {
    const normalized = text.replace(/\s+/g, " ").trim();
    if (normalized) statements.push({ text: normalized, marked });
    text = "";
    marked = false;
  };
  while (i < sql.length) {
    const two = sql.slice(i, i + 2);
    if (two === "--") {
      const end = sql.indexOf("\n", i);
      const comment = sql.slice(i + 2, end === -1 ? sql.length : end);
      if (/^\s*rollback-safe:\s*\S/i.test(comment)) marked = true;
      i = end === -1 ? sql.length : end;
    } else if (two === "/*") {
      const end = sql.indexOf("*/", i + 2);
      i = end === -1 ? sql.length : end + 2;
      text += " ";
    } else if (sql[i] === "'" || sql[i] === '"' || sql[i] === "`") {
      const quote = sql[i];
      let j = i + 1;
      while (j < sql.length && !(sql[j] === quote && sql[j + 1] !== quote)) j += sql[j] === quote ? 2 : 1;
      text += sql.slice(i, j + 1);
      i = j + 1;
    } else if (sql[i] === ";") {
      finish();
      i += 1;
    } else {
      text += sql[i];
      i += 1;
    }
  }
  finish();
  return statements;
}

const IDENT = String.raw`("[^"]+"|` + "`[^`]+`" + String.raw`|\[[^\]]+\]|[\w$.]+)`;

/** The last dotted segment of an identifier, without quoting. */
function bare(identifier) {
  const unquoted = identifier.replace(/^["`[]|["`\]]$/g, "");
  return unquoted.split(".").pop().replace(/^["`[]|["`\]]$/g, "");
}

/** Findings for one migration file: { kind, name, message }. */
function inspect(sql) {
  const statements = parseStatements(sql);
  // A table this file creates is new, so dropping or renaming it later in the same
  // file is not a change to anything live. A table created AFTER its drop is a rebuild.
  const createdAt = new Map();
  statements.forEach(({ text }, index) => {
    const match = new RegExp(`^create\\s+(?:temp\\w*\\s+)?table\\s+(?:if\\s+not\\s+exists\\s+)?${IDENT}`, "i").exec(text);
    const name = match && bare(match[1]).toLowerCase();
    if (name && !createdAt.has(name)) createdAt.set(name, index);
  });
  const findings = [];
  for (const [index, { text, marked }] of statements.entries()) {
    if (marked) continue;
    const before = findings.length;
    let match;
    if ((match = new RegExp(`^drop\\s+table\\s+(?:if\\s+exists\\s+)?${IDENT}`, "i").exec(text))) {
      findings.push({ kind: "reference", name: bare(match[1]), message: `drops table ${bare(match[1])}` });
    } else if ((match = new RegExp(`^alter\\s+table\\s+(?:if\\s+exists\\s+)?(?:only\\s+)?${IDENT}\\s+(.*)$`, "i").exec(text))) {
      const table = bare(match[1]);
      const action = match[2];
      let m;
      if ((m = new RegExp(`^rename\\s+to\\s+${IDENT}`, "i").exec(action))) {
        findings.push({ kind: "reference", name: table, message: `renames table ${table} to ${bare(m[1])}` });
      } else if ((m = new RegExp(`^rename\\s+(?:column\\s+)?${IDENT}\\s+to\\s+${IDENT}`, "i").exec(action))) {
        findings.push({ kind: "reference", name: bare(m[1]), message: `renames column ${table}.${bare(m[1])}` });
      }
      for (const part of splitTopLevel(action)) {
        if ((m = new RegExp(`^drop\\s+(?:column\\s+)?(?:if\\s+exists\\s+)?${IDENT}`, "i").exec(part)) &&
          !/^(constraint|primary|foreign|unique|check|index|default)$/i.test(bare(m[1]))) {
          findings.push({ kind: "reference", name: bare(m[1]), message: `drops column ${table}.${bare(m[1])}` });
        } else if (/^add\s+(?:column\s+)?(?!constraint\b|primary\b|foreign\b|unique\b|check\b)/i.test(part) &&
          /\bnot\s+null\b/i.test(columnClauses(part)) && !/\bdefault\b|\bgenerated\b/i.test(columnClauses(part))) {
          findings.push({ kind: "not-null", name: table, message: `adds a NOT NULL column to ${table} without a DEFAULT` });
        } else if (/^alter\s+(?:column\s+)?\S+\s+set\s+not\s+null\b/i.test(part)) {
          findings.push({ kind: "not-null", name: table, message: `sets a column of ${table} NOT NULL` });
        }
      }
    }
    for (const finding of findings.splice(before)) {
      const created = createdAt.get(finding.name.toLowerCase());
      if (!(finding.kind === "reference" && created !== undefined && created < index)) findings.push(finding);
    }
  }
  return findings;
}

/** The column definition with quoted text, and the parentheses of CHECK and DEFAULT (...), blanked out. */
function columnClauses(part) {
  let out = "";
  let depth = 0;
  for (let i = 0; i < part.length; i += 1) {
    const ch = part[i];
    if (ch === "'" || ch === '"' || ch === "`") {
      let j = i + 1;
      while (j < part.length && !(part[j] === ch && part[j + 1] !== ch)) j += part[j] === ch ? 2 : 1;
      out += depth ? " " : " Q ";
      i = j;
    } else if (ch === "(") {
      if (depth === 0) out += " ( ";
      depth += 1;
    } else if (ch === ")") {
      depth -= 1;
      if (depth === 0) out += " ) ";
    } else if (depth === 0) {
      out += ch;
    }
  }
  return out.replace(/\bcheck\s*\(\s*\)/gi, " ");
}

/** Splits a comma-separated ALTER action list, ignoring commas inside parentheses and quotes. */
function splitTopLevel(text) {
  const parts = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < text.length; i += 1) {
    if (text[i] === "'" || text[i] === '"' || text[i] === "`") {
      const quote = text[i];
      i += 1;
      while (i < text.length && !(text[i] === quote && text[i + 1] !== quote)) i += text[i] === quote ? 2 : 1;
    } else if (text[i] === "(") depth += 1;
    else if (text[i] === ")") depth -= 1;
    else if (text[i] === "," && depth === 0) {
      parts.push(text.slice(start, i).trim());
      start = i + 1;
    }
  }
  parts.push(text.slice(start).trim());
  return parts;
}

const EXCLUDED = [
  ":(exclude,glob)**/migrations*/**",
  ":(exclude,glob)**/*.sql",
  ":(exclude,glob)**/*.md",
  ":(exclude,glob)**/*.lock",
  ":(exclude,glob)**/package-lock.json",
  ":(exclude,glob)**/pnpm-lock.yaml",
];

/** True when tracked code at `rev`, outside migrations and docs, names the identifier. */
function referencedAt(rev, name) {
  try {
    execFileSync("git", ["grep", "-q", "-I", "-i", "-w", "-F", "-e", name, rev, "--", ".", ...EXCLUDED], { stdio: "ignore" });
    return true;
  } catch (error) {
    if (error.status === 1) return false;
    throw error;
  }
}

function run(base, dirs) {
  const changed = execFileSync("git", ["diff", "--name-only", "--diff-filter=AMR", `${base}...HEAD`, "--", ...dirs], {
    encoding: "utf8",
  })
    .split("\n")
    .filter((file) => file.endsWith(".sql"));
  let failed = false;
  for (const file of changed) {
    for (const finding of inspect(fs.readFileSync(file, "utf8"))) {
      let reason = "";
      if (finding.kind === "not-null") {
        reason = "the previous release keeps writing rows without it";
      } else if (referencedAt(base, finding.name)) {
        reason = `the live release (${base.slice(0, 12)}) still uses "${finding.name}"; stop using it in one release and drop it in the next`;
      } else if (referencedAt("HEAD", finding.name)) {
        reason = `this change still uses "${finding.name}"`;
      }
      if (reason) {
        failed = true;
        console.log(`::error file=${file}::${file} ${finding.message}, which is not rollback-safe: ${reason}. Add a DEFAULT, or split it into expand then contract releases. A reviewed exception takes a "-- rollback-safe: <reason>" comment on the statement.`);
      }
    }
  }
  console.log(failed ? "Not rollback-safe." : `Checked ${changed.length} migration file(s): rollback-safe.`);
  return failed ? 1 : 0;
}

module.exports = { parseStatements, inspect };

if (require.main === module) {
  const [base, ...dirs] = process.argv.slice(2);
  if (!/^[0-9a-f]{7,40}$/.test(base || "")) {
    console.error("usage: check-migration-safety.cjs <base-sha> [migration-dir ...]");
    process.exit(2);
  }
  process.exit(run(base, dirs.length ? dirs : ["migrations/"]));
}
