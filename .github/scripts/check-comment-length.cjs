#!/usr/bin/env node
"use strict";

// node .github/scripts/check-comment-length.cjs <git diff args>, e.g. "$BASE...HEAD" or --cached

const { execFileSync } = require("node:child_process");

const MAX_LINES = 4;
const SLASH = /\.(rs|js|mjs|cjs|ts)$/;
const HASH = /(\.(py|sh|ya?ml|toml)|(^|\/)Makefile)$/;
const SKIP = /(^|\/)(vendor|testdata|fixtures)\//;

function isComment(path, line) {
  if (SLASH.test(path)) return /^\s*(\/\/|\/\*|\*\/|\*(\s|$))/.test(line);
  return /^\s*#(?!!)/.test(line);
}

function longBlocks(diff) {
  const findings = [];
  let path = null;
  let next = 0;
  let run = [];
  const flush = () => {
    if (run.length > MAX_LINES) findings.push({ path, line: run[0], length: run.length });
    run = [];
  };
  for (const line of diff.split("\n")) {
    if (line.startsWith("+++ ")) {
      flush();
      const name = line.slice(4).replace(/^b\//, "");
      path = (SLASH.test(name) || HASH.test(name)) && !SKIP.test(name) ? name : null;
    } else if (line.startsWith("@@")) {
      flush();
      next = Number(/\+(\d+)/.exec(line)[1]);
    } else if (line.startsWith("+") && path) {
      if (isComment(path, line.slice(1))) run.push(next);
      else flush();
      next += 1;
    }
  }
  flush();
  return findings;
}

module.exports = { longBlocks };

if (require.main === module) {
  const args = process.argv.slice(2);
  if (args.length === 0) {
    console.error("usage: check-comment-length.cjs <git diff args>");
    process.exit(2);
  }
  const diff = execFileSync("git", ["diff", "-U0", "--no-color", "--no-ext-diff", "--diff-filter=AMR", ...args], {
    encoding: "utf8",
    maxBuffer: 1 << 30,
  });
  const findings = longBlocks(diff);
  for (const f of findings) {
    console.error(
      `${f.path}:${f.line}: adds a ${f.length}-line comment block; AGENTS.md allows 1-${MAX_LINES} lines. ` +
        "Delete it, put the reason in a name, a type or a test, or link the issue that explains it.",
    );
  }
  process.exit(findings.length ? 1 : 0);
}
