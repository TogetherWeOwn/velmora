#!/usr/bin/env node
"use strict";

// node .github/scripts/check-comment-length.cjs <git diff args>, e.g. "$BASE...HEAD" or --cached

const { execFileSync } = require("node:child_process");

const MAX_LINES = 4;
const SLASH = /\.(rs|js|mjs|cjs|ts)$/;
const HASH = /(\.(py|sh|ya?ml|toml)|(^|\/)Makefile)$/;
// Issue templates hold Markdown in YAML block scalars, where `#` starts a heading.
const SKIP = /(^|\/)(vendor|testdata|fixtures|ISSUE_TEMPLATE)\//;

function longBlocks(diff) {
  const findings = [];
  let path = null;
  let inHunk = false;
  let inBlock = false;
  let next = 0;
  let run = [];
  const flush = () => {
    if (run.length > MAX_LINES) findings.push({ path, line: run[0], length: run.length });
    run = [];
  };
  // A `* ` line counts only inside a `/*` block this diff opened; elsewhere it may be an expression.
  const isComment = (text) => {
    if (!SLASH.test(path)) return /^\s*#(?!!)/.test(text);
    const t = text.trimStart();
    if (inBlock) {
      inBlock = !t.includes("*/");
      return true;
    }
    if (t.startsWith("/*")) {
      inBlock = !t.slice(2).includes("*/");
      return true;
    }
    return t.startsWith("//");
  };
  for (const line of diff.split("\n")) {
    if (line.startsWith("diff --git ")) {
      flush();
      inHunk = false;
    } else if (!inHunk && line.startsWith("+++ ")) {
      const name = line.slice(4).replace(/^b\//, "");
      path = (SLASH.test(name) || HASH.test(name)) && !SKIP.test(name) ? name : null;
    } else if (line.startsWith("@@")) {
      flush();
      inHunk = true;
      inBlock = false;
      next = Number(/\+(\d+)/.exec(line)[1]);
    } else if (inHunk && line.startsWith("+") && path) {
      if (isComment(line.slice(1))) run.push(next);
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
