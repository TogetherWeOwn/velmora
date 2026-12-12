const assert = require("node:assert/strict");
const { test } = require("node:test");
const { longBlocks } = require("./check-comment-length.cjs");

const diff = (path, start, lines) => [`+++ b/${path}`, `@@ -0,0 +${start},${lines.length} @@`, ...lines.map((l) => `+${l}`)].join("\n");
const found = (d) => longBlocks(d).map((f) => `${f.path}:${f.line}:${f.length}`);

test("a new comment block over four lines is flagged where it starts", () => {
  assert.deepEqual(found(diff("crates/a/src/lib.rs", 10, ["fn a() {}", ...Array(5).fill("    // why"), "fn b() {}"])), [
    "crates/a/src/lib.rs:11:5",
  ]);
  assert.deepEqual(found(diff("ci.yml", 1, Array(6).fill("# step"))), ["ci.yml:1:6"]);
  assert.deepEqual(found(diff("a.js", 3, ["/**", " * one", " * two", " * three", " */"])), ["a.js:3:5"]);
});

test("four lines, split blocks, shebangs and other files pass", () => {
  assert.deepEqual(found(diff("a.rs", 1, Array(4).fill("/// doc"))), []);
  assert.deepEqual(found(diff("a.rs", 1, ["// a", "// b", "// c", "let x = 1;", "// d", "// e"])), []);
  assert.deepEqual(found(diff("run.sh", 1, ["#!/usr/bin/env bash", "# a", "# b", "# c", "# d"])), []);
  assert.deepEqual(found(diff("docs/a.md", 1, Array(9).fill("# heading"))), []);
  assert.deepEqual(found(diff("vendor/x/src/lib.rs", 1, Array(9).fill("// upstream"))), []);
  assert.deepEqual(found(diff(".github/ISSUE_TEMPLATE/bug.yml", 1, Array(9).fill("      # Heading"))), []);
});

test("expression lines and added lines that look like headers are code", () => {
  assert.deepEqual(found(diff("a.rs", 1, ["let x = a", ...Array(5).fill("    * b")])), []);
  assert.deepEqual(found(diff("a.rs", 1, ["++ i;", ...Array(5).fill("// why")])), ["a.rs:2:5"]);
});

test("editing one line of an existing long block passes", () => {
  const edit = ["+++ b/a.rs", "@@ -12 +12 @@", "-// old wording", "+// new wording"].join("\n");
  assert.deepEqual(found(edit), []);
});
