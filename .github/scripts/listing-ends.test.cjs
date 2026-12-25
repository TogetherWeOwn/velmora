const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const { test } = require("node:test");

const root = join(__dirname, "../..");
const helper = /^(?:export )?function (?:nextPage|nextCursor)\(.*?^}/gms;
const field = /\bIsTruncated\b|\.truncated\b|\.cursor\b|\bNext(?:ContinuationToken|\w*Marker)\b/;

// A page can say that there is more and name no next page. That is not the end of the listing.
function ownEnds(path, text) {
  const lines = text.replace(helper, (found) => "\n".repeat(found.split("\n").length - 1)).split("\n");
  return lines.flatMap((line, i) => (field.test(line.replace(/nextPage\(.*\)/, "")) ? [`${path}:${i + 1}: ${line.trim()}`] : []));
}

test("the lines that #213 and #524 fixed are refused", () => {
  assert.equal(ownEnds("a.js", "cursor = page.truncated ? page.cursor : undefined;").length, 1);
  assert.equal(ownEnds("a.js", 'truncated: text(top, "IsTruncated") === "true",\nnext: text(top, "NextContinuationToken") || null,').length, 2);
});

test("only nextCursor() and nextPage() read the end of a page", () => {
  const paths = execFileSync("git", ["ls-files", "--", "apps/*.js", "workers/*.js", "workers/*.mjs"], { cwd: root, encoding: "utf8" });
  const sources = paths.split("\n").filter((path) => path && !/(^|\/)tests?\/|\.test\./.test(path));
  assert.ok(sources.length > 10, `only ${sources.length} sources`);
  const found = sources.flatMap((path) => ownEnds(path, readFileSync(join(root, path), "utf8")));
  assert.deepEqual(found, [], "use nextCursor() for R2 or nextPage() for S3 XML: they throw when a page has more but names no next one");
});
