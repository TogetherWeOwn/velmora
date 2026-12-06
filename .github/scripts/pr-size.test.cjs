// Rules for pr-size.cjs that need no GitHub access (node --test, no dependencies).
const assert = require("node:assert/strict");
const { test } = require("node:test");
const { classify, resolveSizeLabel, sumNumstat } = require("./pr-size.cjs");

test("sumNumstat adds insertions and deletions and counts binary files as zero", () => {
  assert.equal(sumNumstat("3\t2\ta.ts\n-\t-\tlogo.png\n10\t0\tb.ts\n"), 15);
  assert.equal(sumNumstat(""), 0);
});

test("resolveSizeLabel uses the 10/30/100/500/1000 thresholds", () => {
  const cases = [
    [0, "size:XS"],
    [9, "size:XS"],
    [10, "size:S"],
    [29, "size:S"],
    [30, "size:M"],
    [99, "size:M"],
    [100, "size:L"],
    [499, "size:L"],
    [500, "size:XL"],
    [999, "size:XL"],
    [1000, "size:XXL"],
  ];
  for (const [lines, label] of cases)
    assert.equal(resolveSizeLabel(lines), label, `${lines} lines`);
});

test("classify drops test lines from mixed PRs and keeps them in test-only PRs", () => {
  assert.deepEqual(classify(20, 220), {
    testChangedLines: 200,
    changedLines: 20,
    label: "size:S",
    classification: "test lines excluded",
  });
  assert.deepEqual(classify(0, 150), {
    testChangedLines: 150,
    changedLines: 150,
    label: "size:L",
    classification: "test-only PR",
  });
  assert.equal(classify(0, 0).classification, "no line changes");
  assert.equal(classify(40, 40).classification, "all non-test changes");
});
