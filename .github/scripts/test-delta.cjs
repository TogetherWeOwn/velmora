const MARKER = "<!-- test-delta -->";
const NET_CASES_TO_REPORT = 8;
const NET_LINES_TO_REPORT = 150;
const TEST_FILE = /(?:^|\/)tests?\/.*\.(?:rs|js|mjs)$|_test\.rs$|(?:^|\/)test_[^\/]*\.py$/;
const TEST_CASE = /^\s*(?:#\[(?:tokio::)?test\b|test\(|def test_)/;
const isBrowserTest = (path) => path.includes(".browser.test.");

function kindOf(path) {
  if (isBrowserTest(path)) return "browser";
  if (path.startsWith("workers/s3-bridge/") || path.includes(".integration.")) return "server";
  return "unit";
}

function countTestDelta(diff) {
  const kinds = { browser: 0, server: 0, unit: 0 };
  const newTestFiles = [];
  const newBrowserFiles = [];
  let netLines = 0;
  let path = null;
  let file = null;
  const flush = () => {
    if (!file) return;
    if (file.isNewTest && TEST_FILE.test(file.target)) newTestFiles.push(file.target);
    if (file.isNewBrowser && isBrowserTest(file.target)) newBrowserFiles.push(file.target);
  };
  for (const line of diff.split("\n")) {
    if (line.startsWith("diff --git ")) {
      flush();
      path = null;
      file = {
        target: line.replace(/^diff --git a\/\S+ b\//, ""),
        isNewTest: false,
        isNewBrowser: false,
      };
      continue;
    }
    if (line.startsWith("new file mode") && file) {
      file.isNewTest = true;
      file.isNewBrowser = true;
    }
    if (line.startsWith("rename from ") && file) {
      const source = line.slice(12);
      file.isNewTest = !TEST_FILE.test(source);
      file.isNewBrowser = !isBrowserTest(source);
    }
    if (line.startsWith("--- ")) {
      const source = line.slice(4).replace(/^a\//, "");
      path = TEST_FILE.test(source) ? source : null;
      continue;
    }
    if (line.startsWith("+++ ")) {
      const target = line.slice(4).replace(/^b\//, "");
      if (target !== "/dev/null") path = TEST_FILE.test(target) ? target : null;
      continue;
    }
    if (line.startsWith("new file mode") || !path) continue;
    const sign = line[0] === "+" ? 1 : line[0] === "-" ? -1 : 0;
    if (sign !== 0) {
      netLines += sign;
      if (TEST_CASE.test(line.slice(1))) kinds[kindOf(path)] += sign;
    }
  }
  flush();
  return {
    kinds,
    net: kinds.browser + kinds.server + kinds.unit,
    netLines,
    newTestFiles,
    newBrowserFiles,
  };
}

function render(delta) {
  if (
    delta.net < NET_CASES_TO_REPORT &&
    delta.netLines < NET_LINES_TO_REPORT &&
    delta.newTestFiles.length === 0 &&
    delta.newBrowserFiles.length === 0
  ) {
    return null;
  }
  const signed = (n) => (n > 0 ? `+${n}` : String(n));
  const lines = [
    MARKER,
    `This PR changes the test suite by **${signed(delta.net)} test cases** ` +
      `(browser ${signed(delta.kinds.browser)}, unit ${signed(delta.kinds.unit)}, server ${signed(delta.kinds.server)}; ${signed(delta.netLines)} test lines).`,
  ];
  if (delta.newBrowserFiles.length > 0) {
    lines.push(
      "",
      `New browser test files: ${delta.newBrowserFiles.map((file) => `\`${file}\``).join(", ")}.`,
      "Each browser test file costs CI seconds of module loading before its first test runs; a unit test costs milliseconds.",
    );
  }
  const otherNewTestFiles = delta.newTestFiles.filter(
    (file) => !delta.newBrowserFiles.includes(file),
  );
  if (otherNewTestFiles.length > 0) {
    lines.push(
      "",
      `New test files: ${otherNewTestFiles.map((file) => `\`${file}\``).join(", ")}.`,
      "Extend an existing test file before adding a standalone file for a single fix.",
    );
  }
  lines.push(
    "",
    "Proof of a fix is not automatically a permanent CI test—keep new tests only when they clear the keep bar in [Testing](https://github.com/TogetherWeOwn/velmora/blob/main/docs/internals/15_testing.md).",
  );
  return lines.join("\n");
}

module.exports = { MARKER, countTestDelta, render };
