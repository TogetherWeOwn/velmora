const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const { test } = require("node:test");

for (const directory of ["workers/alerts", "workers/telemetry", "apps/console", "workers/s3-bridge"]) {
  test(`${directory} production Workers Issues settings`, () => {
    const path = join(__dirname, "../..", directory, "wrangler.toml");
    const obs = JSON.parse(execFileSync("python3", ["-I", "-c",
      'import json, sys, tomllib; print(json.dumps(tomllib.load(sys.stdin.buffer)["observability"]))',
    ], { input: readFileSync(path) }));
    if (directory === "apps/console" || directory === "workers/s3-bridge") {
      assert.equal(obs.logs.enabled, false);
      assert.equal(obs.traces.enabled, false);
    }
    // Issues retains paths, including the bucket and object name on S3.
    assert.equal(obs.issues?.enabled ?? false, directory !== "workers/s3-bridge");
  });
}
