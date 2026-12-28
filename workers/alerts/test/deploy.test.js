import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const alerts = fileURLToPath(new URL("..", import.meta.url));
const COMMIT = "c".repeat(40);
const STATE = "b48c77e4-0000-4000-8000-000000000001";

// Runs tools/deploy.sh with a stand-in for Wrangler that writes down each command.
function deploy(t, { active = "old", tag = "", migrate = 0, live = false } = {}) {
  const root = mkdtempSync(join(tmpdir(), "alerts-deploy-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const folder = join(root, "workers/alerts");
  const bin = join(root, "workers/s3-bridge/node_modules/.bin");
  mkdirSync(bin, { recursive: true });
  for (const name of ["src", "tools", "migrations", "package.json", "package-lock.json", "wrangler.toml"]) {
    cpSync(join(alerts, name), join(folder, name), { recursive: true });
  }
  const git = (...args) => execFileSync("git", ["-c", "user.name=test", "-c", "user.email=test@example.invalid", ...args], { cwd: root, encoding: "utf8" });
  git("init", "-q");
  git("add", "workers/alerts");
  git("commit", "-qm", "test");
  const paths = ["src", "tools", "package.json", "package-lock.json", "wrangler.toml"].map((name) => `workers/alerts/${name}`);
  const revision = execFileSync("sha256sum", { input: git("ls-tree", "-r", "HEAD", "--", ...paths), encoding: "utf8" }).split(" ")[0];
  const pool = "d".repeat(32);
  const version = (message, versionTag) => ({
    annotations: { "workers/message": message, "workers/tag": versionTag },
    resources: { bindings: [
      { type: "d1", name: "STATE", id: STATE },
      { type: "hyperdrive", name: "CATALOG_PG_R", id: pool },
      { type: "plain_text", name: "ALERT_FROM", text: "alerts@example.invalid" },
    ] },
  });
  writeFileSync(join(root, "s3.json"), JSON.stringify(version(`ci 7.1 ${COMMIT}`)));
  writeFileSync(join(root, "alerts.json"), JSON.stringify(version(live ? `ci 6.1 x alerts=${revision}` : "older", tag)));
  writeFileSync(join(bin, "wrangler"), `#!/usr/bin/env bash
root=${root}; id=${active}
case "$*" in
  "deployments status --name velmora-s3"*) echo '{"versions":[{"version_id":"s3","percentage":100}]}' ;;
  "deployments status"*) echo "{\\"versions\\":[{\\"version_id\\":\\"$id\\",\\"percentage\\":100}]}" ;;
  "versions view s3"*) cat "$root/s3.json" ;;
  "versions view"*) cat "$root/alerts.json" ;;
  "d1 migrations apply"*) echo "$*" >> "$root/log"; cp wrangler.deploy.toml "$root/used.toml"; exit ${migrate} ;;
  deploy*) echo deploy >> "$root/log"; exit 1 ;;
  *) echo "$*" >> "$root/log" ;;
esac
`, { mode: 0o755 });
  writeFileSync(join(bin, "npm"), "#!/usr/bin/env bash\n", { mode: 0o755 });
  writeFileSync(join(bin, "curl"), `#!/usr/bin/env bash\necho '{"success":true,"result":{"observability":null}}'\n`, { mode: 0o755 });
  const run = spawnSync("bash", ["tools/deploy.sh"], {
    cwd: folder,
    encoding: "utf8",
    env: {
      PATH: `${bin}:${process.env.PATH}`, CLOUDFLARE_API_TOKEN: "t", CLOUDFLARE_ACCOUNT_ID: "a", GITHUB_RUN_ID: "7", GITHUB_SHA: COMMIT,
      S3_RUN_ATTEMPT: "1", ALERTS_INGEST_URL: "https://alerts.example.invalid", VELMORA_HYPERDRIVE_READ_ID: pool, CHECKED_ALERTS_VERSION: "old",
    },
  });
  const read = (name) => (existsSync(join(root, name)) ? readFileSync(join(root, name), "utf8") : "");
  return { status: run.status, output: run.stdout + run.stderr, log: read("log").split("\n").slice(0, -1), config: read("used.toml"), left: existsSync(join(folder, "wrangler.deploy.toml")) };
}
const APPLY = "d1 migrations apply velmora-alerts --remote --config wrangler.deploy.toml --env ";

test("a deploy applies the migrations to the live database before it uploads the Worker", (t) => {
  const run = deploy(t);
  assert.deepEqual(run.log.slice(0, 2), [APPLY, "deploy"], run.output);
  assert.match(run.config, new RegExp(`^database_id = "${STATE}"$`, "m"));
  assert.equal(run.left, false, "the rendered config stays behind");
});

test("a deploy applies the migrations when the Worker itself did not change", (t) => {
  const run = deploy(t, { live: true });
  assert.equal(run.status, 0, run.output);
  assert.deepEqual(run.log, [APPLY]);
  assert.equal(run.left, false, "the rendered config stays behind");
});

test("a failed migration stops the deploy", (t) => {
  const run = deploy(t, { migrate: 1 });
  assert.notEqual(run.status, 0);
  assert.deepEqual(run.log, [APPLY]);
});

test("no migration runs under a version that the live check did not see", (t) => {
  const run = deploy(t, { active: "other" });
  assert.notEqual(run.status, 0);
  assert.deepEqual(run.log, []);
  assert.match(run.output, /changed since the migrations were checked/);
  // A rerun after this commit went live is fine: its migrations are applied.
  const rerun = deploy(t, { active: "other", tag: COMMIT, live: true });
  assert.equal(rerun.status, 0, rerun.output);
  assert.deepEqual(rerun.log, [APPLY]);
});
