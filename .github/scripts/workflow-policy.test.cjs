const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const { readdirSync, readFileSync } = require("node:fs");
const { join } = require("node:path");
const { test } = require("node:test");

const dir = join(__dirname, "..", "workflows");
const workflows = readdirSync(dir)
  .filter((f) => /\.ya?ml$/.test(f))
  .map((f) => ({
    file: f,
    text: readFileSync(join(dir, f), "utf8").replace(/^\s*#.*\n/gm, ""),
  }));

function jobs(text) {
  const body = text.split(/^jobs:\n/m)[1] ?? "";
  const found = {};
  for (const block of body.split(/^(?=  [\w-]+:\n)/m)) {
    const name = /^  ([\w-]+):\n/.exec(block)?.[1];
    if (name) found[name] = block;
  }
  return found;
}

const header = (block) => block.split(/^ {4}steps:\n/m)[0];
const steps = (block) => block.split(/^ {6}- /m).slice(1);
const canWrite = (block) =>
  /contents: write|write-all|create-github-app-token|packages: write/.test(block);
const runsProjectCode = (block) =>
  /setup-ci-deps|setup-vp@|\b(?:vp|pnpm|npm|npx|yarn|bun|cargo|uv|pip|poetry|go|make) (?:install|i|ci|run|build|test|exec|sync|get|generate)\b/.test(
    block,
  );

for (const { file, text } of workflows) {
  test(`${file}: third-party actions are pinned to a full commit SHA`, () => {
    for (const m of text.matchAll(/^\s*-?\s*uses:\s*([^\s#]+)/gm)) {
      const ref = m[1];
      // ./ and $/ are actions in this repository; $/ reads them at the workflow's own commit.
      if (ref.startsWith("./") || ref.startsWith("$/") || ref.startsWith("docker://")) continue;
      assert.match(ref, /@[0-9a-f]{40}$/, `${ref} is not pinned to a commit SHA`);
    }
  });

  test(`${file}: permissions are declared, at the top or on every job`, () => {
    if (/^permissions:/m.test(text)) return;
    for (const [name, block] of Object.entries(jobs(text))) {
      assert.match(header(block), /^ {4}permissions:/m, `${name} has no permissions block`);
    }
  });

  test(`${file}: secrets reach steps, never the whole workflow or job`, () => {
    const top = text.split(/^jobs:\n/m)[0];
    assert.doesNotMatch(top, /secrets\./, "workflow-level env holds a secret");
    for (const [name, block] of Object.entries(jobs(text))) {
      if (/^ {4}uses: /m.test(block)) continue; // reusable workflow call passes secrets: explicitly
      const env = /^ {4}env:\n((?: {6}.*\n)*)/m.exec(header(block))?.[1] ?? "";
      assert.doesNotMatch(env, /secrets\./, `${name} puts a secret in job-level env`);
    }
  });

  test(`${file}: no job both holds a write token and installs or runs project code`, () => {
    for (const [name, block] of Object.entries(jobs(text))) {
      if (/^ {4}uses: /m.test(block)) continue;
      assert.ok(!(canWrite(block) && runsProjectCode(block)), `${name} can write and runs code`);
    }
  });

  if (/^\s*pull_request_target:/m.test(text)) {
    test(`${file}: pull_request_target never checks out the pull request's code`, () => {
      assert.doesNotMatch(
        text,
        /ref:\s*\$\{\{\s*github\.event\.pull_request\.head\.(?:sha|ref)/,
        "pull_request_target runs with secrets; checking out the PR head runs untrusted code with them",
      );
    });
  }
}

// Rust commands that can run a compiler rust-toolchain.toml does not name. `rustup default` is one:
// the file outranks it, so a minimum-version job that used it would test the pinned release.
function unpinnedRust(text) {
  const allowed =
    /^rustup (?:toolchain install(?: (?:1\.89|1\.91|"\$version"))?|override set (?:1\.89|1\.91))(?= --| <|$)/;
  const moving = /\b(?:stable|beta|nightly)\b/;
  const found = [];
  for (const line of text.replace(/\\\n\s*/g, "").split("\n")) {
    for (const [command] of line.matchAll(/\brustup\s[^;&|]*/g)) {
      const words = command.trim().replace(/\s+/g, " ");
      if (!allowed.test(words) || moving.test(words)) found.push(words);
    }
    const selector = /\+(?:stable|beta|nightly)\b|RUSTUP_TOOLCHAIN.*|uses:.*rust-toolchain.*/.exec(line);
    if (selector) found.push(selector[0]);
  }
  return found;
}

test("Rust: rust-toolchain.toml names one exact release", () => {
  const pin = readFileSync(join(__dirname, "..", "..", "rust-toolchain.toml"), "utf8");
  assert.match(pin, /^channel = "1\.\d+\.\d+"$/m);
});

test("Rust: workflows and actions install only that release or a minimum version", () => {
  const actionsDir = join(__dirname, "..", "actions");
  const actions = readdirSync(actionsDir, { recursive: true })
    .filter((f) => /action\.ya?ml$/.test(f))
    .map((f) => ({
      file: f,
      text: readFileSync(join(actionsDir, f), "utf8").replace(/^\s*#.*\n/gm, ""),
    }));
  assert.ok(actions.length > 0);
  for (const { file, text } of [...workflows, ...actions]) {
    assert.deepEqual(unpinnedRust(text), [], `${file} selects Rust outside rust-toolchain.toml`);
  }
});

test("Rust: the check finds each way to a release that moves", () => {
  for (const bad of [
    "rustup toolchain install stable --profile minimal",
    "rustup toolchain install --profile minimal stable",
    "rustup toolchain install \\\n            stable",
    "rustup install nightly",
    "rustup toolchain install 1.100.1",
    "rustup default 1.91",
    "rustup update",
    "true && rustup override set stable",
    "cargo +stable build",
    "RUSTUP_TOOLCHAIN: stable",
    "uses: dtolnay/rust-toolchain@0123456789012345678901234567890123456789",
  ]) {
    assert.equal(unpinnedRust(`        run: ${bad}\n`).length, 1, bad);
  }
  for (const good of [
    "rustup toolchain install --no-self-update",
    "rustup toolchain install 1.91 --profile minimal --component clippy",
    'rustup toolchain install "$version" --profile minimal < /dev/null',
    "rustup override set 1.89",
  ]) {
    assert.deepEqual(unpinnedRust(`          ${good}\n`), [], good);
  }
});

const ci = workflows.find(({ file }) => file === "ci.yml").text;

test("ci.yml: Check, the one check main requires, needs every other job", () => {
  const { check, ...rest } = jobs(ci);
  assert.match(check, /^ {4}name: Check$/m);
  const needs = /^ {4}needs: \[(.*)\]$/m.exec(check)[1].split(", ");
  assert.deepEqual([...needs].sort(), Object.keys(rest).sort());
});

test("ci.yml: CI runs pull requests' code, so it takes no repository secret", () => {
  assert.doesNotMatch(ci, /secrets\./);
});

test("ci.yml: the secret scan reads the whole history", () => {
  const scan = Object.values(jobs(ci)).filter((block) => /gitleaks/.test(block));
  assert.equal(scan.length, 1);
  assert.match(scan[0], /fetch-depth: 0/);
});

test("every job that checks out code does not keep the token unless it pushes", () => {
  for (const { file, text } of workflows) {
    for (const [name, block] of Object.entries(jobs(text))) {
      for (const step of steps(block)) {
        if (!/uses: actions\/checkout@/.test(step)) continue;
        if (/persist-credentials: true/.test(step)) {
          assert.ok(canWrite(block), `${file} ${name} keeps checkout credentials but never writes`);
        }
      }
    }
  }
});

// Runs the real console gate and commit-status scripts, as if S3 and alerts had deployed.
async function consoleRelease({ missing, superseded = false, promotion = "success" }) {
  const deploy = jobs(workflows.find(({ file }) => file === "deploy-production.yml").text);
  const gate = steps(deploy["deploy-console"]).find((step) => step.startsWith("id: gate\n"));
  const [gateEnv, gateScript] = gate.split("        run: |\n");
  const statusScript = deploy["publish-status"].split("          script: |\n")[1];
  const tip = superseded ? "newer" : "this";

  const env = { PATH: process.env.PATH, GITHUB_SHA: "this", GITHUB_REPOSITORY: "owner/repo" };
  for (const [, name, checks] of gateEnv.matchAll(/^ {10}(\w+): \$\{\{ (.+) \}\}$/gm)) {
    env[name] = String(!checks.split(" && ").includes(`secrets.${missing} != ''`));
  }
  const harness = `git() { printf '${tip}\\trefs/heads/main\\n'; }
    GITHUB_STEP_SUMMARY=/dev/null GITHUB_OUTPUT=$(mktemp)
    trap 'cat "$GITHUB_OUTPUT" >&2; rm "$GITHUB_OUTPUT"' EXIT\n`;
  const run = spawnSync("bash", ["-c", harness + gateScript], { encoding: "utf8", env });
  const outputs = Object.fromEntries(run.stderr.trim().split("\n").map((line) => line.split("=")));
  const job = run.status !== 0 ? "failure" : outputs.run ? promotion : "success";

  let status;
  const rest = {
    repos: {
      getBranch: async () => ({ data: { commit: { sha: tip } } }),
      createCommitStatus: async (sent) => (status = sent),
    },
    actions: { listWorkflowRuns: async () => ({ data: { total_count: 1 } }) },
  };
  const needs = {
    DEPLOY_RESULT: "success",
    DEPLOY_DEPLOYED: "true",
    ALERTS_RESULT: "success",
    ALERTS_DEPLOYED: "true",
    CONSOLE_RESULT: job,
    CONSOLE_DEPLOYED: outputs.run && job === "success" ? "true" : "",
    CONSOLE_SKIPPED: outputs.skipped ?? "",
  };
  const AsyncFunction = (async () => {}).constructor;
  await new AsyncFunction("process", "github", "context", statusScript)(
    { env: needs },
    { rest },
    { repo: { owner: "owner", repo: "repo" }, sha: "this" },
  );
  return { job, log: run.stdout, state: status.state, description: status.description };
}

test("deploy-production.yml: a missing console setting fails the release", async () => {
  const settings = [
    "CONSOLE_SMOKE_ACCESS_CLIENT_ID",
    "CONSOLE_SMOKE_ACCESS_CLIENT_SECRET",
    "VELMORA_WEB_ANALYTICS_TOKEN",
  ];
  for (const missing of settings) {
    const release = await consoleRelease({ missing });
    assert.deepEqual([release.job, release.state], ["failure", "failure"], missing);
    assert.match(release.description, /console not promoted \(required setting missing\)/);
    assert.deepEqual(settings.filter((name) => release.log.includes(name)), [missing]);

    const superseded = await consoleRelease({ missing, superseded: true });
    assert.deepEqual([superseded.job, superseded.state], ["success", "success"], missing);
    assert.match(superseded.description, /^Superseded/);
  }
  const promoted = await consoleRelease({});
  assert.deepEqual([promoted.job, promoted.state], ["success", "success"]);
  const failed = await consoleRelease({ promotion: "failure" });
  assert.deepEqual([failed.job, failed.state], ["failure", "failure"]);
  assert.doesNotMatch(failed.description, /setting missing/);
});
