const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } = require("node:fs");
const { tmpdir } = require("node:os");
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

const workflow = (file) => workflows.find((w) => w.file === file).text;
// A shell other than bash can skip a script and still succeed.
const otherShell = (text) => /^ *["']?shell["']?\s*:(?! *bash *$)/m.test(text);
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
    assert.doesNotMatch(top, /\$\{\{(?:(?!\}\}).)*\bsecrets\b/i, "workflow-level env holds a secret");
    for (const [name, block] of Object.entries(jobs(text))) {
      if (/^ {4}uses: /m.test(block)) continue; // reusable workflow call passes secrets: explicitly
      const env = /^ {4}env:\n((?: {6}.*\n)*)/m.exec(header(block))?.[1] ?? "";
      assert.doesNotMatch(env, /\$\{\{(?:(?!\}\}).)*\bsecrets\b/i, `${name} puts a secret in job-level env`);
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

const ci = workflows.find(({ file }) => file === "ci.yml").text;

test("ci.yml: Check, the one check main requires, needs every other job", () => {
  const { check, ...rest } = jobs(ci);
  assert.match(check, /^ {4}name: Check$/m);
  const needs = /^ {4}needs: \[(.*)\]$/m.exec(check)[1].split(", ");
  assert.deepEqual([...needs].sort(), Object.keys(rest).sort());
});

test("ci.yml: CI runs pull requests' code, so it takes no repository secret", () => {
  assert.doesNotMatch(ci, /\$\{\{(?:(?!\}\}).)*\bsecrets\b/i);
});

test("ci.yml: the secret scan reads the whole history", () => {
  const scan = Object.values(jobs(ci)).filter((block) => /gitleaks/.test(block));
  assert.equal(scan.length, 1);
  assert.match(scan[0], /fetch-depth: 0/);
});

// The names under `on:`, in any of the forms that GitHub accepts. An inline mapping also returns its inner keys.
function triggers(text) {
  const [, inline, block] = /^["']?on["']?:(.*)\n((?:(?: .*)?\n)*)/m.exec(text);
  const flow = inline.replace(/#.*/, "").trim();
  if (flow) return `${flow}\n${block.replace(/#.*/g, "")}`.match(/\w+/g) ?? [];
  const indent = /^ +/.exec(block)[0];
  return [...block.matchAll(new RegExp(`^${indent}(?:- *)?["']?(\\w+)`, "gm"))].map((m) => m[1]);
}

// A job reaches production through the environment that holds its credentials, or by starting a workflow that does.
// A workflow that names a production deploy counts, however it would start one. A message about it does not.
const reachesProduction = (text) =>
  Object.values(jobs(text)).some((block) =>
    /production|\$\{\{/i.test(/^ {4}environment:(.*\n(?: {6}.*\n)*)/m.exec(block)?.[1] ?? ""),
  ) || /deploy(?:-[\w-]*| )production/i.test(text.replace(/^name:.*$|^ *#.*$|^ *echo "(?:[^"$`]|\$\{?\w)*"(?: >&2)?$/gm, ""));

// These hold a production credential and run on a schedule. None of them publishes code.
const scheduled = {
  // Reads test objects from production.
  "cx-probe.yml": ["schedule", "workflow_dispatch"],
};

test("only a manual run starts a workflow that can reach production", () => {
  const reaching = workflows.filter(({ text }) => reachesProduction(text));
  assert.ok(reaching.some(({ file }) => file === "deploy-production.yml"), "deploy-production.yml is not recognized");
  for (const { file, text } of reaching) {
    assert.deepEqual(triggers(text), scheduled[file] ?? ["workflow_dispatch"], `${file} can reach production without a manual run`);
  }
});

test("the manual-run rule sees every way to name a production deploy", () => {
  for (const command of [
    "gh workflow run deploy-production.yml --ref main",
    "gh workflow run \\\n            deploy-production.yml",
    "gh workflow run --ref main deploy-production.yml",
    "gh workflow run -R o/r 'Deploy production'",
    "gh api -X POST repos/o/r/actions/workflows/deploy-production.yml/dispatches",
    'echo "$(gh workflow run --ref main deploy-production.yml)"',
  ]) {
    assert.equal(reachesProduction(`on: push\njobs:\n  a:\n    steps:\n      - run: |\n            ${command}\n`), true, command);
  }
  assert.equal(reachesProduction('on: push\njobs:\n  a:\n    steps:\n      # deploy-production.yml\n      - run: |\n          echo "Start deploy-production.yml."\n'), false);
});

test("no automatic workflow has a token that can start another workflow", () => {
  const starts = (text) => /actions["']?: *["']?write|write-all/.test(text) || !/^permissions:/m.test(text);
  // Closes issues without an answer; it needs the permission for its own saved state.
  const allowed = ["stale-needs-more-info.yml"];
  const found = workflows.filter(({ file, text }) => starts(text) && triggers(text).some((name) => name !== "workflow_dispatch") && !allowed.includes(file));
  assert.deepEqual(found.map(({ file }) => file), []);
});

test("the manual-run rule sees an automatic trigger in every form", () => {
  for (const on of [
    "on:\n  push:\n    branches:\n      - main\n  workflow_dispatch:\n",
    "on:\n  workflow_dispatch:\n  schedule:\n    - cron: \"17 9 * * *\"\n",
    "on:\n  workflow_run: # after CI\n    workflows: [CI]\n",
    "on:\n  - workflow_dispatch\n  - push\n",
    "on: [push, workflow_dispatch]\n",
    "on: [workflow_dispatch,\n  push]\n",
    "on: [\n  workflow_dispatch, push]\n",
    "on: push\n",
    "on: { push: { branches: [main] } }\n",
  ]) {
    assert.notDeepEqual(triggers(`name: x\n\n${on}\njobs:\n`), ["workflow_dispatch"], on);
  }
  assert.deepEqual(triggers("on:\n  workflow_dispatch:\n    inputs:\n      push:\n        type: string\n\njobs:\n"), [
    "workflow_dispatch",
  ]);
});

test("a run that stops before it deploys leaves the production status of its commit alone", () => {
  const publish = jobs(workflow("deploy-production.yml"));
  assert.match(header(publish["publish-status"]), /^ {4}if: .*needs\.deploy\.outputs\.started == 'true'/m);
  assert.match(header(publish.deploy), /^ {6}started: \$\{\{ steps\.production\.outputs\.started \}\}$/m);
  // The mark comes right before the first step that changes production, so a failed install or check before it is no deploy.
  const all = steps(publish.deploy);
  const mark = all.findIndex((text) => text.includes('run: echo "started=true" >> "$GITHUB_OUTPUT"') && /id: production$/m.test(text));
  assert.equal(mark, all.findIndex((text) => text.includes("telemetry/deploy.py deploy")) - 1);
  assert.doesNotMatch(all[mark], /^ {8}["']?(?:if|continue-on-error)["']?\s*:/m);
});

test("a release stops unless its commit is the head of main with a passed Check", (t) => {
  const bin = mkdtempSync(join(tmpdir(), "release-gate-"));
  t.after(() => rmSync(bin, { recursive: true }));
  writeFileSync(
    join(bin, "gh"),
    '#!/usr/bin/env bash\ncase $2 in\n  */commits/main) cat "$MAIN" ;;\n  */check-runs\\?check_name=Check*) echo "$CHECKS"; [[ -z $NEXT ]] || echo "$NEXT" > "$MAIN" ;;\n  *) exit 1 ;;\nesac\n',
    { mode: 0o755 },
  );
  const sha = "a".repeat(40);
  // `next` is where main moves to while the gate reads the Check.
  const gateWhile = (next, main, ...check_runs) => {
    writeFileSync(join(bin, "main"), main && JSON.stringify({ sha: main }));
    return spawnSync("bash", [join(__dirname, "release-gate.sh")], {
      encoding: "utf8",
      env: {
        PATH: `${bin}:${process.env.PATH}`,
        GITHUB_REPOSITORY: "o/r",
        GITHUB_SHA: sha,
        MAIN: join(bin, "main"),
        NEXT: next && JSON.stringify({ sha: next }),
        CHECKS: JSON.stringify({ check_runs }),
      },
    });
  };
  const gate = (...answers) => gateWhile("", ...answers);
  const passed = { status: "completed", conclusion: "success" };
  assert.equal(gate(sha, passed).status, 0);
  const moved = gate("b".repeat(40), passed);
  assert.equal(moved.status, 1);
  assert.match(moved.stdout, /main is at b{40}/);
  assert.equal(gateWhile("b".repeat(40), sha, passed).status, 1, "main moved while the gate read the Check");
  for (const [name, stopped] of Object.entries({
    failed: gate(sha, { status: "completed", conclusion: "failure" }),
    "still running": gate(sha, { status: "in_progress", conclusion: null }),
    "one of two failed": gate(sha, passed, { status: "completed", conclusion: "failure" }),
    missing: gate(sha),
    "unreadable main": gate("", passed),
  })) {
    assert.notEqual(stopped.status, 0, `a release starts with a Check that is ${name}`);
  }
});

// The gate counts only as a step of its own that always runs and whose failure stops the job.
// `deploy` has checked the commit for the jobs after it, and a merge in between must not leave their Workers behind. A
// rerun of theirs can come much later, so there they check again. `deploy-alert` only reports a failure.
const finishing = ["deploy-alerts", "deploy-console"];

function ungatedJobs(text) {
  return Object.entries(jobs(text))
    .filter(([name, block]) => {
      if (name === "deploy-alert") return false;
      const gateStep = (step) => {
        const always = finishing.includes(name) ? step.replace("        if: needs.deploy.outputs.attempt != github.run_attempt\n", "") : step;
        return /^ {8}run: bash \.github\/scripts\/release-gate\.sh$/m.test(always) && !otherShell(always) && !/^(?: {8})?["']?(?:if|continue-on-error)["']?\s*:/m.test(always);
      };
      const all = steps(block);
      const secret = all.findIndex((step) => /\$\{\{(?:(?!\}\}).)*\bsecrets\b/i.test(step));
      const gate = all.findIndex(gateStep);
      return /^ {4}["']?continue-on-error["']?\s*:/m.test(header(block)) || otherShell(text.split(/^jobs:/m)[0]) || otherShell(header(block)) || (secret >= 0 && (gate < 0 || gate >= secret));
    })
    .map(([name]) => name);
}

test("a later job checks the commit again only when S3 deployed in an earlier attempt", (t) => {
  const all = jobs(workflow("deploy-production.yml"));
  const output = join(mkdtempSync(join(tmpdir(), "attempt-")), "output");
  t.after(() => rmSync(join(output, ".."), { recursive: true }));
  // A rerun of failed jobs keeps the outputs of `deploy`; a full rerun deploys S3 again and records its own attempt.
  const recorded = (attempt) => {
    const step = steps(all["deploy"]).find((text) => /^(?: {8})?id: deployed$/m.test(text));
    const script = /^ {8}run: (.*\n(?: {10}.*\n)*)/m.exec(step)[1].split("\n").find((line) => line.includes("attempt="));
    if (!script) return "";
    writeFileSync(output, "");
    assert.equal(spawnSync("bash", ["-c", script], { env: { ...process.env, GITHUB_RUN_ATTEMPT: attempt, GITHUB_OUTPUT: output } }).status, 0);
    return readFileSync(output, "utf8").trim().replace("attempt=", "");
  };
  assert.match(header(all["deploy"]), /^ {6}attempt: \$\{\{ steps\.deployed\.outputs\.attempt \}\}$/m);
  for (const name of finishing) {
    const step = steps(all[name]).find((text) => text.includes("release-gate.sh"));
    const condition = /^ {8}if: (\S+) != (\S+)$/m.exec(step).slice(1);
    const checks = (earlier, now) => {
      const values = { "needs.deploy.outputs.attempt": earlier, "github.run_attempt": now };
      const [left, right] = condition.map((side) => values[side] ?? side.replaceAll("'", ""));
      return left !== right;
    };
    assert.equal(checks(recorded("1"), "1"), false, `${name} stops halfway through a first run`);
    assert.equal(checks(recorded("2"), "2"), false, `${name} stops halfway through a full rerun`);
    assert.equal(checks(recorded("1"), "2"), true, `${name} reruns alone without a check`);
    assert.equal(checks("", "1"), true, `${name} runs without a check when no attempt was recorded`);
  }
});

test("each production job checks its commit before it reads a secret", () => {
  const text = workflow("deploy-production.yml");
  assert.deepEqual(ungatedJobs(text), []);
  const run = "        run: bash .github/scripts/release-gate.sh\n";
  for (const broken of [
    "",
    `        if: false\n${run}`,
    `        continue-on-error: true\n${run}`,
    `        shell: echo {0}\n${run}`,
    `        "continue-on-error": true\n${run}`,
    `        'if': false\n${run}`,
    `${run}        env:\n          TOKEN: \${{ secrets.TOKEN }}\n`,
    `${run}        env:\n          TOKEN: \${{ secrets['TOKEN'] }}\n`,
    `${run}        env:\n          ALL: \${{ toJSON(secrets) }}\n`,
  ]) {
    // `deploy-build` reads no secret, so it counts only when the change adds one.
    const ungated = ungatedJobs(text.replaceAll(run, broken)).filter((name) => name !== "deploy-build");
    assert.deepEqual(ungated, ["deploy", ...finishing], broken || "the gate removed");
  }
  const shell = "defaults:\n  run:\n    shell: echo {0}\n";
  for (const broken of [text.replace(/^jobs:/m, `${shell}$&`), text.replace(/^ {4}steps:/gm, `${shell.replace(/^/gm, "    ").trimEnd()}\n$&`)]) {
    assert.notDeepEqual(ungatedJobs(broken), [], "a shell that does not run the gate");
  }
});

test("a deploy checks its migrations against every release that can be live, not against the merge before", (t) => {
  const block = jobs(workflow("deploy-production.yml"))["deploy"];
  assert.match(block, /fetch-depth: 0/, "the live release is not in a shallow checkout");
  assert.match(block, /^ {6}actions: read\b/m, "the deploy runs are unreadable");
  const all = steps(block);
  const check = all.findIndex((step) => step.includes("live-release.sh"));
  assert.ok(check > all.findIndex((step) => step.includes("release-gate.sh")), "no check follows the release gate");
  assert.doesNotMatch(all[check], /^(?: {8})?["']?(?:if|continue-on-error)["']?\s*:/m);
  assert.ok(all.slice(0, check).every((step) => !/\$\{\{(?:(?!\}\}).)*\bsecrets\b/i.test(step)), "a step before the check reads a secret");
  const script = /^ {8}run: \|\n((?: {10}.*\n)+)/m.exec(all[check])[1].replace(/^ {10}/gm, "");

  const repo = mkdtempSync(join(tmpdir(), "live-release-"));
  t.after(() => rmSync(repo, { recursive: true }));
  const git = (...args) => {
    const done = spawnSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "core.hooksPath=/dev/null", "-c", "commit.gpgSign=false", ...args], { cwd: repo, encoding: "utf8" });
    assert.equal(done.status, 0, done.stderr);
    return done.stdout.trim();
  };
  const commit = (files) => {
    for (const [file, text] of Object.entries(files)) {
      spawnSync("mkdir", ["-p", join(repo, file, "..")]);
      writeFileSync(join(repo, file), text);
    }
    git("add", "-A");
    git("commit", "--allow-empty", "-qm", "x");
    return git("rev-parse", "HEAD");
  };
  git("init", "-q");
  const scripts = Object.fromEntries(
    [".github/scripts/live-release.sh", ".github/scripts/removed-migrations.cjs", ".github/scripts/check-migration-safety.cjs"].map((file) => [file, readFileSync(join(__dirname, "../..", file), "utf8")]),
  );
  const before = commit({ ...scripts, "workers/a.rs": "SELECT id FROM things\n", "workers/s3-bridge/migrations/0001_things.sql": "CREATE TABLE things (id TEXT, live_col TEXT);\n" });
  const reads = commit({ "workers/a.rs": "SELECT live_col FROM things\n", "workers/alerts/src/a.ts": "1\n" });
  // GitHub names the step that decides whether a deploy goes on, so its name has to be the one the script looks for.
  const liveCheck = /^check="(.+)"$/m.exec(scripts[".github/scripts/live-release.sh"])?.[1] ?? "Check the migrations against the live release";
  const named = `      - name: ${liveCheck}\n`;
  assert.ok(block.includes(named), "the script looks for another step");
  const stopped = commit({ "workers/a.rs": "SELECT id FROM things\n", "workers/alerts/src/a.ts": "2\n", ".github/workflows/deploy-production.yml": named });
  const drops = commit({ "workers/s3-bridge/migrations/0002_drop.sql": "ALTER TABLE things DROP COLUMN live_col;\n" });
  writeFileSync(
    join(repo, ".git/gh"),
    '#!/usr/bin/env bash\n[[ -z $BROKEN || $2 != *"$BROKEN"* ]] || exit 1\npath=${2#repos/o/r/}\nif [[ $path == *created=* ]]; then\n  [[ -z $EMPTY ]] || exit 0\n  range=${path#*created=} range=${range%%&*} range=${range/"%3C%3D"/0..}\n  jq -c --arg from "${range%..*}" --arg to "${range#*..}" --argjson all "$([[ $* == *--paginate* ]] && echo true || echo false)" "[.runs[] | select(.created_at >= \\$from and .created_at <= \\$to)] | sort_by(.created_at) | reverse | (length + (\\$ENV.UNLISTED | tonumber)) as \\$total | range(0; if \\$all then ([length, 1] | max) else 1 end; 100) as \\$i | {total_count: \\$total, workflow_runs: .[\\$i:\\$i + 100]}" <<<"$ANSWERS"\n  exit\nfi\nif [[ $path == */statuses* ]]; then none="[]"; else none="{\\"total_count\\": 0, \\"workflow_runs\\": []}"; fi\njq -c --arg path "${path%[?&]per_page=*}" --argjson none "$none" ".[\\$path] // \\$none" <<<"$ANSWERS"\n',
    { mode: 0o755 },
  );
  writeFileSync(
    join(repo, ".git/curl"),
    '#!/usr/bin/env bash\nfor url; do :; done\npath=${url##*/scripts/}\n[[ -z $BROKEN || $path != *"$BROKEN"* ]] || exit 22\nkey=${path#*/}\n[[ $key != deployments || -z $ONLY || ${path%%/*} == "$ONLY" ]] || key=unchanged\njq -ec --arg key "$key" ".[\\$key]" <<<"$SERVING"\n',
    { mode: 0o755 },
  );
  // The newest success serves, and `back` serves next to it after a rollback by hand. A version was uploaded inside the
  // run that deployed it, or by hand, when no run was going on.
  const serving = (states, { back, by = "version_upload", hand = false, ended = "success", rerun = false, busy = false, twin, other, during, stuck, gap, earlier, lost, late, blank } = {}) => {
    const live = git("rev-list", "HEAD").split("\n").filter((sha) => states[sha]?.includes("success"));
    const github = {};
    // Each attempt is when it started and when it ended.
    let id = 1000;
    const ran = (head_sha, from, to, conclusion = "success", attempts = [[from, to]]) => {
      id++;
      for (const [n, [run_started_at, updated_at]] of attempts.entries()) github[`actions/runs/${id}/attempts/${n + 1}`] = { status: "completed", run_started_at, updated_at };
      return { id, run_attempt: attempts.length, head_sha, status: "completed", conclusion, created_at: from, updated_at: to };
    };
    const runs = lost ? [] : live.map((sha) => ran(sha, "2026-01-01T00:00:00Z", "2026-01-01T00:15:00Z"));
    if (late) runs.push({ ...ran(late, "2026-01-02T00:12:00Z", "2026-01-02T00:15:00Z"), created_at: "2026-01-02T00:00:00Z" });
    if (blank) runs.push({ ...ran(live[0], "2026-01-02T00:05:00Z", "2026-01-02T00:06:00Z"), [blank]: undefined });
    if (stuck) runs.push({ id: 1, run_attempt: 1, head_sha: stuck, status: "queued", created_at: "2026-01-01T00:00:00Z", updated_at: "2026-01-01T00:00:00Z" });
    // Later runs that fill the first page of GitHub's answer.
    if (busy) runs.push(...Array.from({ length: 100 }, () => ran(live[0], "2026-01-02T00:05:00Z", "2026-01-02T00:06:00Z")));
    const cloudflare = {};
    const items = [];
    const version = (id, number, code, day, trigger, run) => {
      const annotations = { "workers/triggered_by": trigger };
      items.unshift({ id, number, annotations });
      cloudflare[`versions/${id}`] = { result: { number, resources: { script: { etag: code } }, metadata: { created_on: `2026-01-0${day}T00:10:00.123456Z` }, annotations } };
      if (run) runs.push(ran(code, `2026-01-0${day}T00:00:00Z`, `2026-01-0${day}T00:15:00Z`, ended));
    };
    const secret = back && by === "secret";
    if (twin) {
      version("twin", 5, back, 1, "upload", false);
      if (lost !== "twin") runs.push(ran(twin, "2026-01-01T00:00:00Z", "2026-01-01T00:15:00Z"));
    }
    if (other) {
      version("other", 6, other, 1, "upload", false);
      runs.push(ran(other, "2026-01-01T00:00:00Z", "2026-01-01T00:15:00Z"));
    }
    if (during) runs.push(ran(during, "2026-01-04T00:00:00Z", "2026-01-04T00:15:00Z"));
    if (secret) version("source", 10, back, 2, "upload", !rerun && lost !== "source");
    if (back && !secret) version("back", 20, back, 2, by, !hand && !rerun && !earlier);
    const day = (date) => [`${date}T00:00:00Z`, `${date}T00:15:00Z`];
    const again = (sha, ...days) => runs.push(ran(sha, day(days[0])[0], day(days.at(-1))[1], "failure", days.map(day)));
    if (back && rerun) again(back, "2025-12-10", "2026-01-02");
    if (back && earlier) again(back, "2026-01-02", "2026-01-05");
    if (gap) again(gap, "2026-01-02", "2026-01-04");
    if (live.length) version("now", 30, live[0], 3, "upload", true);
    if (secret) version("back", 40, back, 4, by, false);
    const list = (names) => ({ result: { deployments: [{ versions: names.map((name) => ({ version_id: name, percentage: 50 })) }] } });
    const names = [...(live.length ? ["now"] : []), ...(back ? ["back"] : [])];
    Object.assign(cloudflare, { deployments: list(names), unchanged: list(["now"]), "versions?per_page=100": { result: { items } } });
    return { cloudflare, github: { ...github, runs } };
  };
  // A started deploy is a commit, or a commit with what its migration check said in each attempt.
  const answers = (states, started) => {
    const all = {};
    for (const [sha, list] of Object.entries(states)) {
      all[`commits/${sha}/statuses`] = list.map((state) => ({ context: "deploy / production", ...(state === "superseded" ? { state: "success", description: "Superseded by a newer main deploy." } : { state }) }));
    }
    for (const [id, run] of (started ?? []).entries()) {
      const { sha = run, checks = ["success"], status = "completed", listed = checks, unlisted = {} } = run;
      all[`actions/workflows/deploy-production.yml/runs?head_sha=${sha}`] = {
        total_count: 1 + (unlisted.runs ?? 0),
        workflow_runs: [{ id, status, run_attempt: checks.length }],
      };
      all[`actions/runs/${id}/jobs?filter=all`] = {
        total_count: listed.length * 2 + (unlisted.jobs ?? 0),
        jobs: listed.flatMap((conclusion, attempt) => [
          { run_attempt: attempt + 1, conclusion: "failure", steps: [{ name: "Checkout", conclusion: "success" }, { name: liveCheck, conclusion }] },
          { run_attempt: attempt + 1, conclusion: "skipped", steps: [] },
        ]),
      };
    }
    if (!started) {
      for (const sha of git("rev-list", "HEAD").split("\n")) {
        all[`actions/workflows/deploy-production.yml/runs?head_sha=${sha}`] = {};
      }
    }
    return all;
  };
  const deploy = (states, broken = "", started = [], run = script, base = "", hand = {}) =>
    spawnSync("bash", ["-e", "-c", run], {
      cwd: repo,
      encoding: "utf8",
      env: {
        PATH: `${join(repo, ".git")}:${process.env.PATH}`,
        GITHUB_REPOSITORY: "o/r",
        BROKEN: broken,
        EMPTY: hand.empty ? "1" : "",
        UNLISTED: String(hand.unlisted ?? 0),
        BASE_SHA: base,
        ANSWERS: JSON.stringify({ ...answers(states, started), ...serving(states, hand).github }),
        SERVING: JSON.stringify(serving(states, hand).cloudflare),
        ONLY: hand.only ?? "",
        CLOUDFLARE_ACCOUNT_ID: "account",
        CLOUDFLARE_API_TOKEN: "token",
        API_WORKER: "API_WORKER",
        CONSOLE_WORKER: "CONSOLE_WORKER",
      },
    });
  const batch = deploy({ [reads]: ["success"] });
  assert.notEqual(batch.status, 0, "a column goes while the live release still reads it");
  assert.match(batch.stdout + batch.stderr, /live_col/);
  assert.notEqual(deploy({ [stopped]: ["failure"], [reads]: ["success"] }).status, 0, "a failed deploy counts as live");
  const skipped = deploy({ [stopped]: ["superseded"], [reads]: ["success"] }, "", [], "bash .github/scripts/live-release.sh");
  assert.ok(skipped.stdout.split("\n").includes(reads), "a commit that a newer deploy skipped counts as live");
  const next = deploy({ [stopped]: ["success"], [reads]: ["success"] });
  assert.equal(next.status, 0, next.stdout + next.stderr);
  assert.equal(deploy({ [stopped]: ["failure", "success"] }).status, 0, "a later failed run hides the live release");
  assert.equal(deploy({ [drops]: ["success"] }).status, 0, "the live release cannot be deployed again");
  assert.notEqual(deploy({}).status, 0, "a deploy goes on without a known live release");
  assert.notEqual(deploy({ [stopped]: ["success"] }, drops).status, 0, "a deploy goes on when GitHub does not answer");
  assert.equal(deploy({ [before]: ["success"] }).status, 0, "a merge that was never deployed counts as live");
  for (const states of [{}, { [reads]: ["failure"] }]) {
    const lost = deploy({ ...states, [before]: ["success"] }, "", [reads]);
    assert.notEqual(lost.status, 0, "a column goes while a deploy without a recorded success can still read it");
    assert.match(lost.stdout + lost.stderr, /live_col/);
  }
  assert.equal(deploy({ [stopped]: ["success"] }, "", [reads]).status, 0, "a deploy before the live release counts as live");
  assert.notEqual(deploy({ [before]: ["success"] }, "", null).status, 0, "a deploy goes on when the deploy runs are unreadable");

  // A rollback by hand puts an older release back. GitHub still calls the newer one the last success.
  const releases = { [reads]: ["success"], [stopped]: ["success"] };
  const after = (hand, broken) => deploy(releases, broken, [], script, "", hand);
  assert.equal(after({}).status, 0, "a drop that no serving version reads is refused");
  const workers = [...script.matchAll(/live-release\.sh((?: [^\s)]+)*)\)/g)].flatMap(([, list]) => list.trim().split(" ")).map((name) => name.replace(/["$]|:.*/g, ""));
  assert.deepEqual(workers, ["velmora-s3", "velmora-console", "velmora-alerts"], "the deploy ships other Workers than the check asks for");
  for (const only of workers) {
    const rolled = after({ back: reads, only });
    assert.notEqual(rolled.status, 0, `a column goes while a rollback of ${only} still reads it`);
    assert.match(rolled.stdout + rolled.stderr, /live_col/);
  }
  const unknown = after({ back: stopped, hand: true });
  assert.notEqual(unknown.status, 0, "a version that no deploy uploaded counts as the newest release");
  assert.match(unknown.stderr, /No deploy uploaded the code/);
  // Another upload of the same code can have a known deploy, but it can have come with another container.
  for (const [why, hand] of Object.entries({
    "the older upload": { back: stopped, by: "secret", twin: reads, lost: "twin" },
    "the newer upload": { back: reads, by: "secret", twin: stopped, lost: "source" },
    "the upload that serves": { back: reads, twin: stopped, hand: true },
  })) {
    const missing = deploy({ [stopped]: ["success"] }, "", [], script, "", hand);
    assert.notEqual(missing.status, 0, `a deploy goes on when GitHub does not know the run of ${why}`);
    assert.match(missing.stderr, /not every upload of it has a known deploy/, why);
  }
  assert.equal(deploy({ [stopped]: ["success"] }, "", [], script, "", { back: stopped, by: "secret", twin: stopped }).status, 0, "two uploads with known deploys stop a safe drop");
  // A changed secret makes a new version of older code, so the upload of that code tells which releases it can be.
  for (const [why, hand] of Object.entries({
    "after a hundred later runs": { back: reads, by: "secret", busy: true },
    "from a deploy that failed later": { back: reads, by: "secret", ended: "failure" },
    "that two releases share": { back: stopped, by: "secret", twin: reads },
    "when the secret changed during another deploy": { back: reads, by: "secret", during: stopped },
    "from the first attempt of a run that started again later": { back: reads, earlier: true },
    "from a run that started again after a hundred others": { back: reads, rerun: true, busy: true },
  })) {
    const hidden = deploy({ [stopped]: ["success"] }, "", [], script, "", hand);
    assert.notEqual(hidden.status, 0, `a column goes while Cloudflare serves code ${why}`);
    assert.match(hidden.stdout + hidden.stderr, /live_col/, why);
  }
  assert.equal(after({ back: stopped, by: "secret", other: reads }).status, 0, "a changed secret stops a deploy although its code is known");
  assert.notEqual(after({ unlisted: 1 }).status, 0, "a deploy goes on when GitHub does not list every run");
  for (const broken of ["/deployments", "/versions/", "created=", "created=2025-12-02"]) {
    assert.notEqual(after({}, broken).status, 0, `a deploy goes on when ${broken} does not answer`);
  }
  assert.equal(after({ gap: reads }).status, 0, "a run counts as serving although the upload came between its attempts");
  assert.notEqual(after({ gap: reads }, "/attempts/").status, 0, "a deploy goes on when the attempts of a run are unreadable");
  const early = deploy({ [stopped]: ["success"] }, "", [], script, "", { back: stopped, hand: true, late: stopped });
  assert.match(early.stderr, /No deploy uploaded the code/, "an upload counts for a run that had not started yet");
  for (const bad of ["updated_at", "status"]) assert.notEqual(after({ blank: bad }).status, 0, `a deploy goes on when a run has no ${bad}`);
  assert.match(after({ empty: true }).stderr, /Could not find out which release is live/, "a deploy goes on when GitHub answers nothing");
  assert.equal(after({ stuck: reads }).status, 0, "a deploy that never started counts as serving");
  // A drop that is applied already must not stop the deploy that brings newer code back.
  for (const hand of [{ back: reads }, { back: reads, by: "secret" }]) {
    const past = deploy({ ...releases, [drops]: ["success"] }, "", [], script, "", hand);
    assert.equal(past.status, 0, `a rollback past an applied drop stops every deploy: ${past.stdout}${past.stderr}`);
  }
  // The check also reads the code of this commit, so a Worker whose source did not change since needs no older release.
  const asks = (worker) => deploy(releases, "", [], `bash .github/scripts/live-release.sh ${worker}`, "", { back: reads }).stdout.trim().split("\n").length === 3;
  assert.equal(asks("one"), true, "the release that serves again is missing");
  assert.equal(asks("one:workers"), true, "a Worker with other source than this commit is left out");
  assert.equal(asks("one:docs"), false, "a Worker with the source of this commit still counts as older");

  // The deploy that ships a revert of the drop.
  git("rm", "-q", "workers/s3-bridge/migrations/0002_drop.sql");
  commit({});
  const undo = deploy;

  // The live check stopped a deploy of the drop before it changed anything. That deploy must not stand in the way of the revert.
  const live = { [reads]: ["success"] };
  const refusedRun = (checks, more) => undo(live, "", [{ sha: drops, checks, ...more }]);
  const names = (checks, more, sha = drops) => {
    const run = deploy(live, "", [{ sha, checks, ...more }], "bash .github/scripts/live-release.sh");
    assert.equal(run.status, 0, run.stdout + run.stderr);
    return run.stdout.split("\n").includes(sha);
  };
  for (const checks of [["failure"], ["skipped"], ["cancelled"], ["failure", "failure"]]) {
    const refused = refusedRun(checks);
    assert.equal(refused.status, 0, `a deploy that was stopped (${checks}) blocks its revert: ${refused.stdout}${refused.stderr}`);
    assert.equal(names(checks), false, `a deploy that was stopped (${checks}) counts as live`);
  }
  for (const [why, checks, more, sha] of [
    ["passed the check", ["success"]],
    ["passed it before a retry was stopped", ["success", "failure"]],
    ["passed it in a retry", ["failure", "success"]],
    ["lost its runner", [null]],
    ["is still running", ["failure"], { status: "in_progress" }],
    ["has an attempt that GitHub does not list", ["failure", "failure"], { listed: ["failure"] }],
    ["has a job that GitHub does not list", ["failure"], { unlisted: { jobs: 1 } }],
    ["has a run that GitHub does not list", ["failure"], { unlisted: { runs: 1 } }],
    ["had no such check yet", ["failure"], {}, reads],
  ]) {
    if (sha) assert.equal(deploy({ [before]: ["success"] }, "", [{ sha, checks, ...more }], "bash .github/scripts/live-release.sh").stdout.split("\n").includes(sha), true, `a deploy that ${why} does not count as live`);
    else assert.equal(names(checks, more), true, `a deploy that ${why} does not count as live`);
  }
  assert.notEqual(deploy(live, "/jobs", [{ sha: drops, checks: ["failure"] }]).status, 0, "a deploy goes on when the jobs of a run are unreadable");

  const commands = [...workflow("ci.yml").matchAll(/^ {8}run: \|\n((?: {10}.*\n)+)/gm)].map(([, lines]) => lines.replace(/^ {10}/gm, ""));
  const ci = commands.find((run) => run.includes("removed-migrations.cjs"));
  // Code that stays can need what a merged migration adds. The live release is `stopped`, and `more` is another merge.
  const clean = git("rev-parse", "HEAD");
  const listed = () => ({});
  const more = { "workers/b.rs": "SELECT 1\n" };
  const takeOut = (sql, stays, broken) => {
    git("reset", "-q", "--hard", clean);
    commit({ "workers/s3-bridge/migrations/0002_next.sql": sql, ...stays });
    const both = commit(listed("0001_things.sql", "0002_next.sql"));
    git("rm", "-q", "workers/s3-bridge/migrations/0002_next.sql");
    commit(listed("0001_things.sql"));
    return deploy({ [stopped]: ["success"] }, broken, [], ci, both);
  };
  const column = "ALTER TABLE things ADD COLUMN generation INTEGER NOT NULL DEFAULT 0;\n";
  const index = "CREATE UNIQUE INDEX things_id ON things (id);\n";
  const reader = (text) => ({ "workers/a.rs": `${text}\n` });
  for (const [why, sql, stays] of [
    ["adds a column that the code reads", column, reader("SELECT generation FROM things")],
    ["adds a table that the code reads", "CREATE TABLE extra (id TEXT);\n", reader("SELECT id FROM extra")],
    ["renames a column that the code reads", "ALTER TABLE things RENAME COLUMN live_col TO new_col;\n", reader("SELECT new_col FROM things")],
    ["adds an index that the code relies on", index, reader("INSERT INTO things (id) VALUES (1) ON CONFLICT (id) DO NOTHING")],
    ["drops one column and adds another", `ALTER TABLE things DROP COLUMN live_col;\n${column}`, reader("SELECT generation FROM things")],
    ["hides an addition behind a comment", `-- '\n${column}-- '\n`, reader("SELECT generation FROM things")],
    ["adds a column that no code names", column, more],
    ["writes rows", "INSERT INTO things (id) VALUES ('a');\n", more],
  ]) {
    const partial = takeOut(sql, stays);
    assert.notEqual(partial.status, 0, `a migration goes that ${why}`);
    assert.match(partial.stdout, /Keep this migration/, `${why}: ${partial.stdout}${partial.stderr}`);
  }
  for (const [why, sql, stays] of [
    ["only drops a column", "-- Unused.\nALTER TABLE things DROP COLUMN live_col;\n", more],
    ["adds an index, with all code as in the live release", index, {}],
  ]) {
    const whole = takeOut(sql, stays);
    assert.equal(whole.status, 0, `a migration has to stay that ${why}: ${whole.stdout}${whole.stderr}`);
  }
  // Only what the same database still gets in the same order is kept. Both sides are what follows the first migration.
  const single = { "0002_next.sql": column };
  const swap = (why, from, to) => {
    git("reset", "-q", "--hard", clean);
    const put = (files) => {
      commit(Object.fromEntries(Object.entries(files).map(([file, sql]) => [file.startsWith("/") ? file.slice(1) : `workers/s3-bridge/migrations/${file}`, sql])));
      return git("rev-parse", "HEAD");
    };
    commit(reader("SELECT generation FROM things"));
    const both = put(from);
    for (const file of Object.keys(from)) if (!to[file]) git("rm", "-q", `workers/s3-bridge/migrations/${file}`);
    put(to);
    return deploy({ [stopped]: ["success"] }, "", [], `node .github/scripts/removed-migrations.cjs ${both} ${stopped} workers/s3-bridge/pg workers/s3-bridge/migrations workers/alerts/migrations`);
  };
  const fill = "UPDATE things SET generation = 1;\nUPDATE things SET generation = 2;\n";
  const dropped = "ALTER TABLE things DROP COLUMN generation;\n";
  for (const [why, from, to] of [
    ["leaves a copy in the docs", single, { "/docs/design/schema.sql": column }],
    ["leaves a copy without a number", single, { "next.sql": column }],
    ["leaves a copy for another database", single, { "/workers/s3-bridge/pg/0002_next.sql": column }],
    ["has an older twin that was dropped again", { ...single, "0003_drop.sql": dropped, "0004_again.sql": column }, { ...single, "0003_drop.sql": dropped }],
    ["now comes before the drop", { "0002_drop.sql": dropped, "0003_next.sql": column }, { "0002_next.sql": column, "0003_drop.sql": dropped }],
    ["is used after the drop now", { ...single, "0003_fill.sql": fill, "0004_drop.sql": dropped }, { ...single, "0003_drop.sql": dropped, "0004_fill.sql": fill }],
    ["has other spaces in a quoted name", { "0002_next.sql": 'ALTER TABLE things ADD COLUMN "full  name" TEXT;\n' }, { "0002_next.sql": 'ALTER TABLE things ADD COLUMN "full name" TEXT;\n' }],
    ["has other spaces in a value", { "0002_next.sql": "INSERT INTO things (id) VALUES ('a  b');\n" }, { "0002_next.sql": "INSERT INTO things (id) VALUES ('a b');\n" }],
    ["has other spaces next to a semicolon in a value", { "0002_next.sql": "INSERT INTO things (id) VALUES ('a ; b');\n" }, { "0002_next.sql": "INSERT INTO things (id) VALUES ('a;b');\n" }],
    ["was replaced in its file", single, { "0002_next.sql": index }],
  ]) {
    const moved = swap(why, from, to);
    assert.notEqual(moved.status, 0, `the code loses a column when its migration ${why}`);
    assert.match(moved.stdout, /Keep this migration/, `${why}: ${moved.stderr}`);
  }
  for (const [why, from, to] of [
    ["has another name", single, { "0003_next.sql": column }],
    ["has a new comment", single, { "0002_next.sql": `-- For the counter.\n${column}` }],
    ["loses a drop with a time limit", { "0002_drop.sql": "SET lock_timeout = '5s';\nALTER TABLE things DROP COLUMN live_col;\n" }, {}],
    ["is split", { "0002_next.sql": `BEGIN;\n${column}${index}COMMIT;\n` }, { "0002_next.sql": column, "0003_index.sql": index }],
  ]) {
    const same = swap(why, from, to);
    assert.equal(same.status, 0, `a migration is refused although it only ${why}: ${same.stdout}${same.stderr}`);
  }
  // SQL that stays can need it too, also when the code is that of the live release.
  const trigger = "CREATE TRIGGER note AFTER INSERT ON things BEGIN INSERT INTO history (id) VALUES (NEW.id); END;\n";
  const history = "CREATE TABLE history (id TEXT);\n";
  const unused = "ALTER TABLE things DROP COLUMN live_col;\n";
  const pending = (from, keep, code, how = ci) => {
    git("reset", "-q", "--hard", clean);
    const files = Object.keys(from);
    commit({ ...Object.fromEntries(files.map((file) => [`workers/s3-bridge/migrations/${file}`, from[file]])), ...code });
    const both = commit(listed("0001_things.sql", ...files));
    for (const file of files) if (!keep.includes(file)) git("rm", "-q", `workers/s3-bridge/migrations/${file}`);
    commit(listed("0001_things.sql", ...keep));
    return deploy({ [stopped]: ["success"] }, "", [], how.replace("BOTH", both), both);
  };
  for (const code of [{}, more]) {
    const because = `with ${code === more ? "other" : "the live"} code`;
    for (const [why, from, keep] of [
      ["makes the table that a trigger writes to", { "0002_history.sql": history, "0003_note.sql": trigger }, ["0003_note.sql"]],
      ["drops what a later one adds again", { "0002_drop.sql": unused, "0003_again.sql": "ALTER TABLE things ADD COLUMN live_col TEXT;\n" }, ["0003_again.sql"]],
      ["drops a table whose index name a later one uses", { "0002_a.sql": "CREATE TABLE history (id TEXT);\nCREATE INDEX by_id ON history (id);\n", "0003_drop.sql": "DROP TABLE history;\n", "0004_b.sql": "CREATE INDEX by_id ON things (id);\n" }, ["0002_a.sql", "0004_b.sql"]],
      ["drops what other tables hold on to", { "0002_drop.sql": "DROP TABLE history CASCADE;\n", "0003_other.sql": "CREATE TABLE other (id TEXT);\n" }, ["0003_other.sql"]],
      ["drops the table that a later one makes again", { "0002_drop.sql": "DROP TABLE IF EXISTS history;\n", "0003_history.sql": history }, ["0003_history.sql"]],
    ]) {
      const partial = pending(from, keep, code);
      assert.notEqual(partial.status, 0, `a migration goes that ${why}, ${because}`);
      assert.match(partial.stdout, /Keep this migration/, `${why}, ${because}: ${partial.stdout}${partial.stderr}`);
    }
    const apart = pending({ "0002_drop.sql": unused, "0003_history.sql": history }, ["0003_history.sql"], code, `node .github/scripts/removed-migrations.cjs BOTH ${stopped} workers/s3-bridge/pg workers/s3-bridge/migrations workers/alerts/migrations`);
    assert.equal(apart.status, 0, `a drop has to stay that no later migration builds on, ${because}: ${apart.stdout}${apart.stderr}`);
  }
  const taken = pending({ "0002_drop.sql": unused }, [], more, `both=BOTH; node .github/scripts/removed-migrations.cjs $both "${stopped} $both" workers/s3-bridge/pg workers/s3-bridge/migrations workers/alerts/migrations`);
  assert.notEqual(taken.status, 0, "a drop goes that a deploy may have applied");
  assert.match(taken.stdout, /Keep this migration/, taken.stderr);
  const whole = pending({ "0002_history.sql": history, "0003_note.sql": trigger }, [], {});
  assert.equal(whole.status, 0, `a full revert is refused: ${whole.stdout}${whole.stderr}`);
  // CI asks this for a file that is edited in place too.
  git("reset", "-q", "--hard", clean);
  commit({ "workers/s3-bridge/migrations/0002_next.sql": column, ...reader("SELECT generation FROM things") });
  const added = commit(listed("0001_things.sql", "0002_next.sql"));
  commit({ "workers/s3-bridge/migrations/0002_next.sql": index });
  commit(listed("0001_things.sql", "0002_next.sql"));
  assert.notEqual(deploy({ [stopped]: ["success"] }, "", [], ci, added).status, 0, "CI lets an edit take out what the code needs");
  assert.notEqual(takeOut(column, more, "/statuses").status, 0, "a migration goes when the live release is unknown");
  git("reset", "-q", "--hard", clean);

  // Main reads the column again and nothing is deployed yet. A drop now breaks the code that the same deploy ships.
  commit({ "workers/a.rs": "SELECT live_col FROM things\n" });
  commit({ "workers/s3-bridge/migrations/0002_drop.sql": "ALTER TABLE things DROP COLUMN live_col;\n" });
  assert.notEqual(deploy({ [before]: ["success"] }).status, 0, "a deploy drops a column that its own code reads");
});

test("a rerun of only the alerts deploy accepts the S3 version of the attempt that deployed it", (t) => {
  const job = jobs(workflow("deploy-production.yml"))["deploy-alerts"];
  assert.match(job, /^ {10}S3_RUN_ATTEMPT: \$\{\{ needs\.deploy\.outputs\.attempt \}\}$/m);
  const root = mkdtempSync(join(tmpdir(), "alerts-deploy-"));
  t.after(() => rmSync(root, { recursive: true }));
  const bin = join(root, "s3-bridge/node_modules/.bin");
  spawnSync("mkdir", ["-p", bin, join(root, "alerts")]);
  // S3 is live from attempt 1. The alerts Worker is unreadable, which stops the script right after the S3 check.
  writeFileSync(
    join(bin, "wrangler"),
    `#!/usr/bin/env bash\n[[ $* == *velmora-s3* ]] || exit 1\nif [[ $1 == deployments ]]; then echo '{"versions":[{"version_id":"v","percentage":100}]}'; else echo '{"annotations":{"workers/message":"ci 7.1 abc"}}'; fi\n`,
    { mode: 0o755 },
  );
  const rerun = (S3_RUN_ATTEMPT) =>
    spawnSync("bash", [join(__dirname, "../../workers/alerts/tools/deploy.sh")], {
      cwd: join(root, "alerts"),
      encoding: "utf8",
      env: { PATH: process.env.PATH, ALERTS_INGEST_URL: "https://alerts.invalid", CLOUDFLARE_ACCOUNT_ID: "a", GITHUB_RUN_ID: "7", GITHUB_RUN_ATTEMPT: "2", GITHUB_SHA: "abc", S3_RUN_ATTEMPT },
    }).stdout;
  assert.match(rerun("1"), /Could not read the active alerts version/);
  assert.match(rerun("2"), /S3 production is not on this deployment/, "another attempt's S3 version counts as this one");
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
async function consoleRelease(t, { missing, promotion = "success" }) {
  const deploy = jobs(workflows.find(({ file }) => file === "deploy-production.yml").text);
  const gate = steps(deploy["deploy-console"]).find((step) => step.startsWith("id: gate\n"));
  const [gateEnv, gateScript] = gate.split("        run: |\n");
  const statusScript = deploy["publish-status"].split("          script: |\n")[1];
  const checkout = mkdtempSync(join(tmpdir(), "console-release-"));
  t.after(() => rmSync(checkout, { recursive: true, force: true }));
  const env = { PATH: process.env.PATH, GITHUB_SHA: "a".repeat(40) };

  for (const [, name, checks] of gateEnv.matchAll(/^ {10}(\w+): \$\{\{ (.+) \}\}$/gm)) {
    env[name] = String(!checks.split(" && ").includes(`secrets.${missing} != ''`));
  }
  env.GITHUB_OUTPUT = join(checkout, "output");
  writeFileSync(env.GITHUB_OUTPUT, "");
  const run = spawnSync("bash", ["-c", gateScript], { cwd: checkout, encoding: "utf8", env });
  const written = readFileSync(env.GITHUB_OUTPUT, "utf8").trim().split("\n");
  const outputs = Object.fromEntries(written.map((line) => line.split("=")));
  const job = run.status !== 0 ? "failure" : outputs.run ? promotion : "success";

  let status;
  const rest = { repos: { createCommitStatus: async (sent) => (status = sent) } };
  const needs = {
    DEPLOY_DEPLOYED: "true",
    ALERTS_DEPLOYED: "true",
    CONSOLE_DEPLOYED: outputs.run && job === "success" ? "true" : "",
    CONSOLE_SKIPPED: outputs.skipped ?? "",
  };
  const AsyncFunction = (async () => {}).constructor;
  await new AsyncFunction("process", "github", "context", statusScript)(
    { env: needs },
    { rest },
    { repo: { owner: "owner", repo: "repo" }, sha: env.GITHUB_SHA },
  );
  return { job, log: run.stdout, state: status.state, description: status.description };
}

test("deploy-production.yml: a missing console setting fails the release", async (t) => {
  const settings = [
    "CONSOLE_SMOKE_ACCESS_CLIENT_ID",
    "CONSOLE_SMOKE_ACCESS_CLIENT_SECRET",
    "VELMORA_WEB_ANALYTICS_TOKEN",
  ];
  for (const missing of settings) {
    const release = await consoleRelease(t, { missing });
    assert.deepEqual([release.job, release.state], ["failure", "failure"], missing);
    assert.match(release.description, /console not promoted \(required setting missing\)/);
    assert.deepEqual(settings.filter((name) => release.log.includes(name)), [missing]);
  }
  const promoted = await consoleRelease(t, {});
  assert.deepEqual([promoted.job, promoted.state], ["success", "success"]);
  const failed = await consoleRelease(t, { promotion: "failure" });
  assert.deepEqual([failed.job, failed.state], ["failure", "failure"]);
  assert.doesNotMatch(failed.description, /setting missing/);
});
