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

// A plain value on one line, such as a name or a description, is text: only an expression reads a secret.
// One with an expression or an escape stays, and so does `secrets:`, which passes them on.
const withoutText = (text) => text.replace(/^ *(?:- )?(?!secrets:)[\w-]+: (?:[\w(][^$\\}\n]*|"[^"$\\}\n]*"|'[^'$\\}\n]*')$/gm, "");

// Outside the steps of a job the word may not appear at all, because YAML can spread one expression over several lines.
// An escape such as "\\x73" could spell it, so that counts too.
function sharedSecrets(text) {
  const named = /secrets|\\[xu]/i;
  const outsideSteps = (block) => block.replace(/^ {4}steps:\n(?: {6}.*\n| *\n)*/m, "");
  return [
    ...(named.test(withoutText(text.split(/^jobs:\n/m)[0])) ? ["the workflow"] : []),
    ...Object.entries(jobs(text))
      // A call of a reusable workflow passes secrets: explicitly.
      .filter(([, block]) => !/^ {4}uses: /m.test(block) && named.test(withoutText(outsideSteps(block))))
      .map(([name]) => name),
  ];
}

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
    assert.deepEqual(sharedSecrets(text), []);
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
  assert.doesNotMatch(withoutText(ci), /secrets|\\[xu]/i);
});

test("ci.yml: the secret scan reads the whole history", () => {
  const scan = Object.values(jobs(ci)).filter((block) => /gitleaks/.test(block));
  assert.equal(scan.length, 1);
  assert.match(scan[0], /fetch-depth: 0/);
});

test("a secret for a whole workflow or job is seen in every form, in any workflow", () => {
  for (const file of ["ci.yml", "deploy-production.yml"]) {
    const text = workflow(file);
    const [first] = Object.entries(jobs(text)).find(([, block]) => /^ {4}steps:/m.test(block));
    for (const env of [
      "env:\n  TOKEN: ${{ secrets.EXAMPLE }}\n",
      "env:\n  TOKEN: >-\n    ${{\n    secrets.EXAMPLE\n    }}\n",
      "env:\n  TOKEN: |\n    ${{\n\n    secrets['EXAMPLE'] }}\n",
      "env:\n  A: b\n\n  ALL: ${{ toJSON(secrets) }}\n",
      "env: { TOKEN: '${{ secrets.EXAMPLE }}' }\n",
      'env: { TOKEN: "${{ \\x73ecrets.EXAMPLE }}" }\n',
    ]) {
      const inJob = env.replace(/^(?=.)/gm, "    ");
      const inStep = env.replace(/^(?=.)/gm, "        ");
      const step = `      - run: echo\n${inStep}`;
      assert.deepEqual(
        sharedSecrets(text.replace(/^jobs:\n/m, (jobsKey) => env + jobsKey)),
        ["the workflow"],
        `${file}: ${env}`,
      );
      assert.deepEqual(
        sharedSecrets(text.replace(/^ {4}steps:\n/m, (stepsKey) => inJob + stepsKey)),
        [first],
        `${file}, before the steps: ${env}`,
      );
      assert.deepEqual(
        sharedSecrets(`on: push\njobs:\n  a:\n    steps:\n${step}${inJob}`),
        ["a"],
        `after the steps: ${env}`,
      );
      assert.deepEqual(
        sharedSecrets(text.replace(/^ {4}steps:\n/m, (stepsKey) => stepsKey + step)),
        [],
        `${file}, in one step: ${env}`,
      );
    }
  }
});

test("plain text may mention secrets, and an expression in it may not", () => {
  const text = (name, more = "") => `name: ${name}\non: push\njobs:\n  a:\n    name: ${name}\n${more}    steps:\n      - run: echo\n`;
  for (const name of ["Deploy production without shared secrets", "No secrets!", "(no) secrets & more: none", '"No secrets, please"']) {
    assert.deepEqual(sharedSecrets(text(name)), [], name);
    assert.doesNotMatch(withoutText(`      - name: ${name}\n        run: echo\n`), /secrets/i, name);
  }
  for (const name of ["${{ secrets.A }}", '"${{ secrets.A }}"', "all\n      ${{ secrets.A }}", "a ${{ secrets.A }}", '"no\n      ${{ secrets.A }}"', '"\\x73ecrets"', ">-\n      ${{\n      secrets.A }}"]) {
    assert.deepEqual(sharedSecrets(text(name)), ["the workflow", "a"], name);
  }
  assert.deepEqual(sharedSecrets(text("secrets", "    env:\n      name: ${{ secrets.A }}\n")), ["a"]);
  for (const [value, found] of [["Without secrets", []], ['"No secrets, please"', []], ["${{ secrets.A }}", ["the workflow", "a"]], ["none\n      ${{ secrets.A }}", ["the workflow", "a"]]]) {
    const inputs = `on:\n  workflow_dispatch:\n    inputs:\n      a:\n        description: ${value}\n`;
    assert.deepEqual(sharedSecrets(text("a", `    env:\n      A: ${value}\n`).replace("on: push\n", inputs)), found, value);
  }
  assert.deepEqual(sharedSecrets(text("a", "    secrets: inherit\n")), ["a"]);
  assert.deepEqual(sharedSecrets(text("secrets", "    env:\n      A: ${{\n        secrets.A }}\n")), ["a"]);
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
      const secret = all.findIndex((step) => /secrets|\\[xu]/i.test(withoutText(step)));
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
  const renamed = text.replace(/^( {6}- name: ).*$/gm, "$1No secrets here");
  assert.deepEqual(ungatedJobs(renamed), [], "a step name is no secret");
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

// What is wrong with the step that asks production, or nothing. `text` is the deploy workflow.
function liveCheckProblems(text) {
  const problems = [];
  const expect = (good, problem) => good || problems.push(problem);
  const block = jobs(text)["deploy"];
  expect(/^ {10}fetch-depth: 0$/m.test(block), "the serving commit is not in a shallow checkout");
  const all = steps(block);
  const at = all.findIndex((step) => step.includes("scripts/shared-check live-base"));
  const check = all[at] ?? "";
  expect(at > all.findIndex((step) => step.includes("release-gate.sh")), "no check follows the release gate");
  expect(at < all.findIndex((step) => /id: production$/m.test(step)), "production changes before the check");
  expect(!/^(?: {8})?["']?(?:if|continue-on-error|shell)["']?\s*:|\|\||set \+e/m.test(check), "the check can be skipped or its failure ignored");
  expect(all.slice(0, at).every((step) => !/secrets|\\[xu]/i.test(withoutText(step))), "a step before the check reads a secret");
  // The telemetry Worker has no database, and its own check refuses any variable.
  for (const name of ["velmora-s3", "velmora-console", "velmora-alerts"]) expect(check.includes(`--worker ${name} `), `${name} is not asked`);
  const command = check.slice(check.indexOf(" -- node .github/scripts/check-migration-safety.cjs {base} "));
  for (const [folder, id] of [["workers/s3-bridge/migrations/", "CATALOG_ID"], ["workers/alerts/migrations/", "STATE_ID"]]) {
    expect(check.includes(`--d1 "${folder}=$${id}"`) && command.split(/\s+/).includes(folder), `${folder} is not checked`);
  }
  expect(/ --var "RELEASE_SHA:\$\{GITHUB_SHA\}" --tag "\$\{GITHUB_SHA\}" /.test(all.find((step) => /^id: deploy$/m.test(step))), "the S3 version has no mark");
  return problems;
}

test("a deploy asks production before it changes anything", () => {
  const text = workflow("deploy-production.yml");
  assert.deepEqual(liveCheckProblems(text), []);
  const name = "      - name: Check the pending migrations against production\n";
  const step = name + jobs(text)["deploy"].split(name)[1].split(/^ {6}- /m)[0];
  const gate = "      - name: Check the release commit\n";
  const deploy = text.indexOf("\n  deploy:\n");
  const inDeploy = (from, to) => text.slice(0, deploy) + text.slice(deploy).replace(from, () => to);
  const without = inDeploy(step, "");
  const put = (before) => without.slice(0, deploy) + without.slice(deploy).replace(before, () => step + before);
  for (const [broken, problem] of [
    [inDeploy("fetch-depth: 0", "fetch-depth: 1"), /shallow/],
    [without, /no check follows/],
    [put(gate), /no check follows/],
    [put("      - name: Apply D1 migrations (remote)\n"), /production changes before/],
    [inDeploy(name, `${name}        if: false\n`), /skipped or its failure/],
    [inDeploy(name, `${name}        "continue-on-error": true\n`), /skipped or its failure/],
    [inDeploy(name, `${name}        shell: echo {0}\n`), /skipped or its failure/],
    [inDeploy("workers/alerts/migrations/\n", "workers/alerts/migrations/ || true\n"), /skipped or its failure/],
    [inDeploy(gate, `${gate}        env:\n          T: \${{ secrets.T }}\n`), /reads a secret/],
    ...["velmora-s3", "velmora-console", "velmora-alerts"].map((worker) => [inDeploy(` --worker ${worker}`, ""), new RegExp(`${worker} is not asked`)]),
    [inDeploy(' --d1 "workers/alerts/migrations/=$STATE_ID"', ""), /alerts.* is not checked/],
    [inDeploy('--d1 "workers/s3-bridge/migrations/=$CATALOG_ID"', ""), /s3-bridge.* is not checked/],
    [inDeploy("{base} workers/s3-bridge/migrations/ workers/alerts/migrations/", "{base} workers/s3-bridge/migrations/"), /alerts.* is not checked/],
    [inDeploy(' --tag "${GITHUB_SHA}"', ""), /no mark/],
    [inDeploy(' --var "RELEASE_SHA:${GITHUB_SHA}"', ""), /no mark/],
  ]) {
    assert.notEqual(broken, text, `${problem} changed nothing`);
    assert.match(liveCheckProblems(broken).join("\n"), problem);
  }
  const alerts = readFileSync(join(__dirname, "../../workers/alerts/tools/deploy.sh"), "utf8");
  assert.match(alerts, /^if ! wr deploy --message "\$message" --var "RELEASE_SHA:\$GITHUB_SHA" --tag "\$GITHUB_SHA" /m);
});

test("the live check reads the alerts database id from the Worker that serves, and stops without one", (t) => {
  const step = steps(jobs(workflow("deploy-production.yml"))["deploy"]).find((text) => text.includes("shared-check live-base"));
  const script = /^ {8}run: \|\n((?: {10}.*\n)+)/m.exec(step)[1].replace(/^ {10}/gm, "");
  const root = mkdtempSync(join(tmpdir(), "live-check-"));
  t.after(() => rmSync(root, { recursive: true }));
  spawnSync("mkdir", [join(root, "scripts")]);
  writeFileSync(join(root, "curl"), '#!/usr/bin/env bash\nfor url; do :; done\nif [[ $url == */deployments ]]; then echo "$DEPLOYMENTS"; elif [[ $url == */versions/v1 ]]; then echo "$VERSION"; else exit 22; fi\n', { mode: 0o755 });
  writeFileSync(join(root, "scripts/shared-check"), '#!/usr/bin/env bash\nprintf "%s\\n" "$@"\nexit "$FOUND"\n', { mode: 0o755 });
  const version = (...bindings) => ({ result: { resources: { bindings } } });
  const run = (versions, answer, FOUND = "0") =>
    spawnSync("bash", ["-e", "-c", script], {
      cwd: root,
      encoding: "utf8",
      env: { PATH: `${root}:${process.env.PATH}`, CLOUDFLARE_ACCOUNT_ID: "a", CLOUDFLARE_API_TOKEN: "t", CATALOG_ID: "catalog", FOUND, DEPLOYMENTS: JSON.stringify({ result: { deployments: [{ versions }] } }), VERSION: JSON.stringify(answer) },
    });
  const one = [{ version_id: "v1", percentage: 100 }];
  const state = version({ type: "plain_text", name: "STATE", id: "no" }, { type: "d1", name: "STATE", id: "state" });
  const good = run(one, state);
  assert.equal(good.status, 0, good.stdout + good.stderr);
  assert.match(good.stdout, /^workers\/s3-bridge\/migrations\/=catalog\n--d1\nworkers\/alerts\/migrations\/=state$/m);
  assert.equal(run(one, state, "1").status, 1, "a finding does not stop the deploy");
  for (const stopped of [run(one, version()), run([...one, ...one], state), run([{ version_id: "v2" }], state)]) {
    assert.notEqual(stopped.status, 0);
    assert.match(stopped.stdout, /::error::Could not read the id of the alerts database/);
    assert.doesNotMatch(stopped.stdout, /live-base/);
  }
});

test("ci.yml: an unsafe migration that is applied by hand fails, and one that the deploy applies only warns", (t) => {
  const all = steps(jobs(ci)["diff-rules"]).filter((step) => step.includes("check-migration-safety.cjs"));
  assert.equal(all.length, 2);
  const [byHand, byDeploy] = all.map((step) => /^ {8}run: (?:\|\n)?((?:.*\n)(?: {10}.*\n)*)/m.exec(step)[1].replace(/^ {10}/gm, ""));
  for (const step of all) assert.doesNotMatch(step, /^(?: {8})?["']?(?:if|continue-on-error|shell)["']?\s*:/m);
  assert.match(byHand, /^node \.github\/scripts\/check-migration-safety\.cjs "\$BASE_SHA" workers\/s3-bridge\/pg workers\/alerts\/migrations$/m);
  assert.match(byDeploy, /"\$BASE_SHA" workers\/s3-bridge\/migrations > /);
  const root = mkdtempSync(join(tmpdir(), "d1-warning-"));
  t.after(() => rmSync(root, { recursive: true }));
  writeFileSync(join(root, "node"), '#!/usr/bin/env bash\necho "::error file=a.sql::drops a"\nexit "$FOUND"\n', { mode: 0o755 });
  const run = (script, FOUND) => spawnSync("bash", ["-e", "-c", script], { cwd: root, encoding: "utf8", env: { PATH: `${root}:${process.env.PATH}`, BASE_SHA: "a", FOUND } });
  assert.equal(run(byHand, "1").status, 1);
  assert.equal(run(byDeploy, "0").status, 0);
  assert.equal(run(byDeploy, "1").status, 0);
  assert.equal(run(byDeploy, "1").stdout, "::warning file=a.sql::drops a\n");
  assert.notEqual(run(byDeploy, "2").status, 0, "a check that did not run passes");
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
