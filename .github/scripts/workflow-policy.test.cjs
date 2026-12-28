const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } = require("node:fs");
const { tmpdir } = require("node:os");
const { dirname, join } = require("node:path");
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

// Decodes YAML with PyYAML, because Node has no YAML reader. Every scalar stays a string.
function parseYaml(texts) {
  const script = "import json, sys, yaml\njson.dump([yaml.load(t, yaml.BaseLoader) for t in json.load(sys.stdin)], sys.stdout)";
  const run = spawnSync("python3", ["-I", "-c", script], { input: JSON.stringify(texts), encoding: "utf8" });
  assert.equal(run.status, 0, `python3 with PyYAML must read the file: ${run.stderr}`);
  return JSON.parse(run.stdout);
}

// Every key and value, since a command can also come from `env`, `with` or a matrix.
function strings(node) {
  if (typeof node === "string") return [node];
  if (Array.isArray(node)) return node.flatMap(strings);
  return Object.entries(node ?? {}).flatMap(([key, value]) => [key, ...strings(value)]);
}

// A `#` starts a comment only if its line alone agrees. An apostrophe in a heredoc can put the
// quotes of the whole script out of step, and text must not be skipped then.
function startsComment(text, at) {
  const line = text.slice(text.lastIndexOf("\n", at - 1) + 1, at);
  const rest = line.replace(/\\.|'[^']*'|"(?:\\.|[^"\\])*"/g, "_");
  return /(?:^|[\s;&|()])$/.test(line) && !/['"]|\$\{[^}]*$/.test(rest);
}

// The simple commands of a script as unquoted words. Quoted text with a space or an operator is
// read as a script too, for `bash -c '...'`. `open` marks a command cut by `(` or a backtick.
function shellCommands(script, quoted = false) {
  const text = script.replace(/\\\r?\n/g, "");
  const found = [];
  let words = [];
  let word = null;
  let redirect = false;
  const endWord = () => {
    if (word === null) return;
    if (/[\s;&|()`]/.test(word)) found.push(...shellCommands(word, true));
    if (!redirect) words.push(word);
    redirect = false;
    word = null;
  };
  const endCommand = (open) => {
    endWord();
    if (words.length > 0) found.push({ words, open });
    words = [];
    redirect = false;
  };
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    const operator = /^&?[<>]+[&|-]?/.exec(text.slice(i, i + 5))?.[0];
    if (c === "'" || c === '"') {
      word ??= "";
      for (i++; i < text.length && text[i] !== c; i++) {
        if (c === '"' && text[i] === "\\" && /["\\$`]/.test(text[i + 1] ?? "")) i++;
        word += text[i];
      }
    } else if (c === "\\") {
      word = (word ?? "") + (text[++i] ?? "");
    } else if (c === "#" && word === null && !quoted && startsComment(text, i)) {
      i = (text.indexOf("\n", i) + 1 || text.length + 1) - 2;
    } else if (operator) {
      if (/^\d+$/.test(word ?? "")) word = null;
      endWord();
      redirect = true;
      i += operator.length - 1;
    } else if (/[\n;&|()`]/.test(c)) {
      endCommand(c === "(" || c === "`");
    } else if (/\s/.test(c)) {
      endWord();
    } else {
      word = (word ?? "") + c;
    }
  }
  endCommand(false);
  return found;
}

// `rustup default` is not here: rust-toolchain.toml outranks it, so a minimum-version job that
// used it would test the pinned release.
function allowedRustup([noun, verb, ...args], minimum) {
  if (noun === "override" && verb === "set") return args.length === 1 && /^1\.(?:89|91)$/.test(args[0]);
  if (noun !== "toolchain" || verb !== "install") return false;
  const releases = [];
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--no-self-update" || /^--(?:profile|component|target)=/.test(args[i])) continue;
    if (/^--(?:profile|component|target)$/.test(args[i])) i++;
    else releases.push(args[i]);
  }
  return releases.length === 0 || (releases.length === 1 && minimum.test(releases[0]));
}

// What a parsed workflow or action has that can select a release rust-toolchain.toml does not name.
function unpinnedRust(node) {
  const found = usesOf(node).filter((ref) => ref.includes("rust-toolchain"));
  for (const text of strings(node)) {
    // `$version` counts only in the loop that reads each package's rust-version.
    const minimum = text.includes(".rust_version") ? /^(?:1\.89|1\.91|\$version)$/ : /^1\.(?:89|91)$/;
    for (const { words, open } of shellCommands(text)) {
      const bad = words.some((word, i) => {
        const [tool, next] = [word.replace(/^.*[^\w-]/s, ""), words[i + 1]];
        if (/RUSTUP_TOOLCHAIN|\+(?:stable|beta|nightly)\b/.test(word)) return true;
        if (/\brustup$/.test(tool)) {
          return open || (next === undefined ? words.includes("xargs") : !allowedRustup(words.slice(i + 1), minimum));
        }
        return /^(?:cargo|clippy-driver|rust(?:c|doc|fmt))$/.test(tool) && /^\+/.test(next) && !minimum.test(next.slice(1));
      });
      if (bad) found.push(words.join(" "));
    }
  }
  return found;
}

function usesOf(node) {
  if (Array.isArray(node)) return node.flatMap(usesOf);
  if (node === null || typeof node !== "object") return [];
  return Object.entries(node).flatMap(([key, value]) => (key === "uses" && typeof value === "string" ? [value] : usesOf(value)));
}

// Every workflow, every action in .github/actions, and each action elsewhere in the repository that one of them uses.
function rustSources(root) {
  const files = ["workflows", "actions"].flatMap((folder) =>
    readdirSync(join(root, ".github", folder), { recursive: true })
      .filter((f) => (folder === "workflows" ? /\.ya?ml$/ : /(?:^|\/)action\.ya?ml$/).test(f))
      .map((f) => `.github/${folder}/${f}`),
  );
  const sources = new Map();
  for (let next = files; next.length > 0; ) {
    const docs = parseYaml(next.map((file) => readFileSync(join(root, file), "utf8")));
    next.forEach((file, n) => sources.set(file, docs[n]));
    const local = docs.flatMap(usesOf).filter((ref) => /^(?:\.|\$)\//.test(ref) && !/\.ya?ml$/.test(ref));
    const actions = local.map((ref) => {
      const names = ["action.yml", "action.yaml"].map((name) => join(ref.slice(2), name));
      const file = names.find((name) => existsSync(join(root, name)));
      assert.ok(file, `${ref} has no action.yml to check`);
      return file;
    });
    next = [...new Set(actions)].filter((file) => !sources.has(file));
  }
  return sources;
}

const step = (run) => `jobs:\n  a:\n    steps:\n      - run: ${run}\n`;
const block = (script) => step(`|\n${script.replace(/^/gm, "          ")}`);
const PIN = "rustup toolchain install --no-self-update";

test("Rust: rust-toolchain.toml names one exact release", () => {
  const pin = readFileSync(join(__dirname, "..", "..", "rust-toolchain.toml"), "utf8");
  assert.match(pin, /^channel = "1\.\d+\.\d+"$/m);
});

test("Rust: workflows and actions install only that release or a minimum version", () => {
  const sources = rustSources(join(__dirname, "..", ".."));
  assert.ok(sources.has(".github/actions/setup-ci-deps/action.yml"));
  for (const [file, node] of sources) {
    assert.deepEqual(unpinnedRust(node), [], `${file} selects Rust outside rust-toolchain.toml`);
  }
});

test("Rust: the check finds each way to another release", () => {
  const bad = [
    step(`>-\n          ${PIN}\n          stable`),
    step(">-\n          rustup\n          override set stable"),
    step(`"${PIN}\\\n          \\ 1.100.1"`),
    step(`${PIN} 1.100.1`),
    step(`${PIN} 1.91 stable`),
    step("rustup toolchain install 1.91 --override"),
    step("rustup override set 1.91 --path elsewhere"),
    block("rustup toolchain install --profile minimal \\\n  stable"),
    step("rustup install nightly"),
    step("rustup default 1.91"),
    step("rustup update"),
    step(`${PIN} > /dev/null stable`),
    step(`${PIN} $(cat release)`),
    step("rustup `cat command`"),
    step("xargs rustup < command"),
    block('version=stable\nrustup toolchain install "$version"\ncargo "+$version" build'),
    step("true && $HOME/.cargo/bin/rustup override set stable"),
    step("bash -c 'rustup update stable'"),
    step('echo "$(rustup default "stable")"'),
    block("echo \"it's # quoted\"; rustup default stable"),
    block("cat <<EOF\nit's\nEOF\necho \"don't # x\"; rustup default stable"),
    block("echo ${x/ #/}; rustup default stable"),
    step("cargo +stable build"),
    step("cargo +1.100.1 build"),
    step('cargo "+$channel" build'),
    step("export RUSTUP_TOOLCHAIN=1.89"),
    "env:\n  RUSTUP_TOOLCHAIN: 1.101.0\n",
    "x: &x rustup default stable\njobs:\n  a:\n    steps:\n      - run: *x\n",
    "jobs:\n  a:\n    steps:\n      - uses: dtolnay/rust-toolchain@0123456789012345678901234567890123456789\n",
  ];
  parseYaml(bad).forEach((node, n) => assert.notDeepEqual(unpinnedRust(node), [], bad[n]));
});

test("Rust: the check accepts the pin, a minimum version and comments", () => {
  const good = [
    step(PIN),
    step(`${PIN} # stable pin`),
    block(`${PIN} # not \`rustup default stable\`, it's pinned\n# cargo +nightly build`),
    step(`>-\n          ${PIN}\n          --component clippy --target=wasm32-unknown-unknown`),
    block("if ! rustup toolchain install 1.91 --profile minimal >log 2>&1; then exit 1; fi\nrustup override set 1.91"),
    block('jq .rust_version | while read -r version; do\nrustup toolchain install "$version" < /dev/null\ncargo "+$version" check\ndone'),
    step("command -v rustup && date +%s && echo stable"),
  ];
  parseYaml(good).forEach((node, n) => assert.deepEqual(unpinnedRust(node), [], good[n]));
});

test("Rust: the check follows a workflow to a local action outside .github", (t) => {
  const root = mkdtempSync(join(tmpdir(), "rust-sources-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const write = (file, text) => {
    mkdirSync(dirname(join(root, file)), { recursive: true });
    writeFileSync(join(root, file), text);
  };
  const composite = (steps) => `runs:\n  using: composite\n  steps:\n${steps}`;
  write(".github/workflows/a.yml", "jobs:\n  a:\n    steps:\n      - uses: ./tools/one\n");
  write(".github/actions/x/y/action.yaml", composite("    - run: cargo +beta build\n"));
  write("tools/one/action.yml", composite("    - uses: $/tools/two\n"));
  write("tools/two/action.yaml", composite("    - run: >-\n        rustup default\n        stable\n"));
  const refused = [...rustSources(root)].filter(([, node]) => unpinnedRust(node).length > 0);
  assert.deepEqual(refused.map(([file]) => file).sort(), [".github/actions/x/y/action.yaml", "tools/two/action.yaml"]);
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

const CURRENT = ".github/scripts/deploy-current.sh";
const DEPLOY = ".github/workflows/deploy-production.yml";

// A real main with one deployed commit, and a shallow checkout of that commit as the deploy jobs have it.
// `merges` change main after it: each maps a path to its new text, to null (deleted) or to { from } (moved).
function deployHistory(t, merges = [], workflow = readFileSync(join(dir, "deploy-production.yml"), "utf8")) {
  const root = mkdtempSync(join(tmpdir(), "deploy-current-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const [origin, checkout] = [join(root, "origin"), join(root, "checkout")];
  const env = {
    PATH: process.env.PATH,
    HOME: root,
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_CONFIG_COUNT: "1",
    GIT_CONFIG_KEY_0: `url.file://${origin}.insteadOf`,
    GIT_CONFIG_VALUE_0: "https://github.com/owner/repo",
    GITHUB_REPOSITORY: "owner/repo",
    GITHUB_STEP_SUMMARY: "/dev/null",
  };
  const git = (cwd, ...args) => {
    const run = spawnSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.test", ...args], { cwd, env, encoding: "utf8" });
    assert.equal(run.status, 0, run.stderr);
    return run.stdout.trim();
  };
  const commit = (files) => {
    for (const [path, change] of Object.entries(files)) {
      const file = join(origin, path);
      mkdirSync(dirname(file), { recursive: true });
      if (change === null) rmSync(file);
      else if (change.from) renameSync(join(origin, change.from), file);
      else writeFileSync(file, change);
    }
    git(origin, "add", "-A");
    git(origin, "commit", "-qm", "merge");
    return git(origin, "rev-parse", "HEAD");
  };
  mkdirSync(join(origin, dirname(CURRENT)), { recursive: true });
  git(origin, "init", "-qb", "main");
  cpSync(join(__dirname, "deploy-current.sh"), join(origin, CURRENT));
  const sha = commit({
    [DEPLOY]: workflow,
    "crates/a/src/lib.rs": "pub fn shipped() {}\n",
    "crates/a/src/helper.rs": "pub fn helper() {}\n",
    "crates/a/tests/it.rs": "#[test] fn works() {}\n",
  });
  git(root, "clone", "-q", "--depth=1", `file://${origin}`, checkout);
  const shas = merges.map(commit);
  return { checkout, env: { ...env, GITHUB_SHA: sha }, origin, shas };
}

const current = ({ checkout, env }) => {
  const run = spawnSync("bash", [CURRENT], { cwd: checkout, env, encoding: "utf8" });
  return run.status === 0 ? run.stdout.trim() : `failed: ${run.stderr.trim()}`;
};

const workflow = readFileSync(join(dir, "deploy-production.yml"), "utf8");
const ignoring = (path) => workflow.replace("    paths-ignore:\n", `    paths-ignore:\n      - ${path}\n`);

test("a deploy stays current while main gains only files that start no run", (t) => {
  for (const [name, ...merges] of [
    ["nothing merged"],
    ["a changed and a new test", { "crates/a/tests/it.rs": "// changed\n", "crates/a/tests/data/new.json": "{}" }],
    ["several merges", { "crates/a/tests/it.rs": null }, { "workers/pg-load/tests/new.rs": "" }],
    ["the files that steer a deploy", { [DEPLOY]: `${workflow}# changed\n`, [CURRENT]: "exit 1\n", "docs/internals/01_architecture.md": "" }],
    ["a file that the same merge starts to ignore", { [DEPLOY]: ignoring("docs/new.md"), "docs/new.md": "" }],
  ]) {
    assert.equal(current(deployHistory(t, merges)), "true", name);
  }
});

test("a deploy is superseded once main gains any other file", (t) => {
  const tests = { "crates/a/tests/it.rs": "// changed\n" };
  const source = { "crates/a/src/lib.rs": "pub fn newer() {}\n" };
  for (const [name, ...merges] of [
    ["source", source],
    ["tests and source in one merge", { ...tests, ...source }],
    ["source, then tests", source, tests],
    ["tests, then source", tests, source],
    ["source moved into tests", { "crates/a/tests/helper.rs": { from: "crates/a/src/helper.rs" } }],
    ["a test moved into source", { "crates/a/src/it.rs": { from: "crates/a/tests/it.rs" } }],
    ["a unit test file", { "crates/a/src/lib_tests.rs": "" }],
    ["a deeper tests folder", { "crates/a/src/tests/mod.rs": "" }],
    ["another workflow", { ".github/workflows/ci.yml": "" }],
    ["another script", { ".github/scripts/build.sh": "" }],
    ["a test that the same merge stops ignoring", { [DEPLOY]: workflow.replace("      - crates/*/tests/**\n", ""), ...tests }],
  ]) {
    assert.equal(current(deployHistory(t, merges)), "false", name);
  }
});

test("a deploy that cannot be compared with main fails instead of deploying or skipping", (t) => {
  const offline = deployHistory(t);
  rmSync(offline.origin, { recursive: true });
  assert.match(current(offline), /^failed: /);
  const unknown = deployHistory(t);
  unknown.env.GITHUB_SHA = "0".repeat(40);
  assert.match(current(unknown), /^failed: .*could not compare/s);
  assert.match(current(deployHistory(t, [], "on:\n  push:\n")), /^failed: .*no paths-ignore/s);
});

test("a push that changes only tests deploys nothing, and a manual run always can", () => {
  const { text } = workflows.find(({ file }) => file === "deploy-production.yml");
  assert.match(
    text,
    /^on:\n {2}push:\n {4}branches:\n {6}- main\n {4}paths-ignore:\n {6}- crates\/\*\/tests\/\*\*\n {6}- workers\/\*\/tests\/\*\*\n {6}- \.github\/workflows\/deploy-production\.yml\n {6}- \.github\/scripts\/deploy-current\.sh\n {6}- \.github\/scripts\/workflow-policy\.test\.cjs\n {6}- docs\/internals\/01_architecture\.md\n {2}workflow_dispatch:\n/m,
  );
  for (const name of ["deploy-build", "deploy", "deploy-alerts", "deploy-console"]) {
    assert.ok(jobs(text)[name].includes(`fresh=$(${CURRENT})\n`), `${name} does not check for a newer run`);
  }
});

// Runs the real console gate and commit-status scripts, as if S3 and alerts had deployed.
async function consoleRelease(t, { missing, merges = [], runs = merges.map(() => true), promotion = "success" }) {
  const deploy = jobs(workflows.find(({ file }) => file === "deploy-production.yml").text);
  const gate = steps(deploy["deploy-console"]).find((step) => step.startsWith("id: gate\n"));
  const [gateEnv, gateScript] = gate.split("        run: |\n");
  const statusScript = deploy["publish-status"].split("          script: |\n")[1];
  const { checkout, env, shas } = deployHistory(t, merges);

  for (const [, name, checks] of gateEnv.matchAll(/^ {10}(\w+): \$\{\{ (.+) \}\}$/gm)) {
    env[name] = String(!checks.split(" && ").includes(`secrets.${missing} != ''`));
  }
  env.GITHUB_OUTPUT = join(checkout, "..", "output");
  writeFileSync(env.GITHUB_OUTPUT, "");
  const run = spawnSync("bash", ["-c", gateScript], { cwd: checkout, encoding: "utf8", env });
  const written = readFileSync(env.GITHUB_OUTPUT, "utf8").trim().split("\n");
  const outputs = Object.fromEntries(written.map((line) => line.split("=")));
  const job = run.status !== 0 ? "failure" : outputs.run ? promotion : "success";

  let status;
  const rest = {
    repos: {
      compareCommitsWithBasehead: async ({ basehead }) => {
        assert.equal(basehead, `${env.GITHUB_SHA}...main`);
        return { data: { commits: shas.map((sha) => ({ sha })) } };
      },
      createCommitStatus: async (sent) => (status = sent),
    },
    actions: {
      listWorkflowRuns: async () => ({
        data: { workflow_runs: [...shas.filter((_, n) => runs[n]), env.GITHUB_SHA].map((head_sha) => ({ head_sha })) },
      }),
    },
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
    { repo: { owner: "owner", repo: "repo" }, sha: env.GITHUB_SHA },
  );
  return { job, log: run.stdout, state: status.state, description: status.description };
}

test("deploy-production.yml: a missing console setting fails the release", async (t) => {
  const newer = { "crates/a/src/lib.rs": "pub fn newer() {}\n" };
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

    const superseded = await consoleRelease(t, { missing, merges: [newer] });
    assert.deepEqual([superseded.job, superseded.state], ["success", "success"], missing);
    assert.match(superseded.description, /^Superseded/);
  }
  const promoted = await consoleRelease(t, {});
  assert.deepEqual([promoted.job, promoted.state], ["success", "success"]);
  const failed = await consoleRelease(t, { promotion: "failure" });
  assert.deepEqual([failed.job, failed.state], ["failure", "failure"]);
  assert.doesNotMatch(failed.description, /setting missing/);
});

test("deploy-production.yml: merges that change only tests neither stop a release nor hide the newer one", async (t) => {
  const newer = { "crates/a/src/lib.rs": "pub fn newer() {}\n" };
  const tests = { "crates/a/tests/it.rs": "// changed\n" };
  const promoted = await consoleRelease(t, { merges: [tests], runs: [false] });
  assert.equal(promoted.description, "Production deploy completed.");
  const superseded = await consoleRelease(t, { merges: [newer, tests], runs: [true, false] });
  assert.deepEqual([superseded.state, superseded.description], ["success", "Superseded by a newer main deploy."]);
  const lost = await consoleRelease(t, { merges: [newer, tests], runs: [false, false] });
  assert.deepEqual([lost.state, lost.description], ["failure", "Production deploy did not complete."]);
});
