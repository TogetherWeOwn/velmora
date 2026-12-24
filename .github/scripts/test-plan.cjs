// Every cargo test run of ci.yml: which part of which job runs each target in each configuration.
// usage: node test-plan.cjs matrix | run <job> <part> <report dir> | check <areas> <report dir>
// matrix prints the parts of each job, run runs one part and reports what ran, and check fails
// unless the reports together hold every planned test once.
const { execFileSync, spawnSync } = require("node:child_process");
const { createHash } = require("node:crypto");
const { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } = require("node:fs");
const { dirname, join, relative } = require("node:path");

// Seconds a test file adds to its job, compile and run, from CI runs of 2026-12-23 and 24.
// They only balance the parts: a file with no entry, or a wrong one, still runs in one part.
const native = {
  scrub: 150, recovery: 90, hot_tier: 64, sliced_parts: 45, recovery_copy: 45,
  recovery_segment_boundary: 42, delete_objects_batch: 37, conditional_writes: 33, intent_sweep: 31,
  slice: 25, sliced_put: 24, gate_permits: 16, gc_orphans: 14, recovery_segmented: 13,
  nntp_verify_light: 13, jobs: 12, nntp_release_invariant: 12, rs_parity: 11, service_get: 11,
};
const postgres = {
  scrub: 365, pg_transport_diff: 330, hot_tier: 187, gate_permits: 85, sql_objects: 72, conditional_writes: 71,
  recovery: 54, delete_objects_batch: 53, jobs: 50, intent_sweep: 42,
  pg_usage_counters: 55, recovery_copy: 36, pg_w1_transport: 34, recovery_segment_boundary: 32,
  recovery_segmented: 31, sql_permits: 27, sql_read: 25, service_list: 25, sliced_parts: 22,
  gc_orphans: 20, sliced_put: 19, slice: 16, sql_publish: 16, pg_single_sync: 14, usage: 14,
  service_get: 13, sql_outbox: 10, nntp_verify_light: 10,
};
const UNLISTED = 4;

const engine = { area: "engine", packages: ["velmora"] };
const wasm = { ...engine, job: "rust-tls-pq-wasm", defaults: false, target: "wasm32-unknown-unknown", only: ["pq_kx_wasm"] };
const onPostgres = {
  area: "bridge", packages: ["velmora-bridge"], features: ["testkit-pg", "pg-test-record"], postgres: true,
  args: ["--test-threads=4"],
};

// packages: null is the workspace. only: these targets, not all. doc: the doc tests too.
// filter: only the tests with this text in their name. parts: the size of the job's matrix.
// first: seconds of the library tests and of the job's other steps, which part 1 runs.
const SUITES = [
  { job: "rust-test", area: "rust", packages: null, features: ["velmora-recover/recovery-cli"], doc: true, nextest: true, parts: 3, first: 85, weights: native },
  { ...engine, job: "rust-test-features", defaults: false, doc: true },
  { ...engine, job: "rust-test-features", defaults: false, features: ["archive-provider"], only: ["lib"], filter: "archive::" },
  { ...engine, job: "rust-test-features", defaults: false, features: ["archive-provider"], only: ["archive_provider"] },
  { ...engine, job: "rust-test-features", features: ["worker-pinned-tls"], only: ["lib"] },
  { ...wasm, features: ["worker-socks5-tls"] },
  { ...wasm, features: ["worker-pinned-tls"] },
  { job: "bridge-native", area: "bridge", packages: ["velmora-s3-proto", "velmora-bridge"], doc: true, nextest: true, parts: 3, first: 95, weights: native },
  { job: "bridge-native", area: "bridge", packages: ["velmora-bridge"], features: ["pg-test-record"], nextest: true, only: ["lib"], filter: "pg_manifest_tests" },
  { ...onPostgres, job: "bridge-postgres", parts: 5, first: 15, weights: postgres },
  { ...onPostgres, job: "bridge-postgres-coverage", only: ["pg_statements"], filter: "catalog_statement_coverage", args: ["--ignored", "--nocapture"] },
  {
    ...onPostgres, job: "bridge-postgres-differential", parts: 2, weights: { ...postgres, gate_permits: 280 },
    env: { VELMORA_TEST_PG_DIFFERENTIAL: "1" },
    only: ["gate_permits", "sql_objects", "sql_outbox", "sql_permits", "sql_uploads", "sql_publish", "sql_hot", "multipart", "conditional_writes", "usage"],
    skip: [
      "a_replay_leaves_the_rows_the_per_extent_statements_left",
      "complete_leaves_the_rows_the_per_extent_statements_left",
      "unread_plans_are_read_in_runs_bounded_by_their_bytes",
    ],
  },
];

const LIBRARY = ["lib", "rlib", "cdylib"];

function targetsOf(metadata, { job, packages, only, doc }) {
  const chosen = metadata.packages.filter((p) => !packages || packages.includes(p.name));
  const all = chosen.flatMap((p) =>
    p.targets.flatMap((t) => {
      const kind = t.kind.every((k) => LIBRARY.includes(k)) ? "lib" : t.kind.join();
      if (t.test && !["lib", "bin", "test"].includes(kind)) throw new Error(`${p.name}: no job runs the tests of a ${kind} target`);
      const target = { package: p.name, kind, name: t.name, path: relative(dirname(p.manifest_path), t.src_path) };
      return [...(t.test ? [target] : []), ...(t.doctest ? [{ ...target, kind: "doc" }] : [])];
    }),
  );
  const named = (t) => (t.kind === "test" ? only.includes(t.name) : t.kind === "lib" && only.includes("lib"));
  const own = all.filter((t) => (only ? named(t) : t.kind !== "doc" || doc));
  const gone = [
    ...(packages ?? []).filter((name) => !chosen.some((p) => p.name === name)),
    ...(only ?? []).filter((name) => !own.some((t) => (t.kind === "lib" ? "lib" : t.name) === name)),
  ];
  if (gone.length) throw new Error(`${job}: there is no ${gone.join(" and no ")} to test`);
  return own;
}

// The library, binary and doc tests go to part 1. The same file name in two packages is one `--test` flag.
function split(targets, { parts = 1, first = 0, weights = {} }) {
  const shares = Array.from({ length: parts }, (_, i) => ({ load: i ? 0 : first, targets: i ? [] : targets.filter((t) => t.kind !== "test") }));
  const weight = (file) => weights[file] ?? UNLISTED;
  const files = [...new Set(targets.filter((t) => t.kind === "test").map((t) => t.name))];
  for (const file of files.sort((a, b) => weight(b) - weight(a) || (a < b ? -1 : 1))) {
    const lightest = shares.reduce((a, b) => (b.load < a.load ? b : a));
    lightest.load += weight(file);
    lightest.targets.push(...targets.filter((t) => t.kind === "test" && t.name === file));
  }
  return shares.map((share) => share.targets);
}

const id = (t) => [t.package, t.kind, ...(["bin", "test"].includes(t.kind) ? [t.name] : [])].join(" ");

// The parts of the jobs that run for these areas, each with its suites and their targets.
function plan(metadata, areas = null, suites = SUITES) {
  const parts = [];
  const assigned = new Map();
  for (const suite of suites.filter((s) => !areas || areas.includes(s.area))) {
    const { job, packages, defaults, features, target, env, postgres: onServer, args } = suite;
    const settings = JSON.stringify([packages, defaults, features, target, env, onServer, args?.includes("--ignored")]);
    split(targetsOf(metadata, suite), suite).forEach((targets, i) => {
      if (!targets.length) throw new Error(`${job}: part ${i + 1} has no tests`);
      for (const t of targets) {
        const key = `${id(t)} ${settings}`;
        if (assigned.has(key)) throw new Error(`${id(t)} is in ${assigned.get(key)} and in ${job} with the same settings`);
        assigned.set(key, job);
      }
      let part = parts.find((p) => p.job === job && p.part === i + 1);
      if (!part) parts.push((part = { job, part: i + 1, runs: [] }));
      part.runs.push({ suite, targets });
    });
  }
  return parts;
}

const selection = ({ packages, defaults, features = [], target }) => [
  ...(packages ? packages.flatMap((p) => ["-p", p]) : ["--workspace"]),
  ...(defaults === false ? ["--no-default-features"] : []),
  ...(features.length ? ["--features", features.join()] : []),
  ...(target ? ["--target", target] : []),
];

function flags(targets) {
  const has = (kind) => targets.some((t) => t.kind === kind);
  const files = [...new Set(targets.filter((t) => t.kind === "test").map((t) => t.name))];
  return [...(has("lib") ? ["--lib"] : []), ...(has("bin") ? ["--bins"] : []), ...files.sort().flatMap((file) => ["--test", file])];
}

const read = (command, args) => execFileSync(command, args, { encoding: "utf8", maxBuffer: 2 ** 30, stdio: ["ignore", "pipe", "inherit"] });
const workspace = () => JSON.parse(read("cargo", ["metadata", "--locked", "--no-deps", "--format-version", "1"]));

// What decides how the tests of a package behave: the compiler, the backend, and the resolved
// features of the package and of everything it links. Two suites with other flags can agree here.
function configurations(suite, tree, compiler) {
  const crates = new Map();
  let root;
  for (const line of tree.split("\n").filter(Boolean)) {
    const [, depth, name, version, features] = /^(\d+) (\S+) (\S+).* \[(.*?)\]/.exec(line);
    if (depth === "0") crates.set(name, { features, linked: new Set() });
    if (depth === "0") root = name;
    crates.get(root).linked.add(`${name} ${version} [${features}]`);
  }
  const settings = [compiler, suite.target ?? "host", suite.postgres ? "PostgreSQL" : "no PostgreSQL", ...Object.entries(suite.env ?? {}).map((e) => e.join("="))];
  return Object.fromEntries(
    [...crates].map(([name, { features, linked }]) => {
      const hash = createHash("sha256").update(JSON.stringify([settings, [...linked].sort()])).digest("hex");
      return [name, `${hash.slice(0, 12)} [${features}] ${settings.join(", ")}`];
    }),
  );
}

// Reads one stream that holds the stdout and the stderr of `cargo test`, in the order they were written.
function readCargo(output, targets) {
  const found = [];
  let now;
  for (const line of output.replace(/\x1b\[[0-9;]*[A-Za-z]/g, "").split(/\r?\n/)) {
    const [, path, crate] = /^\s+(?:Running (?:unittests )?(\S+) \(|Doc-tests (\S+)$)/.exec(line) ?? [];
    if (path || crate) {
      const target = targets.find((t) => (path ? t.kind !== "doc" && t.path === path : t.kind === "doc" && t.name === crate));
      now = { target: target ? id(target) : `unplanned ${path ?? crate}`, package: target?.package, announced: null, ran: [], ignored: [], left: 0 };
      found.push(now);
      continue;
    }
    const [, count] = /^running (\d+) tests?$/.exec(line) ?? [];
    if (count && now && now.announced === null) now.announced = Number(count);
    const [, test, result] = /^test (.+?)(?: - should panic)? \.\.\. (ok|FAILED|ignored)/.exec(line) ?? [];
    if (test && now) now[result === "ignored" ? "ignored" : "ran"].push(test);
    const [, left] = /^test result: .* (\d+) filtered out/.exec(line) ?? [];
    if (left && now) now.left = Number(left);
  }
  return found;
}

function readNextest(list, junit) {
  const ran = [...junit.matchAll(/<testcase name="([^"]+)" classname="([^"]+)"/g)];
  return Object.values(list["rust-suites"]).map((s) => {
    const cases = Object.entries(s.testcases);
    const chosen = cases.filter(([, c]) => c["filter-match"].status === "matches" || c.ignored);
    const kind = ["bin", "test"].includes(s.kind) ? s.kind : "lib";
    return {
      target: id({ package: s["package-name"], kind, name: s["binary-name"] }),
      package: s["package-name"],
      announced: chosen.length,
      ran: ran.filter(([, , binary]) => binary === s["binary-id"]).map(([, test]) => test),
      ignored: chosen.filter(([, c]) => c.ignored).map(([test]) => test),
      left: cases.length - chosen.length,
    };
  });
}

function runSuite({ suite, targets }) {
  if (Boolean(suite.postgres) !== Boolean(process.env.VELMORA_TEST_PG_URL)) throw new Error(`${suite.job}: VELMORA_TEST_PG_URL does not fit the plan`);
  const env = { ...process.env, ...suite.env };
  const results = [];
  let failed = false;
  const go = (args) => {
    console.log(`$ cargo ${args.join(" ")}`);
    const log = join(process.env.RUNNER_TEMP, "cargo-output");
    const { status } = spawnSync("bash", ["-c", 'set -o pipefail; log=$1; shift; cargo "$@" 2>&1 | tee "$log"', "cargo", log, ...args], { env, stdio: "inherit" });
    failed ||= status !== 0;
    return readFileSync(log, "utf8");
  };
  const tests = targets.filter((t) => t.kind !== "doc");
  const docs = targets.filter((t) => t.kind === "doc");
  const chosen = ["--locked", ...selection(suite)];
  const filter = suite.filter ? [suite.filter] : [];
  if (suite.nextest) {
    const junit = join("target", "nextest", "default", "junit.xml");
    rmSync(junit, { force: true });
    go(["nextest", "run", ...chosen, ...flags(tests), "--no-fail-fast", "--no-tests=fail", ...filter]);
    if (existsSync(junit)) {
      const list = read("cargo", ["nextest", "list", ...chosen, ...flags(tests), "--message-format", "json", ...filter]);
      results.push(...readNextest(JSON.parse(list), readFileSync(junit, "utf8")));
    }
  } else {
    const after = [...(suite.args ?? []), ...(suite.skip ?? []).flatMap((name) => ["--skip", name])];
    results.push(...readCargo(go(["test", ...chosen, ...flags(tests), "--no-fail-fast", ...filter, "--", ...after]), tests));
  }
  if (docs.length) results.push(...readCargo(go(["test", ...chosen, "--doc", "--no-fail-fast"]), docs));
  const tree = read("cargo", ["tree", ...chosen, "-e", "normal,build,dev", "--prefix", "depth", "--no-dedupe", "-f", " {p} [{f}]"]);
  const settings = configurations(suite, tree, read("rustc", ["--version"]).trim());
  return { failed, results: results.map((r) => ({ ...r, configuration: settings[r.package] ?? "unknown" })) };
}

// Returns what is wrong: a planned test that did not run once, or one that nobody planned.
function check(parts, reports, revision) {
  const wrong = [];
  const ranIn = new Map();
  for (const report of reports) {
    const where = `${report.job} (${report.part})`;
    const planned = parts.find((p) => p.job === report.job && p.part === report.part);
    if (!planned) wrong.push(`${where} is not in the plan`);
    if (report.revision !== revision) wrong.push(`${where} tested ${report.revision}, not ${revision}`);
    planned?.runs.forEach(({ suite, targets }, i) => {
      const results = report.runs[i] ?? [];
      for (const t of targets.map(id)) {
        const times = results.filter((r) => r.target === t).length;
        if (times !== 1) wrong.push(`${where} ran ${t} ${times} times`);
      }
      for (const r of results) {
        if (!targets.map(id).includes(r.target)) wrong.push(`${where} ran ${r.target}, which is not in its plan`);
        const lost = r.announced === null ? "all" : r.announced - r.ran.length - r.ignored.length;
        if (lost) wrong.push(`${where}: ${lost} tests of ${r.target} have no result`);
        if (r.left && !suite.filter && !suite.skip) wrong.push(`${where} left out ${r.left} tests of ${r.target}`);
        for (const test of r.ran) {
          const key = `${r.target} ${test} in ${r.configuration}`;
          if (ranIn.has(key)) wrong.push(`${key} ran in ${ranIn.get(key)} and in ${where}`);
          ranIn.set(key, where);
        }
      }
    });
  }
  for (const { job, part } of parts) {
    const count = reports.filter((r) => r.job === job && r.part === part).length;
    if (count !== 1) wrong.push(`${job} (${part}) has ${count} reports`);
  }
  return { wrong, ran: ranIn.size };
}

module.exports = { SUITES, check, configurations, id, plan, readCargo, readNextest, targetsOf, workspace };

function main([command, ...args]) {
  if (command === "matrix") {
    const jobs = {};
    for (const { job, part } of plan(workspace())) (jobs[job] ??= []).push(part);
    console.log(`tests=${JSON.stringify(jobs)}`);
  } else if (command === "run") {
    const [job, part, dir] = [args[0], Number(args[1]), args[2]];
    const planned = plan(workspace()).find((p) => p.job === job && p.part === part);
    if (!planned) throw new Error(`${job} has no part ${part}`);
    const runs = planned.runs.map(runSuite);
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, `${job}-${part}.json`), JSON.stringify({ job, part, revision: process.env.GITHUB_SHA, runs: runs.map((r) => r.results) }));
    process.exitCode = runs.some((r) => r.failed) ? 1 : 0;
  } else if (command === "check") {
    const areas = Object.entries(JSON.parse(args[0])).filter(([, on]) => on === "true").map(([area]) => area);
    mkdirSync(args[1], { recursive: true });
    const reports = readdirSync(args[1]).map((file) => JSON.parse(readFileSync(join(args[1], file), "utf8")));
    const { wrong, ran } = check(plan(workspace(), areas), reports, process.env.GITHUB_SHA);
    for (const line of wrong) console.error(`::error::${line}`);
    console.log(`${reports.length} parts ran ${ran} tests, each once; ${wrong.length} problems`);
    process.exitCode = wrong.length ? 1 : 0;
  } else throw new Error(`unknown command ${command}`);
}

if (require.main === module) main(process.argv.slice(2));
