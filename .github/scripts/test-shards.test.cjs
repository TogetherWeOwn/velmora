const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const { mkdtempSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } = require("node:fs");
const { tmpdir } = require("node:os");
const { join } = require("node:path");
const { test } = require("node:test");
const { JOBS, collectSql, flags, mergeSql, plan, resolveFeatures, selectTargets, workspace } = require("./test-shards.cjs");

const ROOT = join(__dirname, "../..");
const CI_PATH = join(ROOT, ".github", "workflows", "ci.yml");
const LIB_KINDS = new Set(["lib", "rlib", "cdylib", "dylib", "staticlib", "proc-macro"]);
const WORKSPACE = workspace();

function parseJobs(text) {
  const clean = text.replace(/^\s*#.*\n/gm, "");
  const body = clean.split(/^jobs:\n/m)[1] ?? "";
  const found = {};
  for (const block of body.split(/^(?=  [\w-]+:\n)/m)) {
    const name = /^  ([\w-]+):\n/.exec(block)?.[1];
    if (name) found[name] = block;
  }
  return found;
}

function parseShardMatrix(block, job) {
  const match = /^ {8}shard:\s*\[([^\]]+)\]/m.exec(block);
  assert.ok(match, `${job}: missing matrix.shard list in ci.yml`);
  return match[1].split(",").map((s) => Number(s.trim()));
}

function parseShardedFeatures(block, job) {
  const usesAnchor = /^\s*- \*shard-nextest$/m.test(block) || /^\s*- &shard-nextest$/m.test(block);
  const sources = [];
  if (usesAnchor) {
    const envMatch = /^ {6}FEATURES:\s*(.+)$/m.exec(block);
    if (envMatch) sources.push(envMatch[1]);
  } else {
    const cmdMatch = /cargo test --locked "\$\{targets\[@\]\}"[^\n]*/.exec(block);
    assert.ok(cmdMatch, `${job}: missing sharded cargo test command`);
    sources.push(cmdMatch[0]);
  }
  const out = [];
  for (const src of sources) {
    assert.doesNotMatch(src, /--(?:no-default-features|all-features)\b/, `${job}: unsupported feature flag in ${src}`);
    for (const m of src.matchAll(/--features\s+([^\s\\]+)/g)) {
      for (const f of m[1].split(",")) if (f) out.push(f);
    }
  }
  return [...new Set(out)].sort();
}

function validateWorkflow(ciText, metadata) {
  const jobs = parseJobs(ciText);
  const shardedInWorkflow = Object.entries(jobs)
    .filter(([, block]) => /test-shards\.cjs "\$GITHUB_JOB"/.test(block) || /^\s*- \*shard-nextest$/m.test(block))
    .map(([name]) => name)
    .sort();
  assert.deepEqual(shardedInWorkflow, Object.keys(JOBS).sort(), "ci.yml sharded jobs must match JOBS in test-shards.cjs");

  const shardCounts = {};
  for (const [job, cfg] of Object.entries(JOBS)) {
    const block = jobs[job];
    assert.ok(block, `${job}: missing from ci.yml`);
    assert.match(block, /^ {6}fail-fast:\s*false$/m, `${job}: fail-fast must be false so one shard does not hide another`);
    assert.match(block, /^ {6}SHARD:\s*\$\{\{\s*matrix\.shard\s*\}\}$/m, `${job}: SHARD env must bind matrix.shard`);
    assert.match(block, /^ {6}SHARDS:\s*\$\{\{\s*strategy\.job-total\s*\}\}$/m, `${job}: SHARDS env must bind strategy.job-total`);

    const shards = parseShardMatrix(block, job);
    const expected = Array.from({ length: shards.length }, (_, i) => i + 1);
    assert.deepEqual(shards, expected, `${job}: matrix.shard must be contiguous 1..${shards.length}, got [${shards.join(", ")}]`);
    shardCounts[job] = shards.length;

    const planned = plan(metadata, job, shards.length);
    assert.equal(planned.length, shards.length);

    const jobFeatures = parseShardedFeatures(block, job);
    assert.deepEqual(jobFeatures, [...(cfg.features ?? [])].sort(), `${job}: ci.yml features must match test-shards.cjs`);
  }

  const bridgeNative = jobs["bridge-native"];
  for (const cmd of ["cargo test --locked", "cargo clippy --locked"]) {
    const line = bridgeNative.split("\n").find((l) => l.includes(cmd));
    assert.ok(line, `bridge-native: missing ${cmd} step`);
    const pkgs = [...line.matchAll(/-p\s+([^\s]+)/g)].map((m) => m[1]);
    assert.deepEqual(pkgs, JOBS["bridge-native"].packages, `bridge-native: ${cmd} packages must match test-shards.cjs`);
  }

  const pg = jobs["bridge-postgres"];
  assert.match(pg, /^ {6}- id:\s*run-tests$/m, "bridge-postgres: test step needs id: run-tests");
  assert.match(pg, /test-shards\.cjs collect-sql .*--require-non-empty/, "bridge-postgres: successful shard must require recorded SQL");
  assert.match(
    pg,
    /name:\s*pg-statements-\$\{\{\s*matrix\.shard\s*\}\}-attempt-\$\{\{\s*github\.run_attempt\s*\}\}/,
    "bridge-postgres: SQL artifacts must include github.run_attempt so failed-job retries cannot collide",
  );
  assert.match(
    pg,
    /path:\s*\$\{\{\s*runner\.temp\s*\}\}\/shard-\$\{\{\s*matrix\.shard\s*\}\}-attempt-\$\{\{\s*github\.run_attempt\s*\}\}\.jsonl/,
    "bridge-postgres: uploaded SQL filename must match shard-<N>-attempt-<A>.jsonl",
  );

  const cov = jobs["bridge-postgres-coverage"];
  assert.ok(cov, "bridge-postgres-coverage: missing from ci.yml");
  const covShards = Number(/^ {6}SHARDS:\s*"?(\d+)"?$/m.exec(cov)?.[1]);
  assert.equal(
    covShards,
    shardCounts["bridge-postgres"],
    `bridge-postgres-coverage: SHARDS (${covShards}) must equal bridge-postgres shard count (${shardCounts["bridge-postgres"]})`,
  );
  assert.match(cov, /test-shards\.cjs merge-sql /, "bridge-postgres-coverage: must merge and verify every shard recording");
  assert.match(
    cov,
    /needs\.bridge-postgres\.result != 'cancelled' && needs\.bridge-postgres\.result != 'skipped'/,
    "bridge-postgres-coverage: must skip when bridge-postgres is cancelled or skipped",
  );

  const diffBlock = jobs["bridge-postgres-differential"];
  assert.match(diffBlock, /compgen -G "\$VELMORA_PG_STATEMENTS_DIR\/\*\.jsonl"/, "bridge-postgres-differential: must require recorded SQL");
  const skips = [...diffBlock.matchAll(/--skip\s+([^\s\\]+)/g)].map((m) => m[1]);
  assert.ok(skips.length > 0, "bridge-postgres-differential: expected --skip filters");
  const bridgePkg = metadata.packages.find((p) => p.name === "velmora-bridge");
  const diffSources = JOBS["bridge-postgres-differential"].only
    .map((name) => bridgePkg.targets.find((t) => t.kind.includes("test") && t.name === name))
    .map((t) => readFileSync(t.src_path, "utf8"))
    .join("\n");
  for (const name of skips) {
    assert.match(
      diffSources,
      new RegExp(`\\bfn\\s+${name}\\b`),
      `bridge-postgres-differential: --skip ${name} does not match any test function in its targets`,
    );
  }
  return shardCounts;
}

function simulateCargoTargets(metadata, job, shardFlagLists) {
  const cfg = JOBS[job];
  const selected = cfg.packages ? metadata.packages.filter((p) => cfg.packages.includes(p.name)) : metadata.packages;
  const enabled = resolveFeatures(metadata, selected, cfg.features ?? []);
  const ran = [];

  for (const list of shardFlagLists) {
    const hasLib = list.includes("--lib");
    const hasBins = list.includes("--bins");
    const tests = new Set(list.filter((_, i) => list[i - 1] === "--test"));
    const hasSelector = hasLib || hasBins || tests.size > 0;

    for (const pkg of selected) {
      const feats = enabled.get(pkg.name) ?? new Set();
      for (const t of pkg.targets) {
        const isLib = t.kind.some((k) => LIB_KINDS.has(k));
        const isBin = t.kind.includes("bin");
        const isTest = t.kind.includes("test");
        const reqMet = (t["required-features"] ?? []).every((f) => feats.has(f));
        if (!hasSelector) {
          if (t.test && reqMet) ran.push(`${pkg.name}::${isLib ? "lib" : isBin ? "bin" : isTest ? "test" : t.kind[0]}::${t.name}`);
          continue;
        }
        if (hasLib && isLib && reqMet) ran.push(`${pkg.name}::lib::${t.name}`);
        if (hasBins && isBin && reqMet) ran.push(`${pkg.name}::bin::${t.name}`);
        if (isTest && tests.has(t.name)) {
          if (!reqMet) throw new Error(`cargo error: ${pkg.name}::${t.name} requires unmet features`);
          ran.push(`${pkg.name}::test::${t.name}`);
        }
      }
    }
  }
  return ran;
}

function makeWorkspace(packages) {
  return {
    packages: packages.map((pkg) => ({
      name: pkg.name,
      features: pkg.features ?? {},
      dependencies: pkg.dependencies ?? [],
      targets: pkg.targets.map((t) => ({
        name: t.name,
        kind: t.kind,
        test: t.test ?? true,
        doctest: t.doctest ?? false,
        "required-features": t.req ?? [],
      })),
    })),
  };
}

test("every sharded job runs the exact unsharded target set once", () => {
  const ciText = readFileSync(CI_PATH, "utf8");
  const ciTotals = validateWorkflow(ciText, WORKSPACE);

  for (const [job, cfg] of Object.entries(JOBS)) {
    const { runnableTargets } = selectTargets(WORKSPACE, job);
    const expected = runnableTargets.map((t) => `${t.package}::${t.kind}::${t.name}`).sort();
    const totals = cfg.only ? [1, ciTotals[job]] : [1, ciTotals[job], 3, 5];
    for (const total of [...new Set(totals)]) {
      const lists = Array.from({ length: total }, (_, i) => flags(WORKSPACE, job, i + 1, total));
      const actual = simulateCargoTargets(WORKSPACE, job, lists).sort();
      assert.deepEqual(actual, expected, `${job} with ${total} shards`);
    }
  }

  const diffShards = plan(WORKSPACE, "bridge-postgres-differential", 2);
  assert.deepEqual(diffShards[0].files, ["gate_permits"]);
  assert.equal(diffShards[1].files.length, JOBS["bridge-postgres-differential"].only.length - 1);
});

test("weight tables contain no stale test names after renames", () => {
  const byWeights = new Map();
  for (const [job, cfg] of Object.entries(JOBS)) {
    if (!byWeights.has(cfg.weights)) byWeights.set(cfg.weights, new Set());
    const set = byWeights.get(cfg.weights);
    for (const name of selectTargets(WORKSPACE, job).testNames) set.add(name);
  }
  for (const [weights, validNames] of byWeights) {
    const stale = Object.keys(weights).filter((name) => !validNames.has(name));
    assert.deepEqual(stale, [], `stale shard weight entries: ${stale.join(", ")}`);
  }
});

test("renames, additions, test=false, required-features, collisions, and empty shards behave safely", () => {
  const base = makeWorkspace([
    {
      name: "velmora-s3-proto",
      targets: [
        { name: "velmora_s3_proto", kind: ["lib"] },
        { name: "sign", kind: ["test"] },
      ],
    },
    {
      name: "velmora-bridge",
      features: { pg: [], "testkit-pg": ["pg"], "pg-test-record": ["pg"] },
      targets: [
        { name: "velmora_bridge", kind: ["lib"] },
        { name: "gate_permits", kind: ["test"] },
        { name: "sql_objects", kind: ["test"] },
        { name: "disabled_case", kind: ["test"], test: false },
        { name: "pg_only_case", kind: ["test"], req: ["testkit-pg"] },
      ],
    },
  ]);

  const native2 = plan(base, "bridge-native", 2);
  const nativeFiles = native2.flatMap((s) => s.files).sort();
  assert.deepEqual(nativeFiles, ["gate_permits", "sign", "sql_objects"]);

  const pg2 = plan(base, "bridge-postgres", 2);
  const pgFiles = pg2.flatMap((s) => s.files).sort();
  assert.deepEqual(pgFiles, ["gate_permits", "pg_only_case", "sql_objects"]);

  const added = structuredClone(base);
  added.packages[1].targets.push({ name: "brand_new_test", kind: ["test"], test: true, doctest: false, "required-features": [] });
  assert.deepEqual(plan(added, "bridge-postgres", 3).flatMap((s) => s.files).sort(), [
    "brand_new_test", "gate_permits", "pg_only_case", "sql_objects",
  ]);

  const renamed = structuredClone(base);
  renamed.packages[1].targets[1].name = "gate_permits_v2";
  assert.deepEqual(plan(renamed, "bridge-postgres", 2).flatMap((s) => s.files).sort(), [
    "gate_permits_v2", "pg_only_case", "sql_objects",
  ]);
  assert.throws(() => plan(renamed, "bridge-postgres-differential", 2), /gate_permits is missing or not runnable/);

  assert.throws(() => plan(base, "bridge-postgres", 5), /has no test targets/);

  const conflictDisabled = structuredClone(base);
  conflictDisabled.packages[0].targets.push({ name: "sql_objects", kind: ["test"], test: false, doctest: false, "required-features": [] });
  assert.throws(() => plan(conflictDisabled, "bridge-native", 2), /--test sql_objects conflicts across packages/);

  const conflictFeatures = structuredClone(base);
  conflictFeatures.packages[0].features = { extra: [] };
  conflictFeatures.packages[0].targets.push({ name: "sql_objects", kind: ["test"], test: true, doctest: false, "required-features": ["extra"] });
  assert.throws(() => plan(conflictFeatures, "bridge-native", 2), /--test sql_objects conflicts across packages/);

  const disabledLib = structuredClone(base);
  disabledLib.packages[0].targets[0].test = false;
  assert.throws(() => plan(disabledLib, "bridge-native", 2), /cannot pass --lib/);

  const runnableExample = structuredClone(base);
  runnableExample.packages[1].targets.push({ name: "demo", kind: ["example"], test: true, doctest: false, "required-features": [] });
  assert.throws(() => plan(runnableExample, "bridge-postgres", 2), /no shard runs it/);

  const missingPkg = makeWorkspace([base.packages[1]]);
  assert.throws(() => plan(missingPkg, "bridge-native", 2), /unknown package velmora-s3-proto/);
});

test("shards honor required features of active dependencies by their Cargo names", () => {
  const metadata = makeWorkspace([
    { name: "velmora", features: { "native-tls": [], other: [] }, targets: [] },
    { name: "velmora-s3-proto", features: { default: ["extra"], extra: [] }, targets: [] },
    {
      name: "velmora-bridge",
      features: { "testkit-pg": [], "pg-test-record": [] },
      dependencies: [
        { name: "velmora", path: "../velmora", kind: "dev", features: ["native-tls"] },
        { name: "velmora-s3-proto", path: "../velmora-s3-proto", rename: "kit", optional: true },
      ],
      targets: [
        { name: "velmora_bridge", kind: ["lib"] },
        { name: "sql_idem", kind: ["test"], req: ["velmora/native-tls"] },
        { name: "disabled", kind: ["test"], req: ["velmora/other"] },
        { name: "optional", kind: ["test"], req: ["kit/extra"] },
      ],
    },
  ]);
  const job = "bridge-postgres";
  const list = flags(metadata, job, 1, 1);
  assert.deepEqual(list, ["-p", "velmora-bridge", "--lib", "--test", "sql_idem"]);
  assert.ok(simulateCargoTargets(metadata, job, [list]).includes("velmora-bridge::test::sql_idem"));

  const bridge = metadata.packages[2];
  assert.deepEqual(plan(metadata, "bridge-native", 1)[0].files, ["sql_idem"]);
  bridge.features["testkit-pg"].push("dep:kit");
  assert.deepEqual(plan(metadata, job, 1)[0].files, ["optional", "sql_idem"]);
  bridge.targets[1]["required-features"] = ["external/unknown"];
  assert.throws(() => plan(metadata, job, 1), /external\/unknown/);
});

test("feature resolution handles target-gated workspace deps and implicit optional dep features", () => {
  const mk = (depTarget, features, optDeps) =>
    makeWorkspace([
      {
        name: "velmora-s3-proto",
        features: { extra: [] },
        targets: [{ name: "velmora_s3_proto", kind: ["lib"] }],
      },
      {
        name: "velmora-bridge",
        features,
        dependencies: optDeps ?? [
          {
            name: "velmora-s3-proto",
            path: "/w/velmora-s3-proto",
            kind: null,
            optional: false,
            uses_default_features: true,
            features: ["extra"],
            target: depTarget,
          },
        ],
        targets: [
          { name: "velmora_bridge", kind: ["lib"] },
          { name: "always_on", kind: ["test"] },
          { name: "needs_kit", kind: ["test"], req: ["kit"] },
        ],
      },
    ]);

  const winOnly = mk("cfg(windows)", {});
  assert.equal(resolveFeatures(winOnly, winOnly.packages, []).get("velmora-s3-proto").has("extra"), false);

  const wasmOnly = mk('cfg(target_arch = "wasm32")', {});
  assert.equal(resolveFeatures(wasmOnly, wasmOnly.packages, []).get("velmora-s3-proto").has("extra"), false);

  const linuxOn = mk('cfg(not(target_arch = "wasm32"))', {});
  assert.equal(resolveFeatures(linuxOn, linuxOn.packages, []).get("velmora-s3-proto").has("extra"), true);

  const unknownCfg = mk('cfg(target_feature = "avx2")', {});
  assert.throws(() => resolveFeatures(unknownCfg, unknownCfg.packages, []), /unsupported target cfg/);

  const optDep = [
    {
      name: "velmora-s3-proto",
      rename: "kit",
      path: "/w/velmora-s3-proto",
      kind: null,
      optional: true,
      uses_default_features: true,
      features: [],
      target: null,
    },
  ];
  const implicit = mk(null, { default: ["bundle"], bundle: ["kit/extra"], kit: ["dep:kit"] }, optDep);
  const explicit = mk(null, { default: ["bundle"], bundle: ["kit", "kit/extra"], kit: ["dep:kit"] }, optDep);
  const suppressed = mk(null, { default: ["bundle"], bundle: ["dep:kit", "kit/extra"] }, optDep);
  const weak = mk(null, { default: ["bundle"], bundle: ["kit?/extra"], kit: ["dep:kit"] }, optDep);

  assert.deepEqual(
    plan(implicit, "bridge-native", 2).flatMap((s) => s.files).sort(),
    ["always_on", "needs_kit"],
  );
  assert.deepEqual(
    plan(implicit, "bridge-native", 2).flatMap((s) => s.files).sort(),
    plan(explicit, "bridge-native", 2).flatMap((s) => s.files).sort(),
  );
  assert.deepEqual(
    plan(suppressed, "bridge-native", 1).flatMap((s) => s.files).sort(),
    ["always_on"],
  );
  assert.deepEqual(
    plan(weak, "bridge-native", 1).flatMap((s) => s.files).sort(),
    ["always_on"],
  );
});

test("workflow validation refuses duplicate shards, missing shard 1, stale skips, and retry collisions", () => {
  const ciText = readFileSync(CI_PATH, "utf8");
  const mutate = (from, to) => {
    assert.ok(ciText.includes(from), `mutation target not found in ci.yml: ${from}`);
    return ciText.replace(from, to);
  };

  assert.throws(
    () => validateWorkflow(mutate("shard: [1, 2, 3, 4, 5]", "shard: [1, 2, 3, 4, 4]"), WORKSPACE),
    /contiguous 1\.\.5/,
  );
  assert.throws(
    () => validateWorkflow(mutate("shard: [1, 2, 3]", "shard: [2, 3]"), WORKSPACE),
    /contiguous 1\.\.2/,
  );
  assert.throws(
    () => validateWorkflow(mutate('SHARDS: "5"', 'SHARDS: "4"'), WORKSPACE),
    /must equal bridge-postgres shard count/,
  );
  assert.throws(
    () =>
      validateWorkflow(
        mutate("pg-statements-${{ matrix.shard }}-attempt-${{ github.run_attempt }}", "pg-statements-${{ matrix.shard }}"),
        WORKSPACE,
      ),
    /github\.run_attempt/,
  );
  assert.throws(
    () =>
      validateWorkflow(
        mutate("  bridge-native:\n    name: bridge native tests (${{ matrix.shard }})\n    needs: changes\n    if: needs.changes.outputs.bridge == 'true'\n    runs-on: ubuntu-latest\n    timeout-minutes: 35\n    strategy:\n      fail-fast: false\n      matrix:\n        shard: [1, 2, 3]\n    env:\n      SHARD: ${{ matrix.shard }}\n      SHARDS: ${{ strategy.job-total }}", "  bridge-native:\n    name: bridge native tests (${{ matrix.shard }})\n    needs: changes\n    if: needs.changes.outputs.bridge == 'true'\n    runs-on: ubuntu-latest\n    timeout-minutes: 35\n    strategy:\n      fail-fast: false\n      matrix:\n        shard: [1, 2, 3]\n    env:\n      SHARD: ${{ matrix.shard }}\n      SHARDS: ${{ strategy.job-total }}\n      FEATURES: --features pg"),
        WORKSPACE,
      ),
    /ci\.yml features must match test-shards\.cjs/,
  );
  assert.throws(
    () =>
      validateWorkflow(
        mutate("--skip unread_plans_are_read_in_runs_bounded_by_their_bytes", "--skip renamed_deleted_test"),
        WORKSPACE,
      ),
    /does not match any test function/,
  );
});

test("PostgreSQL SQL collection and merge handle retries without hiding failures", () => {
  const dir = mkdtempSync(join(tmpdir(), "velmora-shards-"));
  try {
    const raw1 = join(dir, "raw1");
    const raw3a1 = join(dir, "raw3a1");
    const raw3a2 = join(dir, "raw3a2");
    const rawEmpty = join(dir, "raw-empty");
    const uploaded = join(dir, "uploaded");
    const merged = join(dir, "merged");
    mkdirSync(raw1);
    mkdirSync(raw3a1);
    mkdirSync(raw3a2);
    mkdirSync(rawEmpty);

    writeFileSync(join(raw1, "a.jsonl"), '{"sql":"S1"}\n{"sql":"S1"}\n{"sql":"S2"}\n');
    writeFileSync(join(raw3a1, "a.jsonl"), '{"sql":"STALE_ATTEMPT_1"}\n');
    writeFileSync(join(raw3a2, "a.jsonl"), '{"sql":"FRESH_ATTEMPT_2"}\n');

    const c1 = collectSql(raw1, join(uploaded, "shard-1-attempt-1.jsonl"), { requireNonEmpty: true });
    assert.deepEqual(c1, { files: 1, statements: 2 });

    assert.throws(
      () => collectSql(rawEmpty, join(uploaded, "shard-2-attempt-1.jsonl"), { requireNonEmpty: true }),
      /no PostgreSQL SQL statements were recorded/,
    );
    assert.deepEqual(
      collectSql(rawEmpty, join(uploaded, "shard-2-attempt-1.jsonl"), { requireNonEmpty: false }),
      { files: 0, statements: 0 },
    );

    assert.throws(() => mergeSql(uploaded, merged, 3), /missing recordings for shards 3 of 3.*empty latest recording for shard 2 \(attempt 1\)/);

    collectSql(raw1, join(uploaded, "shard-2-attempt-2.jsonl"), { requireNonEmpty: true });
    collectSql(raw3a1, join(uploaded, "shard-3-attempt-1.jsonl"), { requireNonEmpty: false });
    collectSql(raw3a2, join(uploaded, "shard-3-attempt-2.jsonl"), { requireNonEmpty: true });

    const res = mergeSql(uploaded, merged, 3);
    assert.equal(res.superseded, 2);
    assert.deepEqual(readdirSync(merged).sort(), ["shard-1.jsonl", "shard-2.jsonl", "shard-3.jsonl"]);
    assert.equal(readFileSync(join(merged, "shard-3.jsonl"), "utf8"), '{"sql":"FRESH_ATTEMPT_2"}\n');

    collectSql(rawEmpty, join(uploaded, "shard-3-attempt-3.jsonl"), { requireNonEmpty: false });
    assert.throws(() => mergeSql(uploaded, merged, 3), /empty latest recording for shard 3 \(attempt 3\)/);

    writeFileSync(join(uploaded, "stray.jsonl"), '{"sql":"X"}\n');
    assert.throws(() => mergeSql(uploaded, merged, 3), /unexpected SQL recording file stray\.jsonl/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("merge-sql replaces stale shard files and preserves unrelated output", () => {
  const dir = mkdtempSync(join(tmpdir(), "velmora-shards-"));
  try {
    const input = join(dir, "input");
    const output = join(dir, "output");
    mkdirSync(input);
    mkdirSync(output);
    writeFileSync(join(input, "shard-1-attempt-1.jsonl"), '{"sql":"SELECT 1"}\n');
    writeFileSync(join(output, "report.txt"), "keep");
    writeFileSync(join(output, "shard-2.jsonl"), "stale");
    mergeSql(input, output, 1);
    assert.deepEqual(readdirSync(output).sort(), ["report.txt", "shard-1.jsonl"]);
    assert.equal(readFileSync(join(output, "report.txt"), "utf8"), "keep");

    writeFileSync(join(output, "other.jsonl"), "keep");
    assert.throws(() => mergeSql(input, output, 1), /other\.jsonl/);
    assert.equal(readFileSync(join(output, "other.jsonl"), "utf8"), "keep");
    assert.equal(readFileSync(join(output, "shard-1.jsonl"), "utf8"), '{"sql":"SELECT 1"}\n');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("CLI subcommands match the module behavior", () => {
  const script = join(__dirname, "test-shards.cjs");
  const out = execFileSync(process.execPath, [script, "bridge-postgres-differential", "1", "2"], { encoding: "utf8" }).trim();
  assert.equal(out, "-p velmora-bridge --test gate_permits");

  const dir = mkdtempSync(join(tmpdir(), "velmora-shards-cli-"));
  try {
    const raw = join(dir, "raw");
    const up = join(dir, "up");
    const merged = join(dir, "merged");
    mkdirSync(raw);
    writeFileSync(join(raw, "a.jsonl"), '{"sql":"SELECT 1"}\n');
    const cOut = execFileSync(
      process.execPath,
      [script, "collect-sql", raw, join(up, "shard-1-attempt-1.jsonl"), "--require-non-empty"],
      { encoding: "utf8" },
    );
    assert.match(cOut, /collected 1 unique SQL statements/);
    const mOut = execFileSync(process.execPath, [script, "merge-sql", up, merged, "1"], { encoding: "utf8" });
    assert.match(mOut, /merged 1 shards/);
    assert.equal(readFileSync(join(merged, "shard-1.jsonl"), "utf8"), '{"sql":"SELECT 1"}\n');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
