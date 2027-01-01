const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const { mkdtempSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } = require("node:fs");
const { tmpdir } = require("node:os");
const { join } = require("node:path");
const { test } = require("node:test");
const { JOBS, collectSql, flags, mergeSql, plan, resolveFeatures, workspace } = require("./test-shards.cjs");

const ROOT = join(__dirname, "../..");
const CI_PATH = join(ROOT, ".github", "workflows", "ci.yml");
const LIB_KINDS = new Set(["lib", "rlib", "cdylib", "dylib", "staticlib", "proc-macro"]);

const EXPECTED_JOBS = {
  "rust-test": {
    packages: null,
    features: ["velmora-recover/recovery-cli"],
  },
  "bridge-native": {
    packages: ["velmora-s3-proto", "velmora-bridge"],
    features: [],
  },
  "bridge-postgres": {
    packages: ["velmora-bridge"],
    features: ["testkit-pg", "pg-test-record"],
  },
  "bridge-postgres-differential": {
    packages: ["velmora-bridge"],
    features: ["testkit-pg", "pg-test-record"],
    only: [
      "conditional_writes",
      "gate_permits",
      "multipart",
      "sql_hot",
      "sql_objects",
      "sql_outbox",
      "sql_permits",
      "sql_publish",
      "sql_uploads",
      "usage",
    ],
  },
};

function readCargoMetadata() {
  return JSON.parse(
    execFileSync("cargo", ["metadata", "--locked", "--no-deps", "--format-version", "1"], {
      encoding: "utf8",
      maxBuffer: 64 * 1024 * 1024,
    }),
  );
}

const WORKSPACE = readCargoMetadata();

function splitCfgArgs(text) {
  const parts = [];
  let depth = 0;
  let inString = false;
  let start = 0;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (ch === '"' && text[i - 1] !== "\\") inString = !inString;
    else if (!inString && ch === "(") depth += 1;
    else if (!inString && ch === ")") depth -= 1;
    else if (!inString && depth === 0 && ch === ",") {
      parts.push(text.slice(start, i).trim());
      start = i + 1;
    }
  }
  const tail = text.slice(start).trim();
  if (tail) parts.push(tail);
  return parts;
}

function matchesLinuxCfg(expr, raw) {
  const s = expr.trim();
  if (s === "unix") return true;
  if (s === "windows") return false;
  const kv = /^(\w+)\s*=\s*"([^"]*)"$/.exec(s);
  if (kv) {
    if (kv[1] === "target_os") return kv[2] === "linux";
    if (kv[1] === "target_family") return kv[2] === "unix";
    if (kv[1] === "target_arch" && kv[2] === "wasm32") return false;
    throw new Error(`unsupported target cfg predicate ${s} in ${raw}`);
  }
  const fn = /^(not|all|any)\(([\s\S]*)\)$/.exec(s);
  if (fn) {
    const args = splitCfgArgs(fn[2]);
    if (fn[1] === "not") {
      if (args.length !== 1) throw new Error(`malformed not() in ${raw}`);
      return !matchesLinuxCfg(args[0], raw);
    }
    if (fn[1] === "all") return args.every((a) => matchesLinuxCfg(a, raw));
    return args.some((a) => matchesLinuxCfg(a, raw));
  }
  throw new Error(`unsupported target cfg ${raw}`);
}

function matchesLinuxTarget(target) {
  if (target == null) return true;
  const match = /^cfg\(([\s\S]*)\)$/.exec(target.trim());
  if (!match) throw new Error(`unsupported dependency target ${target}`);
  return matchesLinuxCfg(match[1], target);
}

function computeEnabledFeatures(metadata, selected, featureSpecs) {
  const byName = new Map(metadata.packages.map((p) => [p.name, p]));
  const roots = new Set(selected.map((p) => p.name));
  const active = new Set();
  const activeDeps = new Set();
  const enabled = new Map(metadata.packages.map((p) => [p.name, new Set()]));
  let changed = false;

  const hasFeat = (pkg, feat) => Object.prototype.hasOwnProperty.call(pkg.features ?? {}, feat);
  const enable = (pkgName, feat) => {
    const set = enabled.get(pkgName);
    if (set && !set.has(feat)) {
      set.add(feat);
      changed = true;
    }
  };
  const activate = (pkgName, useDefault, extra) => {
    const pkg = byName.get(pkgName);
    if (!pkg) return;
    if (!active.has(pkgName)) {
      active.add(pkgName);
      changed = true;
    }
    if (useDefault && hasFeat(pkg, "default")) enable(pkgName, "default");
    for (const f of extra) enable(pkgName, f);
  };
  const activateDep = (dep) => {
    if (activeDeps.has(dep)) return;
    activeDeps.add(dep);
    changed = true;
    activate(dep.name, dep.uses_default_features !== false, dep.features ?? []);
  };

  for (const pkg of selected) activate(pkg.name, true, []);
  for (const spec of featureSpecs ?? []) {
    if (spec.includes("/")) {
      const [pkgName, feat] = spec.split("/");
      const pkg = byName.get(pkgName);
      assert.ok(pkg, `unknown feature package ${pkgName} in ${spec}`);
      assert.ok(hasFeat(pkg, feat), `${pkgName} has no feature ${feat}`);
      enable(pkgName, feat);
    } else {
      const matching = selected.filter((pkg) => hasFeat(pkg, spec));
      assert.ok(matching.length > 0, `no selected package has feature ${spec}`);
      for (const pkg of matching) enable(pkg.name, spec);
    }
  }

  while (changed) {
    changed = false;
    for (const pkgName of [...active]) {
      const pkg = byName.get(pkgName);
      const isRoot = roots.has(pkgName);
      const wsDeps = (pkg.dependencies ?? []).filter(
        (d) =>
          d.path != null &&
          byName.has(d.name) &&
          (d.kind == null || (isRoot && d.kind === "dev")) &&
          matchesLinuxTarget(d.target),
      );
      const optionalKeys = new Set(
        (pkg.dependencies ?? []).filter((d) => d.optional).map((d) => d.rename ?? d.name),
      );
      for (const dep of wsDeps) {
        if (!dep.optional) activateDep(dep);
      }
      for (const feat of [...enabled.get(pkgName)]) {
        for (const dep of wsDeps) {
          if (dep.optional && (dep.rename ?? dep.name) === feat) activateDep(dep);
        }
        for (const item of pkg.features?.[feat] ?? []) {
          if (item.startsWith("dep:")) {
            const key = item.slice(4);
            for (const dep of wsDeps) {
              if (dep.optional && (dep.rename ?? dep.name) === key) activateDep(dep);
            }
          } else if (item.includes("/")) {
            const [rawKey, depFeat] = item.split("/");
            const weak = rawKey.endsWith("?");
            const key = weak ? rawKey.slice(0, -1) : rawKey;
            if (!weak && optionalKeys.has(key) && hasFeat(pkg, key)) enable(pkgName, key);
            for (const dep of wsDeps) {
              if ((dep.rename ?? dep.name) !== key) continue;
              if (!weak) activateDep(dep);
              if (activeDeps.has(dep)) enable(dep.name, depFeat);
            }
          } else {
            enable(pkgName, item);
          }
        }
      }
    }
  }

  return function requiredFeaturesMet(pkg, target) {
    const own = enabled.get(pkg.name) ?? new Set();
    for (const req of target["required-features"] ?? []) {
      if (!req.includes("/")) {
        if (!own.has(req)) return false;
        continue;
      }
      const [key, depFeat] = req.split("/");
      const deps = (pkg.dependencies ?? []).filter((d) => (d.rename ?? d.name) === key);
      if (!deps.length || deps.some((d) => !d.path || !byName.has(d.name) || d.kind === "build")) {
        throw new Error(`${pkg.name}: unsupported required feature ${req}`);
      }
      if (!deps.some((d) => activeDeps.has(d) && enabled.get(d.name).has(depFeat))) return false;
    }
    return true;
  };
}

function selectSpecPackages(metadata, spec, job) {
  if (spec.packages == null) return metadata.packages;
  const byName = new Map(metadata.packages.map((p) => [p.name, p]));
  return spec.packages.map((name) => {
    const pkg = byName.get(name);
    assert.ok(pkg, `${job}: expected package ${name} missing from Cargo metadata`);
    return pkg;
  });
}

function expectedRunnableTargets(metadata, spec, job) {
  const selected = selectSpecPackages(metadata, spec, job);
  const reqMet = computeEnabledFeatures(metadata, selected, spec.features ?? []);
  const expected = [];
  const onlySet = spec.only ? new Set(spec.only) : null;
  const matchedOnly = new Set();

  for (const pkg of selected) {
    for (const t of pkg.targets) {
      const isLib = t.kind.some((k) => LIB_KINDS.has(k));
      const isBin = t.kind.includes("bin");
      const isTest = t.kind.includes("test");
      const runnable = Boolean(t.test) && reqMet(pkg, t);

      if (onlySet) {
        if (isTest && onlySet.has(t.name)) {
          assert.ok(runnable, `${job}: differential target ${pkg.name}::${t.name} is not runnable`);
          matchedOnly.add(t.name);
          expected.push(`${pkg.name}::test::${t.name}`);
        }
        continue;
      }
      if (!runnable) continue;
      assert.ok(
        isLib || isBin || isTest,
        `${job}: ${pkg.name} target ${t.name} (${t.kind.join(",")}) has test = true; no shard runs it`,
      );
      if (isLib) expected.push(`${pkg.name}::lib::${t.name}`);
      if (isBin) expected.push(`${pkg.name}::bin::${t.name}`);
      if (isTest) expected.push(`${pkg.name}::test::${t.name}`);
    }
  }

  if (onlySet) {
    assert.deepEqual(
      [...matchedOnly].sort(),
      [...onlySet].sort(),
      `${job}: differential targets missing from Cargo metadata`,
    );
  }
  return expected.sort();
}

function parseShardFlags(list, label) {
  let workspaceFlag = false;
  const packages = [];
  let lib = false;
  let bins = false;
  const tests = [];

  for (let i = 0; i < list.length; i += 1) {
    const arg = list[i];
    if (arg === "--workspace") {
      assert.equal(workspaceFlag, false, `${label}: duplicate --workspace`);
      workspaceFlag = true;
    } else if (arg === "-p") {
      const pkg = list[i + 1];
      assert.ok(pkg && !pkg.startsWith("-"), `${label}: -p requires a package name`);
      packages.push(pkg);
      i += 1;
    } else if (arg === "--lib") {
      assert.equal(lib, false, `${label}: duplicate --lib`);
      lib = true;
    } else if (arg === "--bins") {
      assert.equal(bins, false, `${label}: duplicate --bins`);
      bins = true;
    } else if (arg === "--test") {
      const name = list[i + 1];
      assert.ok(name && !name.startsWith("-"), `${label}: --test requires a target name`);
      tests.push(name);
      i += 1;
    } else {
      assert.fail(`${label}: unexpected cargo flag ${arg}`);
    }
  }

  assert.ok(
    workspaceFlag !== (packages.length > 0),
    `${label}: shard must pass either --workspace or -p <pkg>`,
  );
  assert.equal(new Set(packages).size, packages.length, `${label}: duplicate -p package flag`);
  assert.equal(new Set(tests).size, tests.length, `${label}: duplicate --test target within shard`);
  assert.ok(lib || bins || tests.length > 0, `${label}: shard has no target selector`);
  return { workspaceFlag, packages, lib, bins, tests };
}

function simulateCargoShards(metadata, spec, shardFlagLists, job) {
  const byName = new Map(metadata.packages.map((p) => [p.name, p]));
  const ran = [];

  for (let idx = 0; idx < shardFlagLists.length; idx += 1) {
    const label = `${job} shard ${idx + 1}/${shardFlagLists.length}`;
    const parsed = parseShardFlags(shardFlagLists[idx], label);
    const shardPackages = parsed.workspaceFlag
      ? metadata.packages
      : parsed.packages.map((name) => {
          const pkg = byName.get(name);
          assert.ok(pkg, `${label}: unknown package ${name}`);
          return pkg;
        });
    const reqMet = computeEnabledFeatures(metadata, shardPackages, spec.features ?? []);

    if (parsed.lib) {
      let matched = 0;
      for (const pkg of shardPackages) {
        for (const t of pkg.targets) {
          if (!t.kind.some((k) => LIB_KINDS.has(k))) continue;
          if (!reqMet(pkg, t)) continue;
          matched += 1;
          ran.push(`${pkg.name}::lib::${t.name}`);
        }
      }
      assert.ok(matched > 0, `${label}: --lib matched no runnable library target`);
    }

    if (parsed.bins) {
      let matched = 0;
      for (const pkg of shardPackages) {
        for (const t of pkg.targets) {
          if (!t.kind.includes("bin")) continue;
          if (!reqMet(pkg, t)) continue;
          matched += 1;
          ran.push(`${pkg.name}::bin::${t.name}`);
        }
      }
      assert.ok(matched > 0, `${label}: --bins matched no runnable binary target`);
    }

    for (const testName of parsed.tests) {
      let matched = 0;
      for (const pkg of shardPackages) {
        for (const t of pkg.targets) {
          if (!t.kind.includes("test") || t.name !== testName) continue;
          matched += 1;
          assert.ok(reqMet(pkg, t), `${label}: cargo error: ${pkg.name}::${t.name} requires unmet features`);
          ran.push(`${pkg.name}::test::${t.name}`);
        }
      }
      assert.ok(matched > 0, `${label}: cargo error: no test target named ${testName}`);
    }
  }
  return ran;
}

function assertExactOnceSchedule(metadata, job, spec, shardFlagLists) {
  const expected = expectedRunnableTargets(metadata, spec, job);
  const actual = simulateCargoShards(metadata, spec, shardFlagLists, job).sort();
  assert.deepEqual(actual, expected, `${job} with ${shardFlagLists.length} shards`);

  const expectedHasLib = expected.some((entry) => entry.includes("::lib::"));
  const expectedHasBin = expected.some((entry) => entry.includes("::bin::"));
  const libShards = shardFlagLists.filter((list) => list.includes("--lib"));
  const binShards = shardFlagLists.filter((list) => list.includes("--bins"));
  assert.equal(libShards.length, expectedHasLib ? 1 : 0, `${job}: --lib shard count`);
  assert.equal(binShards.length, expectedHasBin ? 1 : 0, `${job}: --bins shard count`);
  if (expectedHasLib) assert.ok(shardFlagLists[0].includes("--lib"), `${job}: shard 1 must run --lib`);
  if (expectedHasBin) assert.ok(shardFlagLists[0].includes("--bins"), `${job}: shard 1 must run --bins`);
}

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
    const cmdMatch = /cargo (?:test|nextest run) --locked "\$\{targets\[@\]\}"[^\n]*/.exec(block);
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
  const expectedJobNames = Object.keys(EXPECTED_JOBS).sort();
  const shardedInWorkflow = Object.entries(jobs)
    .filter(([, block]) => /test-shards\.cjs\s+(?!(?:collect|merge)-sql\b)/.test(block) || /^\s*- \*shard-nextest$/m.test(block))
    .map(([name]) => name)
    .sort();
  assert.deepEqual(shardedInWorkflow, expectedJobNames, "ci.yml sharded jobs must match expected jobs");
  assert.deepEqual(Object.keys(JOBS).sort(), expectedJobNames, "test-shards.cjs JOBS must match expected jobs");

  const shardCounts = {};
  for (const [job, spec] of Object.entries(EXPECTED_JOBS)) {
    const block = jobs[job];
    const cfg = JOBS[job];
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
    assert.deepEqual(jobFeatures, [...spec.features].sort(), `${job}: ci.yml features must match expected job requirements`);
    assert.deepEqual(jobFeatures, [...(cfg.features ?? [])].sort(), `${job}: ci.yml features must match test-shards.cjs`);
  }

  const rustTest = jobs["rust-test"];
  assert.match(rustTest, /cargo clippy --locked --workspace\b/, "rust-test: clippy must check --workspace");
  assert.match(rustTest, /cargo test --locked --workspace\b.*--doc/, "rust-test: doctests must check --workspace");

  const bridgeNative = jobs["bridge-native"];
  for (const cmd of ["cargo test --locked", "cargo clippy --locked"]) {
    const line = bridgeNative.split("\n").find((l) => l.includes(cmd));
    assert.ok(line, `bridge-native: missing ${cmd} step`);
    const pkgs = [...line.matchAll(/-p\s+([^\s]+)/g)].map((m) => m[1]);
    assert.deepEqual(pkgs, EXPECTED_JOBS["bridge-native"].packages, `bridge-native: ${cmd} packages must match expected job requirements`);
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
  const diffSources = EXPECTED_JOBS["bridge-postgres-differential"].only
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

function dropTestFlag(lists, name) {
  let dropped = false;
  const out = lists.map((list) => {
    const next = [];
    for (let i = 0; i < list.length; i += 1) {
      if (list[i] === "--test" && list[i + 1] === name) {
        dropped = true;
        i += 1;
        continue;
      }
      next.push(list[i]);
    }
    return next;
  });
  assert.ok(dropped, `expected --test ${name} to be present before removal`);
  return out;
}

test("every sharded job runs the exact unsharded target set once", () => {
  assert.deepEqual(workspace(), WORKSPACE, "workspace() must return raw cargo metadata");
  const ciText = readFileSync(CI_PATH, "utf8");
  const ciTotals = validateWorkflow(ciText, WORKSPACE);

  for (const [job, spec] of Object.entries(EXPECTED_JOBS)) {
    const totals = spec.only ? [1, ciTotals[job]] : [1, ciTotals[job], 3, 5];
    for (const total of [...new Set(totals)]) {
      const lists = Array.from({ length: total }, (_, i) => flags(WORKSPACE, job, i + 1, total));
      assertExactOnceSchedule(WORKSPACE, job, spec, lists);
    }
  }

  const diffShards = plan(WORKSPACE, "bridge-postgres-differential", 2);
  assert.deepEqual(diffShards[0].files, ["gate_permits"]);
  assert.deepEqual(
    diffShards[1].files,
    EXPECTED_JOBS["bridge-postgres-differential"].only.filter((name) => name !== "gate_permits").sort(),
  );
});

test("independent inventory rejects omitted targets, differential omissions, and duplicate runs", () => {
  const nativeLists = Array.from({ length: 3 }, (_, i) => flags(WORKSPACE, "bridge-native", i + 1, 3));
  assert.throws(
    () => assertExactOnceSchedule(WORKSPACE, "bridge-native", EXPECTED_JOBS["bridge-native"], dropTestFlag(nativeLists, "restore_cut_short")),
    /restore_cut_short/,
  );

  const diffLists = Array.from({ length: 2 }, (_, i) => flags(WORKSPACE, "bridge-postgres-differential", i + 1, 2));
  assert.throws(
    () => assertExactOnceSchedule(WORKSPACE, "bridge-postgres-differential", EXPECTED_JOBS["bridge-postgres-differential"], dropTestFlag(diffLists, "multipart")),
    /multipart/,
  );

  const dupShard = nativeLists.findIndex((list) => !list.includes("scrub"));
  assert.notEqual(dupShard, -1);
  const dupLists = nativeLists.map((list, idx) => (idx === dupShard ? [...list, "--test", "scrub"] : list));
  assert.throws(
    () => assertExactOnceSchedule(WORKSPACE, "bridge-native", EXPECTED_JOBS["bridge-native"], dupLists),
    /scrub/,
  );

  const droppedPkgLists = nativeLists.map((list) => {
    const next = [];
    for (let i = 0; i < list.length; i += 1) {
      if (list[i] === "-p" && list[i + 1] === "velmora-s3-proto") {
        i += 1;
        continue;
      }
      next.push(list[i]);
    }
    return next;
  });
  assert.throws(
    () => assertExactOnceSchedule(WORKSPACE, "bridge-native", EXPECTED_JOBS["bridge-native"], droppedPkgLists),
    /no test target named|velmora-s3-proto/,
  );

  const droppedLibLists = nativeLists.map((list) => list.filter((arg) => arg !== "--lib"));
  assert.throws(
    () => assertExactOnceSchedule(WORKSPACE, "bridge-native", EXPECTED_JOBS["bridge-native"], droppedLibLists),
    /velmora_bridge/,
  );
});

test("weight tables contain no stale test names after renames", () => {
  const byWeights = new Map();
  for (const [job, spec] of Object.entries(EXPECTED_JOBS)) {
    const cfg = JOBS[job];
    if (!byWeights.has(cfg.weights)) byWeights.set(cfg.weights, new Set());
    const set = byWeights.get(cfg.weights);
    for (const entry of expectedRunnableTargets(WORKSPACE, spec, job)) {
      const [, kind, name] = entry.split("::");
      if (kind === "test") set.add(name);
    }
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
  assert.deepEqual(native2.flatMap((s) => s.files).sort(), ["gate_permits", "sign", "sql_objects"]);
  assertExactOnceSchedule(base, "bridge-native", EXPECTED_JOBS["bridge-native"], native2.map((s) => s.flags));

  const pg2 = plan(base, "bridge-postgres", 2);
  assert.deepEqual(pg2.flatMap((s) => s.files).sort(), ["gate_permits", "pg_only_case", "sql_objects"]);
  assertExactOnceSchedule(base, "bridge-postgres", EXPECTED_JOBS["bridge-postgres"], pg2.map((s) => s.flags));

  const added = structuredClone(base);
  added.packages[1].targets.push({ name: "brand_new_test", kind: ["test"], test: true, doctest: false, "required-features": [] });
  const addedPg3 = plan(added, "bridge-postgres", 3);
  assert.deepEqual(addedPg3.flatMap((s) => s.files).sort(), [
    "brand_new_test", "gate_permits", "pg_only_case", "sql_objects",
  ]);
  assertExactOnceSchedule(added, "bridge-postgres", EXPECTED_JOBS["bridge-postgres"], addedPg3.map((s) => s.flags));

  const renamed = structuredClone(base);
  renamed.packages[1].targets[1].name = "gate_permits_v2";
  const renamedPg2 = plan(renamed, "bridge-postgres", 2);
  assert.deepEqual(renamedPg2.flatMap((s) => s.files).sort(), [
    "gate_permits_v2", "pg_only_case", "sql_objects",
  ]);
  assertExactOnceSchedule(renamed, "bridge-postgres", EXPECTED_JOBS["bridge-postgres"], renamedPg2.map((s) => s.flags));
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
  assertExactOnceSchedule(metadata, job, EXPECTED_JOBS[job], [list]);

  const bridge = metadata.packages[2];
  assert.deepEqual(plan(metadata, "bridge-native", 1)[0].files, ["sql_idem"]);
  bridge.features["testkit-pg"].push("dep:kit");
  const withOptional = flags(metadata, job, 1, 1);
  assert.deepEqual(plan(metadata, job, 1)[0].files, ["optional", "sql_idem"]);
  assertExactOnceSchedule(metadata, job, EXPECTED_JOBS[job], [withOptional]);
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
    /ci\.yml features must match/,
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

test("parallel bridge fixtures name the tables they ANALYZE", () => {
  const dir = join(ROOT, "crates/velmora-bridge/tests");
  const offenders = [];
  for (const file of readdirSync(dir, { recursive: true })) {
    if (!file.endsWith(".rs")) continue;
    const source = readFileSync(join(dir, file), "utf8").replace(/\\\r?\n\s*/g, "");
    if (/[";]\s*ANALY[ZS]E\s*[;"]/i.test(source)) offenders.push(file);
  }
  assert.deepEqual(offenders, [], "bare ANALYZE locks other test schemas");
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
  const out1 = execFileSync(process.execPath, [script, "bridge-postgres-differential", "1", "2"], { encoding: "utf8" }).trim();
  const out2 = execFileSync(process.execPath, [script, "bridge-postgres-differential", "2", "2"], { encoding: "utf8" }).trim();
  assert.equal(out1, "-p velmora-bridge --test gate_permits");
  assertExactOnceSchedule(
    WORKSPACE,
    "bridge-postgres-differential",
    EXPECTED_JOBS["bridge-postgres-differential"],
    [out1.split(" "), out2.split(" ")],
  );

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
