// usage: node test-shards.cjs <job id> <shard, from 1> <number of shards>
//        node test-shards.cjs collect-sql <input dir> <output file> [--require-non-empty]
//        node test-shards.cjs merge-sql <input dir> <output dir> <number of shards>
const { execFileSync } = require("node:child_process");
const { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } = require("node:fs");
const { dirname, join } = require("node:path");

// Seconds from CI runs of 2026-12-23 and 24; used only for shard balance.
const native = {
  // Measured again on 2026-12-25.
  recovery_copy: 44, scrub: 42, recovery: 30, sliced_put: 23, sliced_parts: 20, slice: 16, intent_sweep: 14,
  conditional_writes: 13, hot_tier: 12, service_get: 12, gate_permits: 10, delete_objects_batch: 9,
  admin: 8, gc_orphans: 8, interruption_494: 8, jobs: 8, multipart: 8, nntp_verify_light: 8, sql_outbox: 8,
  nntp_parity_read: 7, recovery_segmented: 7, rs_parity: 7, nntp_post_parallel: 6, recovery_segment_boundary: 6,
};
const postgres = {
  // Measured again on 2026-12-25.
  scrub: 210, hot_tier: 105, gate_permits: 58, jobs: 47, recovery: 45, sliced_parts: 31, recovery_copy: 31,
  intent_sweep: 29, service_list: 26, pg_usage_counters: 25, recovery_segmented: 24, sliced_put: 23,
  sql_objects: 22, recovery_segment_boundary: 20, pg_transport_diff: 20, slice: 17, service_get: 16,
  delete_objects_batch: 13, sql_publish: 11, sql_read: 11, conditional_writes: 11, pg_w1_transport: 10,
  sql_permits: 10, sql_outbox: 9, nntp_verify_light: 8, multipart: 8, pg_single_sync: 7, gc_orphans: 7,
};
const differential = {
  gate_permits: 400, sql_objects: 72, conditional_writes: 71, sql_permits: 27,
  sql_publish: 16, usage: 14, sql_outbox: 10,
};
const UNLISTED = 4;
const LIB_KINDS = new Set(["lib", "rlib", "cdylib", "dylib", "staticlib", "proc-macro"]);
const SHARD_SQL_FILE = /^shard-(\d+)-attempt-(\d+)\.jsonl$/;

const JOBS = {
  "rust-test": { packages: null, features: ["velmora-recover/recovery-cli"], shard1Overhead: 85, weights: native },
  "bridge-native": { packages: ["velmora-s3-proto", "velmora-bridge"], features: [], shard1Overhead: 95, weights: native },
  "bridge-postgres": { packages: ["velmora-bridge"], features: ["testkit-pg", "pg-test-record"], shard1Overhead: 15, weights: postgres },
  "bridge-postgres-differential": {
    packages: ["velmora-bridge"],
    features: ["testkit-pg", "pg-test-record"],
    only: [
      "gate_permits", "sql_objects", "sql_outbox", "sql_permits", "sql_uploads",
      "sql_publish", "sql_hot", "multipart", "conditional_writes", "usage",
    ],
    shard1Overhead: 0,
    weights: differential,
  },
};

const hasFeature = (pkg, feat) => Object.prototype.hasOwnProperty.call(pkg.features ?? {}, feat);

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

function evalLinuxCfg(expr, raw) {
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
      return !evalLinuxCfg(args[0], raw);
    }
    if (fn[1] === "all") return args.every((a) => evalLinuxCfg(a, raw));
    return args.some((a) => evalLinuxCfg(a, raw));
  }
  throw new Error(`unsupported target cfg ${raw}`);
}

function targetMatchesLinuxHost(target) {
  if (target == null) return true;
  const match = /^cfg\(([\s\S]*)\)$/.exec(target.trim());
  if (!match) throw new Error(`unsupported dependency target ${target}`);
  return evalLinuxCfg(match[1], target);
}

function resolveFeatures(metadata, selected, featureSpecs) {
  const byName = new Map(metadata.packages.map((p) => [p.name, p]));
  const roots = new Set(selected.map((p) => p.name));
  const active = new Set();
  const activeDeps = new Set();
  const enabled = new Map(metadata.packages.map((p) => [p.name, new Set()]));
  let changed = false;

  const enable = (pkgName, feat) => {
    const set = enabled.get(pkgName);
    if (set && !set.has(feat)) {
      set.add(feat);
      changed = true;
    }
  };
  const activate = (pkgName, useDefault, depFeatures) => {
    const pkg = byName.get(pkgName);
    if (!pkg) return;
    if (!active.has(pkgName)) {
      active.add(pkgName);
      changed = true;
    }
    if (useDefault && pkg.features && Object.prototype.hasOwnProperty.call(pkg.features, "default")) {
      enable(pkgName, "default");
    }
    for (const f of depFeatures) enable(pkgName, f);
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
      if (!pkg) throw new Error(`unknown feature package ${pkgName} in ${spec}`);
      if (!hasFeature(pkg, feat)) throw new Error(`${pkgName} has no feature ${feat}`);
      enable(pkgName, feat);
    } else {
      const matching = selected.filter((pkg) => hasFeature(pkg, spec));
      if (matching.length === 0) throw new Error(`no selected package has feature ${spec}`);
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
          targetMatchesLinuxHost(d.target),
      );
      const optionalDepKeys = new Set(
        (pkg.dependencies ?? []).filter((d) => d.optional).map((d) => d.rename ?? d.name),
      );
      for (const dep of wsDeps) {
        if (!dep.optional) activateDep(dep);
      }
      for (const feat of [...enabled.get(pkgName)]) {
        for (const dep of wsDeps) {
          if (dep.optional && (dep.rename ?? dep.name) === feat) {
            activateDep(dep);
          }
        }
        for (const item of pkg.features?.[feat] ?? []) {
          if (item.startsWith("dep:")) {
            const key = item.slice(4);
            for (const dep of wsDeps) {
              if (dep.optional && (dep.rename ?? dep.name) === key) {
                activateDep(dep);
              }
            }
          } else if (item.includes("/")) {
            const [rawKey, depFeat] = item.split("/");
            const weak = rawKey.endsWith("?");
            const key = weak ? rawKey.slice(0, -1) : rawKey;
            if (!weak && optionalDepKeys.has(key) && hasFeature(pkg, key)) {
              enable(pkgName, key);
            }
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

  // Cargo checks dep/feature against the active dependency's unified features.
  for (const pkg of selected) {
    const required = new Set((pkg.targets ?? []).flatMap((t) => t["required-features"] ?? []));
    for (const spec of required) {
      if (!spec.includes("/")) continue;
      const [key, feature] = spec.split("/");
      const deps = (pkg.dependencies ?? []).filter((d) => (d.rename ?? d.name) === key);
      if (!deps.length || deps.some((d) => !d.path || !byName.has(d.name) || d.kind === "build")) {
        throw new Error(`${pkg.name}: unsupported required feature ${spec}`);
      }
      if (deps.some((d) => activeDeps.has(d) && enabled.get(d.name).has(feature))) {
        enabled.get(pkg.name).add(spec);
      }
    }
  }
  return enabled;
}

function selectTargets(metadata, job) {
  const cfg = JOBS[job];
  if (!cfg) throw new Error(`unknown shard job ${job}`);
  const byName = new Map(metadata.packages.map((p) => [p.name, p]));
  let selected;
  if (cfg.packages) {
    const seen = new Set();
    selected = cfg.packages.map((name) => {
      if (seen.has(name)) throw new Error(`${job}: duplicate package ${name}`);
      seen.add(name);
      const pkg = byName.get(name);
      if (!pkg) throw new Error(`${job}: unknown package ${name}`);
      return pkg;
    });
  } else {
    selected = metadata.packages;
  }

  const enabled = resolveFeatures(metadata, selected, cfg.features ?? []);
  const runnableLibs = [];
  const disabledLibs = [];
  const runnableBins = [];
  const disabledBins = [];
  const testsByName = new Map();
  const runnableTargets = [];

  for (const pkg of selected) {
    const pkgFeatures = enabled.get(pkg.name) ?? new Set();
    for (const t of pkg.targets) {
      const isLib = t.kind.some((k) => LIB_KINDS.has(k));
      const isBin = t.kind.includes("bin");
      const isTest = t.kind.includes("test");
      const req = t["required-features"] ?? [];
      const reqMet = req.every((f) => pkgFeatures.has(f));
      const runnable = Boolean(t.test) && reqMet;

      if (!cfg.only && runnable && !isLib && !isBin && !isTest) {
        throw new Error(`${job}: ${pkg.name} target ${t.name} (${t.kind.join(",")}) has test = true; no shard runs it`);
      }
      if (isLib) {
        if (runnable) runnableLibs.push({ package: pkg.name, name: t.name });
        else if (!t.test) disabledLibs.push(`${pkg.name}::${t.name}`);
      }
      if (isBin) {
        if (runnable) runnableBins.push({ package: pkg.name, name: t.name });
        else if (!t.test) disabledBins.push(`${pkg.name}::${t.name}`);
      }
      if (isTest) {
        if (!testsByName.has(t.name)) testsByName.set(t.name, []);
        testsByName.get(t.name).push({ package: pkg.name, name: t.name, test: Boolean(t.test), req, reqMet, runnable });
      }
    }
  }

  const units = [];
  if (!cfg.only) {
    if (runnableLibs.length) {
      if (disabledLibs.length) {
        throw new Error(`${job}: cannot pass --lib while ${disabledLibs.join(", ")} sets test = false`);
      }
      units.push("--lib");
      for (const lib of runnableLibs) runnableTargets.push({ package: lib.package, kind: "lib", name: lib.name });
    }
    if (runnableBins.length) {
      if (disabledBins.length) {
        throw new Error(`${job}: cannot pass --bins while ${disabledBins.join(", ")} sets test = false`);
      }
      units.push("--bins");
      for (const bin of runnableBins) runnableTargets.push({ package: bin.package, kind: "bin", name: bin.name });
    }
  }

  let testNames;
  if (cfg.only) {
    const seen = new Set();
    testNames = cfg.only.map((name) => {
      if (seen.has(name)) throw new Error(`${job}: duplicate test target ${name}`);
      seen.add(name);
      const matches = testsByName.get(name);
      if (!matches || !matches.some((m) => m.runnable)) {
        throw new Error(`${job}: test target ${name} is missing or not runnable`);
      }
      return name;
    });
  } else {
    testNames = [...testsByName.entries()]
      .filter(([, matches]) => matches.some((m) => m.runnable))
      .map(([name]) => name);
  }

  for (const name of testNames) {
    const matches = testsByName.get(name);
    const blocked = matches.filter((m) => !m.runnable);
    if (blocked.length) {
      const detail = blocked
        .map((m) => `${m.package}::${m.name} (${!m.test ? "test = false" : `requires ${m.req.join(",")}`})`)
        .join(", ");
      throw new Error(`${job}: --test ${name} conflicts across packages (${detail})`);
    }
    for (const m of matches) runnableTargets.push({ package: m.package, kind: "test", name: m.name });
  }

  return { cfg, units, testNames, runnableTargets };
}

function split(files, weights, shard1Overhead, total) {
  const shards = Array.from({ length: total }, (_, i) => ({ load: i === 0 ? shard1Overhead : 0, files: [] }));
  const weight = (file) => weights[file] ?? UNLISTED;
  for (const file of [...files].sort((a, b) => weight(b) - weight(a) || (a < b ? -1 : 1))) {
    const lightest = shards.reduce((a, b) => (b.load < a.load ? b : a));
    lightest.load += weight(file);
    lightest.files.push(file);
  }
  return shards;
}

function plan(metadata, job, total) {
  if (!(Number.isInteger(total) && total >= 1)) throw new Error(`invalid shard count ${total}`);
  const { cfg, units, testNames } = selectTargets(metadata, job);
  const buckets = split(testNames, cfg.weights, cfg.shard1Overhead, total);
  const pkgFlags = cfg.packages ? cfg.packages.flatMap((p) => ["-p", p]) : ["--workspace"];
  return buckets.map((bucket, index) => {
    const shard = index + 1;
    const shardUnits = shard === 1 ? units : [];
    const files = [...bucket.files].sort();
    if (shardUnits.length === 0 && files.length === 0) {
      throw new Error(`${job}: shard ${shard} of ${total} has no test targets; reduce matrix.shard`);
    }
    return {
      shard,
      units: shardUnits,
      files,
      flags: [...pkgFlags, ...shardUnits, ...files.flatMap((file) => ["--test", file])],
    };
  });
}

function flags(metadata, job, shard, total) {
  if (!(Number.isInteger(shard) && Number.isInteger(total) && shard >= 1 && shard <= total)) {
    throw new Error(`no shard ${shard} of ${total}`);
  }
  return plan(metadata, job, total)[shard - 1].flags;
}

function collectSql(inputDir, outputFile, { requireNonEmpty = false } = {}) {
  const seen = new Set();
  let files = 0;
  if (existsSync(inputDir)) {
    for (const name of readdirSync(inputDir).sort()) {
      if (!name.endsWith(".jsonl")) continue;
      files += 1;
      const text = readFileSync(join(inputDir, name), "utf8");
      for (const raw of text.split("\n")) {
        const line = raw.replace(/\r$/, "");
        if (line.length > 0) seen.add(line);
      }
    }
  }
  mkdirSync(dirname(outputFile), { recursive: true });
  const tmp = `${outputFile}.tmp.${process.pid}`;
  writeFileSync(tmp, seen.size ? `${[...seen].join("\n")}\n` : "", "utf8");
  renameSync(tmp, outputFile);
  if (requireNonEmpty && seen.size === 0) {
    throw new Error(`no PostgreSQL SQL statements were recorded in ${inputDir}`);
  }
  return { files, statements: seen.size };
}

function mergeSql(inputDir, outputDir, totalShards) {
  if (!(Number.isInteger(totalShards) && totalShards >= 1)) {
    throw new Error(`invalid PostgreSQL shard count ${totalShards}`);
  }
  const latest = new Map();
  let superseded = 0;
  if (existsSync(inputDir)) {
    for (const name of readdirSync(inputDir).sort()) {
      const match = SHARD_SQL_FILE.exec(name);
      if (!match) throw new Error(`unexpected SQL recording file ${name}`);
      const shard = Number(match[1]);
      const attempt = Number(match[2]);
      if (shard < 1 || shard > totalShards || attempt < 1) {
        throw new Error(`invalid shard or attempt in ${name} (expected shards 1..${totalShards})`);
      }
      const prev = latest.get(shard);
      if (!prev || attempt > prev.attempt) {
        if (prev) superseded += 1;
        latest.set(shard, { attempt, file: join(inputDir, name), name });
      } else {
        superseded += 1;
      }
    }
  }

  const missing = [];
  const empty = [];
  const selected = new Map();
  for (let shard = 1; shard <= totalShards; shard += 1) {
    const entry = latest.get(shard);
    if (!entry) {
      missing.push(shard);
      continue;
    }
    const content = readFileSync(entry.file, "utf8");
    const statements = content.split("\n").filter((line) => line.replace(/\r$/, "").length > 0).length;
    if (statements === 0) {
      empty.push(`shard ${shard} (attempt ${entry.attempt})`);
      continue;
    }
    selected.set(shard, { ...entry, statements, content });
  }
  if (missing.length || empty.length) {
    const problems = [];
    if (missing.length) {
      problems.push(
        `missing recordings for shards ${missing.join(", ")} of ${totalShards} ` +
          "(if prior shard artifacts expired, rerun the full workflow)",
      );
    }
    if (empty.length) problems.push(`empty latest recording for ${empty.join(", ")}`);
    throw new Error(`incomplete PostgreSQL SQL recordings: ${problems.join("; ")}`);
  }

  mkdirSync(outputDir, { recursive: true });
  // The catalogue checker reads every JSONL file in this directory.
  const recordings = readdirSync(outputDir).filter((name) => name.endsWith(".jsonl"));
  const stray = recordings.find((name) => !/^shard-[1-9]\d*\.jsonl$/.test(name));
  if (stray) throw new Error(`unexpected SQL recording file ${stray} in ${outputDir}`);
  for (const name of recordings) rmSync(join(outputDir, name));
  for (const [shard, entry] of selected) {
    writeFileSync(join(outputDir, `shard-${shard}.jsonl`), entry.content, "utf8");
  }
  return { shards: selected, superseded };
}

const workspace = () =>
  JSON.parse(
    execFileSync("cargo", ["metadata", "--locked", "--no-deps", "--format-version", "1"], {
      encoding: "utf8",
      maxBuffer: 64 * 1024 * 1024,
    }),
  );

module.exports = { JOBS, collectSql, flags, mergeSql, plan, resolveFeatures, selectTargets, workspace };

if (require.main === module) {
  const [cmd, ...rest] = process.argv.slice(2);
  if (cmd === "collect-sql") {
    const [inputDir, outputFile, flag] = rest;
    if (!inputDir || !outputFile || (flag && flag !== "--require-non-empty")) {
      throw new Error("usage: test-shards.cjs collect-sql <input dir> <output file> [--require-non-empty]");
    }
    const result = collectSql(inputDir, outputFile, { requireNonEmpty: flag === "--require-non-empty" });
    console.log(`collected ${result.statements} unique SQL statements from ${result.files} file(s)`);
  } else if (cmd === "merge-sql") {
    const [inputDir, outputDir, total] = rest;
    if (!inputDir || !outputDir || !total) {
      throw new Error("usage: test-shards.cjs merge-sql <input dir> <output dir> <number of shards>");
    }
    const result = mergeSql(inputDir, outputDir, Number(total));
    const summary = [...result.shards.entries()]
      .map(([shard, info]) => `${shard}:a${info.attempt}(${info.statements})`)
      .join(" ");
    console.log(`merged ${result.shards.size} shards (${summary}; superseded ${result.superseded})`);
  } else {
    const [shard, total] = rest;
    console.log(flags(workspace(), cmd, Number(shard), Number(total)).join(" "));
  }
}
