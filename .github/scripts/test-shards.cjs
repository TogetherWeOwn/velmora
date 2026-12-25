// usage: node test-shards.cjs <job id> <shard, from 1> <number of shards>
// Prints the cargo flags that select the test targets of one shard of a CI job.
const { execFileSync } = require("node:child_process");

// Seconds a test file adds to its job, compile and run, from CI runs of 2026-12-23 and 24.
// They only balance the shards: a file with no entry, or a wrong one, still runs in one shard.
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

// `first`: seconds of the library tests and of the job's other steps, which shard 1 runs.
const JOBS = {
  "rust-test": { packages: null, first: 85, weights: native },
  "bridge-native": { packages: ["velmora-s3-proto", "velmora-bridge"], first: 95, weights: native },
  "bridge-postgres": { packages: ["velmora-bridge"], first: 15, weights: postgres },
};

function split(files, weights, first, total) {
  const shards = Array.from({ length: total }, (_, i) => ({ load: i === 0 ? first : 0, files: [] }));
  const weight = (file) => weights[file] ?? UNLISTED;
  for (const file of [...files].sort((a, b) => weight(b) - weight(a) || (a < b ? -1 : 1))) {
    const lightest = shards.reduce((a, b) => (b.load < a.load ? b : a));
    lightest.load += weight(file);
    lightest.files.push(file);
  }
  return shards;
}

function flags(metadata, job, shard, total) {
  if (!(Number.isInteger(shard) && shard >= 1 && shard <= total)) throw new Error(`no shard ${shard} of ${total}`);
  const { packages, first, weights } = JOBS[job];
  const targets = metadata.packages
    .filter((p) => !packages || packages.includes(p.name))
    .flatMap((p) => p.targets)
    .filter((t) => t.test);
  const names = (kind) => [...new Set(targets.filter((t) => t.kind.includes(kind)).map((t) => t.name))];
  const units = names("bin").length ? ["--lib", "--bins"] : ["--lib"];
  return [
    ...(packages ? packages.flatMap((p) => ["-p", p]) : ["--workspace"]),
    ...(shard === 1 ? units : []),
    ...split(names("test"), weights, first, total)[shard - 1].files.sort().flatMap((file) => ["--test", file]),
  ];
}

const workspace = () =>
  JSON.parse(
    execFileSync("cargo", ["metadata", "--locked", "--no-deps", "--format-version", "1"], {
      encoding: "utf8",
      maxBuffer: 64 * 1024 * 1024,
    }),
  );

module.exports = { JOBS, flags, workspace };

if (require.main === module) {
  const [job, shard, total] = process.argv.slice(2);
  console.log(flags(workspace(), job, Number(shard), Number(total)).join(" "));
}
