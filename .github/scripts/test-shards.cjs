// usage: node test-shards.cjs <job id> <shard, from 1> <number of shards>
// Prints the cargo flags that select the test targets of one shard of a CI job.
const { execFileSync } = require("node:child_process");

// Seconds a test file adds to its job, compile and run, from CI runs of 2026-12-23 and 24.
// They only balance the shards: a file with no entry, or a wrong one, still runs in one shard.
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
