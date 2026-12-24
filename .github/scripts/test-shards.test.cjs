const assert = require("node:assert/strict");
const { test } = require("node:test");
const { JOBS, flags, workspace } = require("./test-shards.cjs");

test("the shards of a job run each of its test targets once", () => {
  const metadata = workspace();
  for (const [job, { packages }] of Object.entries(JOBS)) {
    const own = metadata.packages.filter((p) => !packages || packages.includes(p.name));
    const kinds = new Set(own.flatMap((p) => p.targets.filter((t) => t.test).flatMap((t) => t.kind)));
    for (const kind of kinds) assert.ok(["lib", "cdylib", "rlib", "bin", "test"].includes(kind), `${job}: no shard runs ${kind}`);
    const files = new Set(own.flatMap((p) => p.targets.filter((t) => t.kind.includes("test")).map((t) => t.name)));
    for (const total of [1, 3, 5]) {
      const shards = Array.from({ length: total }, (_, i) => flags(metadata, job, i + 1, total));
      const ran = shards.flatMap((shard) => shard.filter((_, i) => shard[i - 1] === "--test"));
      assert.deepEqual(ran.sort(), [...files].sort(), `${job} in ${total}`);
      assert.equal(shards.filter((shard) => shard.includes("--lib")).length, 1);
      assert.equal(shards.filter((shard) => shard.includes("--bins")).length, kinds.has("bin") ? 1 : 0);
    }
  }
});
