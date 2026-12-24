const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const { test } = require("node:test");
const { check, configurations, id, plan, readCargo, targetsOf, workspace } = require("./test-plan.cjs");

const target = (kind, name, path, doctest = false) => ({ kind: [kind], name, src_path: `/w/${path}`, test: true, doctest });
const metadata = {
  packages: [
    { name: "store", manifest_path: "/w/store/Cargo.toml", targets: [target("lib", "store", "store/src/lib.rs", true), target("test", "put", "store/tests/put.rs"), target("test", "get", "store/tests/get.rs")] },
    { name: "tool", manifest_path: "/w/tool/Cargo.toml", targets: [target("bin", "tool", "tool/src/main.rs")] },
  ],
};
const suites = [
  { job: "all", area: "rust", packages: null, features: ["store/server"], doc: true, parts: 2 },
  { job: "store", area: "store", packages: ["store"] },
];

// What each part reports when every target holds the tests `a` and `b` and all goes well.
const reportsOf = (parts, revision = "r1") =>
  parts.map(({ job, part, runs }) => ({
    job, part, revision,
    runs: runs.map(({ targets }) =>
      targets.map((t) => ({ target: id(t), configuration: `features of ${job}`, announced: 2, ran: ["a", "b"], ignored: [], left: 0 })),
    ),
  }));
const checkWith = (change) => {
  const parts = plan(metadata, null, suites);
  const reports = reportsOf(parts);
  change(reports);
  return check(parts, reports, "r1").wrong;
};

const names = (parts, jobs) =>
  parts.filter((p) => jobs.includes(p.job)).flatMap((p) => p.runs.flatMap((r) => r.targets.map(id))).sort();
const every = (packages) => targetsOf(workspace(), { packages, doc: true }).map(id).sort();

test("a full run gives every test target of the workspace to one part of the native job", () => {
  assert.deepEqual(names(plan(workspace()), ["rust-test"]), every(null));
});

test("a run for bridge paths alone still gives every bridge and protocol target to its own jobs", () => {
  const parts = plan(workspace(), ["bridge"]);
  assert.deepEqual([...new Set(parts.map((p) => p.job))].sort(), [
    "bridge-native", "bridge-postgres", "bridge-postgres-coverage", "bridge-postgres-differential",
  ]);
  const bridge = every(["velmora-bridge"]).filter((t) => t !== "velmora-bridge doc");
  assert.deepEqual(names(parts, ["bridge-postgres"]), bridge);
  // The library runs a second time with the manifest feature, in the same job.
  assert.deepEqual(names(parts, ["bridge-native"]), [...every(["velmora-s3-proto", "velmora-bridge"]), "velmora-bridge lib"].sort());
});

test("a run that touches no Rust plans nothing", () => assert.deepEqual(plan(workspace(), ["console"]), []));

test("cargo runs tests in ci.yml through the plan alone", () => {
  const workflow = readFileSync(join(__dirname, "..", "workflows", "ci.yml"), "utf8").replace(/^\s*#.*\n/gm, "");
  assert.deepEqual(workflow.match(/cargo (?:\S+ )*?(?:test|nextest)\b.*/g), null);
});

test("a plan with a target twice, a name that is gone or a kind nobody runs is refused", () => {
  assert.throws(() => plan(metadata, null, [...suites, { job: "again", packages: ["store"], only: ["put"] }]), /store test put is in store and in again/);
  assert.throws(() => plan(metadata, null, [{ job: "one", packages: ["store"], only: ["delete"] }]), /no delete/);
  assert.throws(() => plan(metadata, null, [{ job: "one", packages: ["shop"] }]), /no shop/);
  const example = { ...metadata.packages[1], targets: [target("example", "demo", "tool/examples/demo.rs")] };
  assert.throws(() => plan({ packages: [example] }, null, [{ job: "one", packages: null }]), /example/);
});

test("reports that hold each planned test once pass, also when two configurations share its name", () => {
  const parts = plan(metadata, null, suites);
  const { wrong, ran } = check(parts, reportsOf(parts), "r1");
  assert.deepEqual(wrong, []);
  assert.equal(ran, 2 * 5 + 2 * 3);
});

test("a test that two jobs ran in one configuration fails the check", () => {
  const wrong = checkWith((reports) => reports.flatMap((r) => r.runs.flat()).forEach((t) => (t.configuration = "one")));
  assert.ok(wrong.some((w) => /store test put a in one ran in all \(\d\) and in store \(1\)/.test(w)), wrong.join("\n"));
});

test("a report, a target or a test that is missing fails the check", () => {
  assert.match(checkWith((reports) => reports.pop()).join(), /store \(1\) has 0 reports/);
  assert.match(checkWith((reports) => reports[0].runs[0].shift()).join(), /all \(1\) ran store lib 0 times/);
  assert.match(checkWith((reports) => reports[0].runs[0][0].ran.pop()).join(), /1 tests of store lib have no result/);
  assert.match(checkWith((reports) => (reports[0].runs[0][0].left = 1)).join(), /left out 1 tests of store lib/);
});

test("a report of another revision or of a part nobody planned fails the check", () => {
  assert.match(checkWith((reports) => (reports[0].revision = "r0")).join(), /tested r0, not r1/);
  assert.match(checkWith((reports) => reports.push({ ...reports[0], part: 9 })).join(), /all \(9\) is not in the plan/);
});

test("the output of cargo test gives each target its own tests, and shows a run that broke off", () => {
  const targets = targetsOf(metadata, { packages: ["store"], doc: true });
  const output = `
     Running unittests src/lib.rs (target/debug/deps/store-1)

running 2 tests
test a ... ok
test b - should panic ... FAILED

test result: FAILED. 1 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

\u001b[1m\u001b[92m     Running\u001b[0m tests/put.rs (target/debug/deps/put-1)

running 3 tests
test a ... ignored, needs a server
   Doc-tests store

running 1 test
test store/src/lib.rs - put (line 3) - compile fail ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 4 filtered out; finished in 0.00s
`;
  const seen = readCargo(output, targets).map((r) => [r.target, r.announced, r.ran, r.ignored, r.left]);
  assert.deepEqual(seen, [
    ["store lib", 2, ["a", "b"], [], 0],
    ["store test put", 3, [], ["a"], 0],
    ["store doc", 1, ["store/src/lib.rs - put (line 3) - compile fail"], [], 4],
  ]);
});

test("a configuration changes with the features of a dependency, the compiler, the backend and the settings", () => {
  const tree = (serde) => `0store v0.1.0 (/w/store) [server]\n1serde v1.0.0 [${serde}]\n0tool v0.1.0 (/w/tool) []\n`.replace(/^(\d)/gm, "$1 ");
  const of = (suite, serde = "std", compiler = "rustc 1") => configurations(suite, tree(serde), compiler).store;
  const changed = [of({}), of({}, "alloc,std"), of({}, "std", "rustc 2"), of({ postgres: true }), of({ env: { COMPARE: "1" } }), of({ target: "wasm32" })];
  assert.equal(new Set(changed).size, changed.length);
  assert.equal(of({ job: "one" }), of({ job: "two", filter: "a" }));
});
