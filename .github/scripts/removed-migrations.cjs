// Usage: removed-migrations.cjs BASE RELEASES PATHSPEC... Main can be ahead of production, so a merged migration may go
// or change when no deploy applied it. What stays, code or SQL, can still need it, and no search can rule that out. So
// only a plain drop may go that no later migration builds on, or everything: code and migrations of a release that can
// be live.
const { spawnSync } = require("node:child_process");

const [base, releases, ...paths] = process.argv.slice(2);
const code = [".", ...[...paths, "docs", ".github", "**/*.md", "migrations.lock"].map((path) => `:(exclude,glob)${path}`)];

function git(args, allowed = [0]) {
  const done = spawnSync("git", args, { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  if (!allowed.includes(done.status)) throw new Error(`git ${args[0]} failed: ${done.stderr}`);
  return done;
}
const succeeds = (...args) => git(args, [0, 1]).status === 0;

// Comments and the borders of a transaction go, and spaces count once. Text in quotes stays as it is.
const QUOTED = "('[^']*'|\"[^\"]*\"|`[^`]*`|\\$(\\w*)\\$[\\s\\S]*?\\$\\2\\$)";
const outside = (sql, pattern, to) => sql.replace(new RegExp(`${QUOTED}|${pattern}`, "g"), (_, quoted) => quoted ?? to);
const statements = (sql) =>
  outside(outside(outside(sql, "--[^\\n]*|/\\*[\\s\\S]*?\\*/", " "), "\\s+", " "), ";", "\0")
    .split("\0")
    .map((statement) => statement.trim())
    .filter((statement) => !/^(?:BEGIN|COMMIT)?$/i.test(statement));

const NAME = '["`]?(\\w+)["`]?';
const TABLE = '(?:["`]?\\w+["`]?\\.)?' + NAME;
const like = (pattern) => new RegExp(`^(?:${pattern})$`, "i");
const drops = [
  like(`DROP TABLE (?:IF EXISTS )?${TABLE}(?: RESTRICT)?`),
  like(`ALTER TABLE (?:IF EXISTS )?(?:ONLY )?${TABLE} DROP COLUMN (?:IF EXISTS )?${NAME}(?: RESTRICT)?`),
];
const timeout = like("SET (?:LOCAL )?(?:lock|statement)_timeout ?(?:=|TO) ?[^;]*");

// Whether what stays works without this statement. A later one that names the table, or something that goes with the table,
// was written for the state after it. A drop that a deploy may have applied stays, and so does one with CASCADE, which also
// changes tables it does not name.
function free({ text, moved, earlier, later }, shipped, beside) {
  if (moved) return false;
  if (timeout.test(text)) return true;
  if (shipped.has(text)) return false;
  const table = drops.map((pattern) => pattern.exec(text)?.[1]).find(Boolean);
  if (!table) return false;
  const names = (name, statement) => new RegExp(`\\b${name}`, "i").test(statement);
  const parts = earlier
    .filter((statement) => names(table, statement.text))
    .flatMap((statement) => [...statement.text.matchAll(/\b(?:INDEX|TRIGGER|CONSTRAINT) (?:CONCURRENTLY )?(?:IF NOT EXISTS )?["`]?(\w+)/gi)])
    .map((match) => match[1]);
  return ![...later, ...beside].some((statement) => [table, ...parts].some((name) => names(name, statement.text)));
}

if (!/^[0-9a-f]{40}$/.test(base)) throw new Error("no commit to compare with");

// What each database gets from a commit, in order. A deploy applies the numbered files of one directory, or what the
// manifest in it lists for one target. SQL anywhere else changes no database.
function applied(commit) {
  const files = git(["grep", "-lz", "-e", "", commit, "--", ...paths.map((path) => `:(glob)${path}`)], [0, 1])
    .stdout.split("\0")
    .filter(Boolean)
    .map((file) => file.slice(commit.length + 1));
  const lists = files.filter((file) => file.endsWith("/manifest.toml")).map((file) => file.slice(0, -"/manifest.toml".length));
  const migrations = files
    .filter((file) => /\/\d+_[^/]*\.sql$/.test(file) && !lists.some((dir) => file.startsWith(`${dir}/`)))
    .sort()
    .map((file) => [file.slice(0, file.lastIndexOf("/")), file]);
  for (const dir of lists) {
    const parse = "import json, sys, tomllib; print(json.dumps([[m['target'], m['file']] for m in tomllib.load(sys.stdin.buffer)['migration']]))";
    const done = spawnSync("python3", ["-I", "-c", parse], { encoding: "utf8", input: git(["show", `${commit}:${dir}/manifest.toml`]).stdout });
    if (done.status !== 0) throw new Error(`cannot read ${dir}/manifest.toml: ${done.stderr}`);
    for (const [target, file] of JSON.parse(done.stdout)) migrations.push([`${dir} ${target}`, `${dir}/${file}`]);
  }
  const databases = new Map();
  for (const [database, file] of migrations) {
    const list = databases.get(database) ?? [];
    list.push(...statements(git(["show", `${commit}:${file}`]).stdout).map((text) => ({ file, text })));
    databases.set(database, list);
  }
  return databases;
}

// The statements of `before` that are missing from the longest run both lists share in the same order. One that only moved
// is marked, because the same statements in another order can give another schema.
function missing(before, after) {
  let start = 0;
  while (start < before.length && before[start].text === after[start]?.text) start++;
  const [a, b] = [before.slice(start), after.slice(start)];
  const shared = Array.from({ length: a.length + 1 }, () => new Uint32Array(b.length + 1));
  for (let i = a.length - 1; i >= 0; i--) {
    for (let j = b.length - 1; j >= 0; j--) {
      shared[i][j] = a[i].text === b[j].text ? shared[i + 1][j + 1] + 1 : Math.max(shared[i + 1][j], shared[i][j + 1]);
    }
  }
  const [gone, added] = [[], new Set()];
  let [i, j] = [0, 0];
  while (i < a.length || j < b.length) {
    if (i < a.length && j < b.length && a[i].text === b[j].text) i++, j++;
    else if (j === b.length || (i < a.length && shared[i + 1][j] >= shared[i][j + 1])) gone.push({ ...a[i], earlier: before.slice(0, start + i++), later: b.slice(j) });
    else added.add(b[j++].text);
  }
  return gone.map((statement) => ({ ...statement, moved: added.has(statement.text) }));
}

const now = applied("HEAD");
const same = (other) => {
  const texts = (databases) => JSON.stringify([...databases].map(([name, list]) => [name, list.map(({ text }) => text)]).sort());
  return texts(other) === texts(now);
};
// This script also gets releases with other code on top of the live one. Those are no commits on main.
const candidates = releases.split(/\s+/).filter(Boolean);
const live = candidates.some(
  (sha) => succeeds("merge-base", "--is-ancestor", sha, "HEAD^") && succeeds("diff", "--quiet", sha, "HEAD", "--", ...code) && same(applied(sha)),
);
// A directory inside another one holds more migrations for the same database.
const root = (database) => [...now.keys(), database].filter((name) => `${database}/`.startsWith(`${name}/`)).sort((a, b) => a.length - b.length)[0];
for (const [database, before] of live ? [] : applied(base)) {
  const shipped = new Set(candidates.flatMap((sha) => (applied(sha).get(database) ?? []).map(({ text }) => text)));
  const beside = [...now].filter(([name]) => name !== database && root(name) === root(database)).flatMap(([, list]) => list);
  for (const statement of missing(before, now.get(database) ?? [])) {
    if (free(statement, shipped, beside)) continue;
    console.log(
      `::error file=${statement.file}::Keep this migration. Only a plain drop may go that no later migration builds on, or bring all code and migrations back to the live release. Missing: ${statement.text.slice(0, 100)}`,
    );
    process.exitCode = 1;
  }
}
