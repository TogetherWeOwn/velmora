// Usage: removed-migrations.cjs BASE RELEASES PATHSPEC... Main can be ahead of production, so a merged migration may go
// or change when no deploy applied it. The incoming code can still need what it adds, and no later check misses it. So a
// statement that a database no longer gets may go only when it adds nothing the code names, or when the code is that of a
// release that can be live.
const { spawnSync } = require("node:child_process");

const [base, releases, ...paths] = process.argv.slice(2);
const code = [".", ...[...paths, "docs", ".github", "**/*.md", "migrations.lock"].map((path) => `:(exclude,glob)${path}`)];

function git(args, allowed = [0]) {
  const done = spawnSync("git", args, { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  if (!allowed.includes(done.status)) throw new Error(`git ${args[0]} failed: ${done.stderr}`);
  return done;
}
const succeeds = (...args) => git(args, [0, 1]).status === 0;

// Comments and the borders of a transaction go, text in quotes stays as it is.
const statements = (sql) =>
  sql
    .replace(/'[^']*'|"[^"]*"|--[^\n]*|\/\*[\s\S]*?\*\//g, (text) => (/^['"]/.test(text) ? text : " "))
    .split(";")
    .map((statement) => statement.trim().replace(/\s+/g, " "))
    .filter((statement) => !/^(?:BEGIN|COMMIT)?$/i.test(statement));

const NAME = '["`]?(\\w+)["`]?';
const TABLE = '(?:["`]?\\w+["`]?\\.)?' + NAME;
const ALTER = `ALTER TABLE (?:IF EXISTS )?(?:ONLY )?${TABLE}`;
const like = (pattern) => new RegExp(`^(?:${pattern})$`, "i");
const nothing = [
  like("SET (?:LOCAL )?\\w+ ?(?:=|TO) ?[^;]*"),
  like(`DROP TABLE (?:IF EXISTS )?${TABLE}(?: CASCADE| RESTRICT)?`),
  like(`${ALTER} DROP COLUMN (?:IF EXISTS )?${NAME}(?: CASCADE| RESTRICT)?`),
];
const names = [
  like(`CREATE TABLE (?:IF NOT EXISTS )?${TABLE} ?\\(.*\\)[^()]*`),
  like(`${ALTER} ADD COLUMN (?:IF NOT EXISTS )?${NAME} [^,]*`),
  like(`${ALTER} RENAME TO ${NAME}`),
  like(`${ALTER} RENAME COLUMN ${NAME} TO ${NAME}`),
];

// What the code can need from this statement, or null when there is nothing.
function needed(statement) {
  if (nothing.some((pattern) => pattern.test(statement))) return null;
  const match = names.map((pattern) => pattern.exec(statement)).find(Boolean);
  if (!match) return statement;
  return succeeds("grep", "-qwiF", "-e", match.at(-1), "HEAD", "--", ...code) ? match.at(-1) : null;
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
    else if (j === b.length || (i < a.length && shared[i + 1][j] >= shared[i][j + 1])) gone.push(a[i++]);
    else added.add(b[j++].text);
  }
  return gone.map((statement) => ({ ...statement, moved: added.has(statement.text) }));
}

// This script also gets releases with other code on top of the live one. Those are no commits on main.
const live = releases
  .split(/\s+/)
  .filter(Boolean)
  .some((sha) => succeeds("merge-base", "--is-ancestor", sha, "HEAD^") && succeeds("diff", "--quiet", sha, "HEAD", "--", ...code));
const now = applied("HEAD");
for (const [database, before] of live ? [] : applied(base)) {
  for (const { file, text, moved } of missing(before, now.get(database) ?? [])) {
    const reason = moved ? text : needed(text);
    if (reason === null) continue;
    console.log(`::error file=${file}::Keep this migration, or bring all code back to the live release. The code can need: ${reason.slice(0, 100)}`);
    process.exitCode = 1;
  }
}
