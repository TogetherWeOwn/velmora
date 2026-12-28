// Usage: removed-migrations.cjs BASE RELEASES PATHSPEC... Main can be ahead of production, so a merged migration may go
// again when no deploy applied it. The incoming code can still need what it adds, and no later check sees a file that is
// gone. So it may go only when it adds nothing the code names, or when the code is that of a release that can be live.
const { spawnSync } = require("node:child_process");

const [base, releases, ...paths] = process.argv.slice(2);
const code = [".", ...[...paths, "docs", ".github", "*.md", "migrations.lock"].map((path) => `:(exclude)${path}`)];

function git(args, allowed = [0]) {
  const done = spawnSync("git", args, { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  if (!allowed.includes(done.status)) throw new Error(`git ${args[0]} failed: ${done.stderr}`);
  return done;
}
const succeeds = (...args) => git(args, [0, 1]).status === 0;

// Comments go, text in quotes stays as it is.
const statements = (sql) =>
  sql
    .replace(/'[^']*'|"[^"]*"|--[^\n]*|\/\*[\s\S]*?\*\//g, (text) => (/^['"]/.test(text) ? text : " "))
    .split(";")
    .map((statement) => statement.trim().replace(/\s+/g, " "))
    .filter(Boolean);

const NAME = '["`]?(\\w+)["`]?';
const TABLE = '(?:["`]?\\w+["`]?\\.)?' + NAME;
const ALTER = `ALTER TABLE (?:IF EXISTS )?(?:ONLY )?${TABLE}`;
const like = (pattern) => new RegExp(`^(?:${pattern})$`, "i");
const nothing = [
  like("BEGIN|COMMIT|SET (?:LOCAL )?\\w+ ?(?:=|TO) ?[^;]*"),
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
const read = (commit, file) => statements(git(["show", `${commit}:${file}`]).stdout);
const kept = new Set(
  git(["ls-tree", "-r", "-z", "--name-only", "HEAD"])
    .stdout.split("\0")
    .filter((file) => file.endsWith(".sql"))
    .map((file) => read("HEAD", file).join(";")),
);
const gone = git(["diff", "-z", "--no-renames", "--diff-filter=a", "--name-only", base, "HEAD", "--", ...paths])
  .stdout.split("\0")
  .filter((file) => file.endsWith(".sql"));
// This script also gets releases with other code on top of the live one. Those are no commits on main.
const live = releases
  .split(/\s+/)
  .filter(Boolean)
  .some((sha) => succeeds("merge-base", "--is-ancestor", sha, "HEAD^") && succeeds("diff", "--quiet", sha, "HEAD", "--", ...code));
for (const file of live ? [] : gone) {
  const before = read(base, file);
  if (kept.has(before.join(";"))) continue;
  const reason = before.map(needed).find((need) => need !== null);
  if (reason === undefined) continue;
  console.log(`::error file=${file}::Keep this migration, or bring all code back to the live release. The code can need: ${reason.slice(0, 100)}`);
  process.exitCode = 1;
}
