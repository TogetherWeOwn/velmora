const assert = require("node:assert/strict");
const { test } = require("node:test");
const { inspect } = require("./check-migration-safety.cjs");

const kinds = (sql) => inspect(sql).map((f) => `${f.kind}:${f.name}`);

test("creating tables, columns with a default and indexes is safe", () => {
  assert.deepEqual(
    kinds(`CREATE TABLE a (id TEXT NOT NULL PRIMARY KEY, n INTEGER NOT NULL);
      ALTER TABLE a ADD COLUMN b TEXT;
      ALTER TABLE a ADD COLUMN c INTEGER NOT NULL DEFAULT 0;
      CREATE INDEX a_b ON a (b); DROP INDEX a_b;`),
    [],
  );
});

test("drops and renames are flagged by the name they take away", () => {
  assert.deepEqual(kinds("DROP TABLE IF EXISTS old_thing;"), ["reference:old_thing"]);
  assert.deepEqual(kinds('ALTER TABLE t DROP COLUMN "legacy";'), ["reference:legacy"]);
  assert.deepEqual(kinds("ALTER TABLE t RENAME COLUMN a TO b;"), ["reference:a"]);
  assert.deepEqual(kinds("ALTER TABLE t RENAME TO u;"), ["reference:t"]);
  assert.deepEqual(kinds("ALTER TABLE t DROP CONSTRAINT t_pkey;"), []);
});

test("a NOT NULL column without a default is flagged", () => {
  assert.deepEqual(kinds("ALTER TABLE t ADD COLUMN c TEXT NOT NULL;"), ["not-null:t"]);
  assert.deepEqual(kinds("ALTER TABLE t ALTER COLUMN c SET NOT NULL;"), ["not-null:t"]);
  assert.deepEqual(kinds("ALTER TABLE t ADD COLUMN c TEXT NOT NULL DEFAULT '';"), []);
});

test("a table created in the same file may be dropped or renamed there", () => {
  assert.deepEqual(
    kinds("CREATE TABLE t_new (id TEXT); ALTER TABLE t_new RENAME TO t_final; DROP TABLE t_new;"),
    [],
  );
});

test("a rollback-safe comment accepts the next statement only", () => {
  assert.deepEqual(
    kinds("-- rollback-safe: rebuild keeps the name\nDROP TABLE a;\nDROP TABLE b;"),
    ["reference:b"],
  );
  assert.deepEqual(kinds("-- comment mentioning DROP TABLE x;\nSELECT 1;"), []);
  assert.deepEqual(kinds("INSERT INTO t VALUES ('drop table x; here');"), []);
});

test("DEFAULT and NOT NULL are read from the column, not from quoted text or CHECK expressions", () => {
  assert.deepEqual(kinds("ALTER TABLE t ADD COLUMN c TEXT NOT NULL CHECK (c <> 'default');"), ["not-null:t"]);
  assert.deepEqual(kinds("ALTER TABLE t ADD COLUMN c TEXT CHECK (c IS NOT NULL OR d IS NULL);"), []);
  assert.deepEqual(kinds("ALTER TABLE t ADD COLUMN c TEXT NOT NULL DEFAULT 'x';"), []);
  assert.deepEqual(kinds('ALTER TABLE t ADD COLUMN "a,b" TEXT NOT NULL;'), ["not-null:t"]);
});

test("a table created after its drop is a rebuild of a live table, not exempt", () => {
  assert.deepEqual(kinds("DROP TABLE live; CREATE TABLE live (k TEXT);"), ["reference:live"]);
  assert.deepEqual(kinds("CREATE TABLE fresh (k TEXT); DROP TABLE fresh;"), []);
});
