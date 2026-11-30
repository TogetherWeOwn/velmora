import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { afterEach } from "node:test";
import { Client } from "pg";

const schemaSql = ["0001_baseline_pre.sql", "0002_baseline_post.sql"].map((file) =>
  readFileSync(new URL(`../../s3-bridge/pg/${file}`, import.meta.url), "utf8"),
);
const fixtures = [];

export async function pgCatalog() {
  const url = new URL(process.env.ALERTS_TEST_PG_URL);
  const schema = `alerts_${randomUUID().replaceAll("-", "")}`;
  url.searchParams.set("options", `-c search_path=${schema}`);
  const db = new Client({ connectionString: url.toString() });
  await db.connect();
  fixtures.push({ db, schema });
  await db.query(`CREATE SCHEMA ${schema}`);
  for (const sql of schemaSql) await db.query(sql);
  // Tests give outbox rows synthetic extent IDs. Keep the real indexes,
  // column types and catalogue defaults without seeding unrelated tables.
  await db.query("ALTER TABLE outbox DROP CONSTRAINT outbox_extent_id_fkey");
  url.searchParams.set("options", `-c search_path=${schema} -c default_transaction_read_only=on`);
  return { db, binding: { connectionString: url.toString() } };
}

afterEach(async () => {
  for (const { db, schema } of fixtures.splice(0)) {
    try {
      await db.query(`DROP SCHEMA ${schema} CASCADE`);
    } finally {
      await db.end();
    }
  }
});
