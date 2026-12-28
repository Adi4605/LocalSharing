import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

export const DEFAULT_MIGRATIONS_DIR = fileURLToPath(new URL('../../migrations', import.meta.url));

export async function createPgPool(connectionString = process.env.DATABASE_URL) {
  if (!connectionString) {
    throw new Error('DATABASE_URL is required to connect to Postgres');
  }
  const { default: pg } = await import('pg');
  return new pg.Pool({ connectionString });
}

export function loadMigrations(migrationsDir = DEFAULT_MIGRATIONS_DIR) {
  const files = fs
    .readdirSync(migrationsDir)
    .filter((name) => name.endsWith('.sql'))
    .sort();
  return files.map((name) => ({
    version: name,
    sql: fs.readFileSync(path.join(migrationsDir, name), 'utf8'),
  }));
}

export async function runMigrations(db, { migrationsDir = DEFAULT_MIGRATIONS_DIR } = {}) {
  await db.query(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      version text PRIMARY KEY,
      applied_at timestamptz NOT NULL DEFAULT now()
    )
  `);

  const existing = await db.query('SELECT version FROM schema_migrations');
  const appliedSet = new Set(existing.rows.map((row) => row.version));
  const migrations = loadMigrations(migrationsDir);
  const newlyApplied = [];

  for (const migration of migrations) {
    if (appliedSet.has(migration.version)) continue;
    await db.query('BEGIN');
    try {
      await db.query(migration.sql);
      await db.query('INSERT INTO schema_migrations (version) VALUES ($1)', [migration.version]);
      await db.query('COMMIT');
      newlyApplied.push(migration.version);
    } catch (err) {
      await db.query('ROLLBACK');
      throw err;
    }
  }

  return { applied: newlyApplied };
}

const isDirectRun =
  process.argv[1] && pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url;

if (isDirectRun) {
  let pool;
  try {
    pool = await createPgPool();
    const { applied } = await runMigrations(pool);
    console.log(applied.length > 0 ? `Applied migrations: ${applied.join(', ')}` : 'Schema up to date');
  } catch (err) {
    console.error(err.message);
    process.exitCode = 1;
  } finally {
    await pool?.end();
  }
}
