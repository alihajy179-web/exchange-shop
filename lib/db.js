// Database layer: Postgres (Supabase) in production, embedded Postgres (PGlite) for local dev.
const path = require('node:path');

let client; // { query(text, params) -> rows[] }
let ready;

function connect() {
  if (process.env.DATABASE_URL) {
    const { Pool } = require('pg');
    const pool = new Pool({
      connectionString: process.env.DATABASE_URL,
      ssl: process.env.DATABASE_SSL === 'off' ? false : { rejectUnauthorized: false },
      max: 3,
    });
    return { query: async (text, params) => (await pool.query(text, params)).rows, exec: async (text) => { await pool.query(text); } };
  }
  if (process.env.VERCEL) {
    const e = new Error('DATABASE_URL is not set on Vercel');
    e.code = 'NO_DATABASE_URL';
    throw e;
  }
  // Local development only: no DATABASE_URL set -> use a local Postgres-compatible folder.
  const { PGlite } = require('@electric-sql/pglite');
  const dir = process.env.PGLITE_DIR || path.join(__dirname, '..', 'data', 'pgdata');
  const pg = dir === 'memory' ? new PGlite() : new PGlite(dir);
  return { query: async (text, params) => (await pg.query(text, params)).rows, exec: async (text) => { await pg.exec(text); } };
}

const SCHEMA = `
CREATE TABLE IF NOT EXISTS users (
  id SERIAL PRIMARY KEY, name TEXT UNIQUE NOT NULL, pass_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'staff', active INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS sessions (
  token TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS accounts (
  id SERIAL PRIMARY KEY, name TEXT NOT NULL, sort INTEGER NOT NULL DEFAULT 0, active INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS currencies (
  id SERIAL PRIMARY KEY, code TEXT UNIQUE NOT NULL, decimals INTEGER NOT NULL DEFAULT 0,
  sort INTEGER NOT NULL DEFAULT 0, active INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS entries (
  id SERIAL PRIMARY KEY, day TEXT NOT NULL,
  account_id INTEGER NOT NULL REFERENCES accounts(id),
  currency_id INTEGER NOT NULL REFERENCES currencies(id),
  amount BIGINT NOT NULL,
  note TEXT, user_id INTEGER NOT NULL REFERENCES users(id),
  created_at TEXT NOT NULL, voided INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_entries_day ON entries(day);
CREATE TABLE IF NOT EXISTS login_fails (ip TEXT NOT NULL, at BIGINT NOT NULL);
-- Each time staff press Submit, we keep a record: a frozen copy of the day's sheet.
CREATE TABLE IF NOT EXISTS submissions (
  id SERIAL PRIMARY KEY, day TEXT NOT NULL,
  user_id INTEGER NOT NULL REFERENCES users(id),
  created_at TEXT NOT NULL, note TEXT, snapshot TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_submissions_day ON submissions(day);
CREATE TABLE IF NOT EXISTS app_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
-- Records can be edited / deleted by the owner. Entries remember which record created them,
-- so deleting a record can cancel exactly the changes it made. Deleted records are hidden, never erased.
ALTER TABLE entries ADD COLUMN IF NOT EXISTS submission_id INTEGER;
ALTER TABLE submissions ADD COLUMN IF NOT EXISTS edited_at TEXT;
ALTER TABLE submissions ADD COLUMN IF NOT EXISTS edited_by INTEGER;
ALTER TABLE submissions ADD COLUMN IF NOT EXISTS deleted_at TEXT;
ALTER TABLE submissions ADD COLUMN IF NOT EXISTS deleted_by INTEGER;
`;

async function init() {
  client = connect();
  await client.exec(SCHEMA);
  const [{ n: accN }] = await client.query('SELECT COUNT(*)::int n FROM accounts');
  if (accN === 0) {
    const names = ['Fast Pay', 'FIB Personal', 'FIB Corporate', 'Qi Card', 'Qasa (Cash in Box)'];
    for (let i = 0; i < names.length; i++) await client.query('INSERT INTO accounts (name, sort) VALUES ($1,$2)', [names[i], i]);
  }
  const [{ n: curN }] = await client.query('SELECT COUNT(*)::int n FROM currencies');
  if (curN === 0) {
    // Only IQD by default. The owner adds USD (or any other currency) with "+ Add column".
    await client.query("INSERT INTO currencies (code, decimals, sort) VALUES ('IQD',0,0)");
  }
  // One-time cleanup for databases created when USD was a default column:
  // hide USD if nobody ever entered a USD number. Nothing is deleted, and "+ Add column" -> USD brings it back.
  const flag = await client.query("SELECT 1 FROM app_meta WHERE key = 'usd_not_default_v1'");
  if (flag.length === 0) {
    await client.query("UPDATE currencies SET active = 0 WHERE code = 'USD' AND NOT EXISTS (SELECT 1 FROM entries WHERE entries.currency_id = currencies.id)");
    await client.query("INSERT INTO app_meta (key, value) VALUES ('usd_not_default_v1', '1') ON CONFLICT DO NOTHING");
  }
}

async function query(text, params = []) {
  ready ||= init().catch((e) => { ready = null; throw e; });
  await ready;
  return client.query(text, params);
}

module.exports = { query };
