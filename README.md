# Harun Exchange

Daily sheet for an exchange shop, in Sorani Kurdish (right-to-left, phone-first): accounts as rows (Fast Pay, FIB, Qi Card, cash box...), currencies as columns (IQD, USD...), totals per currency, a Submit button that saves each submission as a record, Excel (.csv) export, owner and staff logins.

Runs free on **Vercel** (hosting) + **Supabase** (Postgres database).

## Deploy (free)

### 1. Database (Supabase)
1. Create a new Supabase project (or reuse the one from your other app; this app only creates its own tables: `users, sessions, accounts, currencies, entries, login_fails`).
2. In Supabase: **Project Settings -> Database -> Connection string**, choose **Transaction pooler** (port 6543) and copy the URI. Put your database password in place of `[YOUR-PASSWORD]`.

### 2. Hosting (Vercel)
1. Push this folder to a GitHub repository (private recommended).
2. In Vercel: **Add New -> Project**, import the repo. No build settings needed.
3. Add an environment variable **`DATABASE_URL`** = the connection string from step 1.
4. Deploy. Open the link and create the owner login on the first visit. The tables and the default accounts (Fast Pay, FIB Personal, FIB Corporate, Qi Card, Qasa) and currencies (IQD, USD) are created automatically.

Never commit the connection string to GitHub; keep it only in Vercel's environment variables.

## Run locally

    npm install
    node server.js

Open http://localhost:3000. Without `DATABASE_URL` it uses a local test database in `./data/pgdata` (not for production). Set `DATABASE_URL` to test against Supabase.

## Backups

Supabase's free plan does not include automatic restore. Export regularly (Supabase -> Table Editor -> Export, or `pg_dump`), at least weekly once the shop uses it for real.
