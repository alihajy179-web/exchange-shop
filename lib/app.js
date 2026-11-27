// API handler shared by Vercel (api/[...path].js) and local dev (server.js).
const crypto = require('node:crypto');
const { query } = require('./db');

const now = () => new Date().toISOString();
// Messages shown to the user are Sorani Kurdish; the English keys stay stable inside the code.
const ERR = {
  'Already set up': 'پێشتر ڕێکخراوە',
  'Name and a password of 6+ characters required': 'ناو و وشەی نهێنیی لانیکەم 6 پیت پێویستە',
  'Too many attempts, try again later': 'هەوڵی زۆر درا، دواتر دووبارە هەوڵبدەرەوە',
  'Wrong name or password': 'ناو یان وشەی نهێنی هەڵەیە',
  'Not signed in': 'نەچوویتە ژوورەوە',
  'Bad day': 'بەرواری هەڵە',
  'Bad date': 'بەرواری هەڵە',
  'Nothing to submit': 'هیچ شتێک نییە بۆ ناردن',
  'Too many cells': 'ژمارەی خانەکان زۆرە',
  'Unknown account or currency': 'هەژمار یان دراوی نەناسراو',
  'Bad amount': 'بڕی هەڵە',
  'Record not found': 'تۆمار نەدۆزرایەوە',
  'Owner only': 'تەنیا بۆ خاوەن',
  'Name required': 'ناو پێویستە',
  'Currency code like EUR': 'کۆدی دراو بنووسە، وەک EUR',
  'That name already exists': 'ئەم ناوە پێشتر هەیە',
  "You can't disable yourself": 'ناتوانیت خۆت ناچالاک بکەیت',
  'Not found': 'نەدۆزرایەوە',
  'Server error': 'هەڵەی سێرڤەر',
};
const json = (res, code, body, headers = {}) => {
  if (body && body.error && ERR[body.error]) body = { ...body, error: ERR[body.error] };
  res.writeHead(code, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...headers });
  res.end(JSON.stringify(body));
};
const readBody = async (req) => {
  if (req.body !== undefined && req.body !== null) {
    if (typeof req.body === 'string') return req.body ? JSON.parse(req.body) : {};
    if (Buffer.isBuffer(req.body)) return req.body.length ? JSON.parse(req.body.toString()) : {};
    return req.body;
  }
  let data = '';
  for await (const c of req) { data += c; if (data.length > 1e6) throw new Error('too large'); }
  return data ? JSON.parse(data) : {};
};
const hashPass = (pw) => {
  const salt = crypto.randomBytes(16).toString('hex');
  return salt + ':' + crypto.scryptSync(pw, salt, 64).toString('hex');
};
const checkPass = (pw, stored) => {
  const [salt, hash] = stored.split(':');
  const test = crypto.scryptSync(pw, salt, 64);
  const real = Buffer.from(hash, 'hex');
  return real.length === test.length && crypto.timingSafeEqual(real, test);
};
const parseCookies = (req) => Object.fromEntries((req.headers.cookie || '').split(';').map((s) => s.trim().split('=')).filter((p) => p[0]).map(([k, ...v]) => [k, v.join('=')]));
const clientIp = (req) => (req.headers['x-forwarded-for'] || req.socket?.remoteAddress || 'unknown').split(',')[0].trim();
const validDay = (d) => /^\d{4}-\d{2}-\d{2}$/.test(d || '') && !isNaN(Date.parse(d));
const cookie = (req, token, maxAge) => {
  const secure = req.headers['x-forwarded-proto'] === 'https' ? '; Secure' : '';
  return `sid=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${maxAge}${secure}`;
};
const one = async (text, params) => (await query(text, params))[0];

async function currentUser(req) {
  const t = parseCookies(req).sid;
  if (!t) return null;
  return (await one('SELECT u.id, u.name, u.role FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token = $1 AND u.active = 1', [t])) || null;
}
const userCount = async () => (await one('SELECT COUNT(*)::int c FROM users')).c;

async function newSession(userId) {
  const token = crypto.randomBytes(32).toString('hex');
  await query('INSERT INTO sessions (token, user_id, created_at) VALUES ($1,$2,$3)', [token, userId, now()]);
  return token;
}

async function state(day) {
  const accounts = await query('SELECT id, name FROM accounts WHERE active = 1 ORDER BY sort, id');
  const currencies = await query('SELECT id, code, decimals FROM currencies WHERE active = 1 ORDER BY sort, id');
  const rows = await query('SELECT account_id a, currency_id c, SUM(amount)::float8 s FROM entries WHERE day = $1 AND voided = 0 GROUP BY account_id, currency_id', [day]);
  const values = {};
  for (const r of rows) (values[r.a] ||= {})[r.c] = r.s;
  return { day, accounts, currencies, values };
}

function totalsOf(snap) {
  return snap.currencies.map((c) => ({
    code: c.code, decimals: c.decimals,
    amount: snap.accounts.reduce((s, a) => s + ((snap.values[a.id] || {})[c.id] || 0), 0),
  }));
}

async function api(req, res) {
  const url = new URL(req.url, 'http://x');
  const route = `${req.method} ${url.pathname}`;

  if (route === 'GET /api/me') {
    return json(res, 200, { user: await currentUser(req), needsSetup: (await userCount()) === 0 });
  }
  if (route === 'POST /api/setup') {
    if ((await userCount()) > 0) return json(res, 403, { error: 'Already set up' });
    const b = await readBody(req);
    if (!b.name || !b.password || b.password.length < 6) return json(res, 400, { error: 'Name and a password of 6+ characters required' });
    const u = await one('INSERT INTO users (name, pass_hash, role) VALUES ($1,$2,$3) RETURNING id', [String(b.name).trim(), hashPass(String(b.password)), 'owner']);
    return json(res, 200, { ok: true }, { 'Set-Cookie': cookie(req, await newSession(u.id), 2592000) });
  }
  if (route === 'POST /api/login') {
    const ip = clientIp(req);
    await query('DELETE FROM login_fails WHERE at < $1', [Date.now() - 600000]);
    if ((await one('SELECT COUNT(*)::int c FROM login_fails WHERE ip = $1', [ip])).c >= 10) return json(res, 429, { error: 'Too many attempts, try again later' });
    const b = await readBody(req);
    const u = await one('SELECT * FROM users WHERE name = $1 AND active = 1', [String(b.name || '').trim()]);
    if (!u || !checkPass(String(b.password || ''), u.pass_hash)) {
      await query('INSERT INTO login_fails (ip, at) VALUES ($1,$2)', [ip, Date.now()]);
      return json(res, 401, { error: 'Wrong name or password' });
    }
    return json(res, 200, { ok: true }, { 'Set-Cookie': cookie(req, await newSession(u.id), 2592000) });
  }

  const user = await currentUser(req);
  if (!user) return json(res, 401, { error: 'Not signed in' });
  const owner = user.role === 'owner';

  if (route === 'POST /api/logout') {
    await query('DELETE FROM sessions WHERE token = $1', [parseCookies(req).sid]);
    return json(res, 200, { ok: true }, { 'Set-Cookie': cookie(req, '', 0) });
  }
  if (route === 'GET /api/state') {
    const day = url.searchParams.get('day');
    if (!validDay(day)) return json(res, 400, { error: 'Bad day' });
    return json(res, 200, await state(day));
  }
  if (route === 'POST /api/submit') {
    // Staff press Submit: save every changed cell (as the difference, in the ledger),
    // then keep a record = frozen copy of the whole day's sheet.
    const b = await readBody(req);
    if (!validDay(b.day)) return json(res, 400, { error: 'Bad day' });
    const cells = Array.isArray(b.cells) ? b.cells : [];
    if (cells.length === 0) return json(res, 400, { error: 'Nothing to submit' });
    if (cells.length > 500) return json(res, 400, { error: 'Too many cells' });
    const accIds = new Set((await query('SELECT id FROM accounts WHERE active = 1')).map((r) => r.id));
    const curIds = new Set((await query('SELECT id FROM currencies WHERE active = 1')).map((r) => r.id));
    const parsed = [];
    for (const c of cells) {
      const a = Number(c.account_id), cu = Number(c.currency_id), target = Number(c.amount_minor);
      if (!accIds.has(a) || !curIds.has(cu)) return json(res, 400, { error: 'Unknown account or currency' });
      if (!Number.isSafeInteger(target)) return json(res, 400, { error: 'Bad amount' });
      parsed.push([a, cu, target]);
    }
    const note = b.note ? String(b.note).slice(0, 200) : null;
    // Create the record first, so every entry can remember which record made it.
    const sub = await one('INSERT INTO submissions (day, user_id, created_at, note, snapshot) VALUES ($1,$2,$3,$4,$5) RETURNING id',
      [b.day, user.id, now(), note, '{"accounts":[],"currencies":[],"values":{}}']);
    for (const [a, cu, target] of parsed) {
      await query(`INSERT INTO entries (day, account_id, currency_id, amount, note, user_id, created_at, submission_id)
        SELECT $1, $2, $3, $4::bigint - cur.s, $5, $6, $7, $8::int
        FROM (SELECT COALESCE(SUM(amount),0)::bigint s FROM entries WHERE day = $1 AND account_id = $2 AND currency_id = $3 AND voided = 0) cur
        WHERE $4::bigint - cur.s <> 0`, [b.day, a, cu, target, note, user.id, now(), sub.id]);
    }
    const st = await state(b.day);
    await query('UPDATE submissions SET snapshot = $1 WHERE id = $2',
      [JSON.stringify({ accounts: st.accounts, currencies: st.currencies, values: st.values }), sub.id]);
    return json(res, 200, { ok: true, id: sub.id, ...st });
  }
  if (route === 'GET /api/submissions') {
    const from = url.searchParams.get('from') || '', to = url.searchParams.get('to') || '';
    if ((from && !validDay(from)) || (to && !validDay(to))) return json(res, 400, { error: 'Bad date' });
    const rows = await query(`SELECT s.id, s.day, s.created_at, s.note, s.edited_at, s.snapshot, u.name "user"
      FROM submissions s JOIN users u ON u.id = s.user_id
      WHERE s.deleted_at IS NULL AND ($1::text = '' OR s.day >= $1) AND ($2::text = '' OR s.day <= $2)
      ORDER BY s.day DESC, s.id DESC LIMIT 300`, [from, to]);
    return json(res, 200, { rows: rows.map(({ snapshot, ...r }) => ({ ...r, totals: totalsOf(JSON.parse(snapshot)) })) });
  }
  let sm;
  if ((sm = route.match(/^GET \/api\/submissions\/(\d+)$/))) {
    const r = await one(`SELECT s.id, s.day, s.created_at, s.note, s.edited_at, s.snapshot, u.name "user", eu.name edited_by_name
      FROM submissions s JOIN users u ON u.id = s.user_id LEFT JOIN users eu ON eu.id = s.edited_by
      WHERE s.id = $1 AND s.deleted_at IS NULL`, [Number(sm[1])]);
    if (!r) return json(res, 404, { error: 'Record not found' });
    const { snapshot, ...rest } = r;
    return json(res, 200, { ...rest, snapshot: JSON.parse(snapshot) });
  }
  if (route === 'GET /api/export') {
    if (!owner) return json(res, 403, { error: 'Owner only' });
    const from = url.searchParams.get('from') || '', to = url.searchParams.get('to') || '';
    if ((from && !validDay(from)) || (to && !validDay(to))) return json(res, 400, { error: 'Bad date' });
    const rows = await query(`SELECT s.id, s.day, s.created_at, s.note, s.snapshot, u.name "user"
      FROM submissions s JOIN users u ON u.id = s.user_id
      WHERE s.deleted_at IS NULL AND ($1::text = '' OR s.day >= $1) AND ($2::text = '' OR s.day <= $2)
      ORDER BY s.day ASC, s.id ASC`, [from, to]);
    const recs = rows.map((r) => ({ ...r, snap: JSON.parse(r.snapshot) }));
    const codes = [];
    for (const r of recs) for (const c of r.snap.currencies) if (!codes.includes(c.code)) codes.push(c.code);
    const q = (v) => { const s = String(v ?? ''); return /[",\r\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s; };
    const num = (minor, dec) => (minor / 10 ** dec).toFixed(dec);
    const lines = [['تۆمار', 'بەروار', 'کاتی ناردن (UTC)', 'نێردراوە لەلایەن', 'هەژمار', ...codes, 'تێبینی'].map(q).join(',')];
    for (const r of recs) {
      const cell = (a, code) => { const c = r.snap.currencies.find((x) => x.code === code); return c ? num((r.snap.values[a.id] || {})[c.id] || 0, c.decimals) : ''; };
      for (const a of r.snap.accounts) lines.push([r.id, r.day, r.created_at, r.user, a.name, ...codes.map((code) => cell(a, code)), r.note || ''].map(q).join(','));
      const tot = totalsOf(r.snap);
      lines.push([r.id, r.day, r.created_at, r.user, 'کۆی گشتی', ...codes.map((code) => { const t = tot.find((x) => x.code === code); return t ? num(t.amount, t.decimals) : ''; }), ''].map(q).join(','));
    }
    res.writeHead(200, { 'Content-Type': 'text/csv; charset=utf-8', 'Content-Disposition': `attachment; filename="exchange-records${from ? '_from-' + from : ''}${to ? '_to-' + to : ''}.csv"`, 'Cache-Control': 'no-store' });
    return res.end('﻿' + lines.join('\r\n'));
  }
  if (route === 'GET /api/history') {
    const day = url.searchParams.get('day');
    if (!validDay(day)) return json(res, 400, { error: 'Bad day' });
    const rows = await query(`SELECT e.id, e.amount::float8 amount, e.note, e.created_at, e.voided, a.name account, c.code currency, c.decimals, u.name "user"
      FROM entries e JOIN accounts a ON a.id=e.account_id JOIN currencies c ON c.id=e.currency_id JOIN users u ON u.id=e.user_id
      WHERE e.day = $1 ORDER BY e.id DESC`, [day]);
    return json(res, 200, { rows });
  }
  if (route === 'POST /api/accounts') {
    const b = await readBody(req);
    const name = String(b.name || '').trim();
    if (!name) return json(res, 400, { error: 'Name required' });
    await query('INSERT INTO accounts (name, sort) VALUES ($1, (SELECT COALESCE(MAX(sort),-1)+1 FROM accounts))', [name.slice(0, 60)]);
    return json(res, 200, { ok: true });
  }
  if (route === 'POST /api/currencies') {
    const b = await readBody(req);
    const code = String(b.code || '').trim().toUpperCase();
    if (!/^[A-Z]{2,5}$/.test(code)) return json(res, 400, { error: 'Currency code like EUR' });
    const dec = Math.min(4, Math.max(0, parseInt(b.decimals ?? 2, 10) || 0));
    await query(`INSERT INTO currencies (code, decimals, sort) VALUES ($1,$2,(SELECT COALESCE(MAX(sort),-1)+1 FROM currencies))
      ON CONFLICT (code) DO UPDATE SET active = 1`, [code, dec]);
    return json(res, 200, { ok: true });
  }

  // ----- owner only -----
  const ownerRoute = /^(POST \/api\/entries\/\d+\/void|DELETE \/api\/(accounts|currencies|users|submissions)\/\d+|PUT \/api\/submissions\/\d+|PATCH \/api\/accounts\/\d+|GET \/api\/users|POST \/api\/users)$/.test(route);
  if (ownerRoute && !owner) return json(res, 403, { error: 'Owner only' });

  let m;
  if ((m = route.match(/^POST \/api\/entries\/(\d+)\/void$/))) {
    await query('UPDATE entries SET voided = 1 WHERE id = $1', [Number(m[1])]);
    return json(res, 200, { ok: true });
  }
  if ((m = route.match(/^DELETE \/api\/accounts\/(\d+)$/))) {
    await query('UPDATE accounts SET active = 0 WHERE id = $1', [Number(m[1])]);
    return json(res, 200, { ok: true });
  }
  if ((m = route.match(/^PUT \/api\/submissions\/(\d+)$/))) {
    // Owner corrects a saved record: the record's numbers change, and the day's ledger gets matching adjustments.
    const b = await readBody(req);
    const sub = await one('SELECT id, day, snapshot FROM submissions WHERE id = $1 AND deleted_at IS NULL', [Number(m[1])]);
    if (!sub) return json(res, 404, { error: 'Record not found' });
    const snap = JSON.parse(sub.snapshot);
    const cells = Array.isArray(b.cells) ? b.cells : [];
    if (cells.length === 0 || cells.length > 500) return json(res, 400, { error: 'Nothing to submit' });
    const accIds = new Set(snap.accounts.map((a) => a.id)), curIds = new Set(snap.currencies.map((c) => c.id));
    const changes = [];
    for (const c of cells) {
      const a = Number(c.account_id), cu = Number(c.currency_id), target = Number(c.amount_minor);
      if (!accIds.has(a) || !curIds.has(cu)) return json(res, 400, { error: 'Unknown account or currency' });
      if (!Number.isSafeInteger(target)) return json(res, 400, { error: 'Bad amount' });
      const old = ((snap.values[a] || {})[cu]) || 0;
      if (target !== old) changes.push([a, cu, target - old, target]);
    }
    if (changes.length === 0) return json(res, 400, { error: 'Nothing to submit' });
    for (const [a, cu, delta, target] of changes) {
      await query(`INSERT INTO entries (day, account_id, currency_id, amount, note, user_id, created_at, submission_id)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`, [sub.day, a, cu, delta, `دەستکاریکردنی تۆماری #${sub.id}`, user.id, now(), sub.id]);
      (snap.values[a] ||= {})[cu] = target;
    }
    await query('UPDATE submissions SET snapshot = $1, edited_at = $2, edited_by = $3 WHERE id = $4', [JSON.stringify(snap), now(), user.id, sub.id]);
    return json(res, 200, { ok: true, changed: changes.length });
  }
  if ((m = route.match(/^DELETE \/api\/submissions\/(\d+)$/))) {
    // Owner deletes a record: it disappears from the list and every change it made is cancelled (voided, not erased).
    const sub = await one('SELECT id FROM submissions WHERE id = $1 AND deleted_at IS NULL', [Number(m[1])]);
    if (!sub) return json(res, 404, { error: 'Record not found' });
    const voided = await query('UPDATE entries SET voided = 1 WHERE submission_id = $1 AND voided = 0 RETURNING id', [sub.id]);
    await query('UPDATE submissions SET deleted_at = $1, deleted_by = $2 WHERE id = $3', [now(), user.id, sub.id]);
    return json(res, 200, { ok: true, voided: voided.length });
  }
  if ((m = route.match(/^PATCH \/api\/accounts\/(\d+)$/))) {
    const b = await readBody(req);
    const name = String(b.name || '').trim();
    if (!name) return json(res, 400, { error: 'Name required' });
    await query('UPDATE accounts SET name = $1 WHERE id = $2', [name.slice(0, 60), Number(m[1])]);
    return json(res, 200, { ok: true });
  }
  if ((m = route.match(/^DELETE \/api\/currencies\/(\d+)$/))) {
    await query('UPDATE currencies SET active = 0 WHERE id = $1', [Number(m[1])]);
    return json(res, 200, { ok: true });
  }
  if (route === 'GET /api/users') {
    return json(res, 200, { users: await query('SELECT id, name, role, active FROM users ORDER BY id') });
  }
  if (route === 'POST /api/users') {
    const b = await readBody(req);
    if (!b.name || !b.password || String(b.password).length < 6) return json(res, 400, { error: 'Name and a password of 6+ characters required' });
    try { await query('INSERT INTO users (name, pass_hash, role) VALUES ($1,$2,$3)', [String(b.name).trim(), hashPass(String(b.password)), 'staff']); }
    catch { return json(res, 400, { error: 'That name already exists' }); }
    return json(res, 200, { ok: true });
  }
  if ((m = route.match(/^DELETE \/api\/users\/(\d+)$/))) {
    if (Number(m[1]) === user.id) return json(res, 400, { error: "You can't disable yourself" });
    await query('UPDATE users SET active = 0 WHERE id = $1', [Number(m[1])]);
    await query('DELETE FROM sessions WHERE user_id = $1', [Number(m[1])]);
    return json(res, 200, { ok: true });
  }
  return json(res, 404, { error: 'Not found' });
}

module.exports = async function handler(req, res) {
  try { await api(req, res); }
  catch (e) {
    console.error(e);
    // Only the short error code is exposed (e.g. 28P01 = wrong DB password, ENOTFOUND = wrong host); full details stay in server logs.
    if (!res.headersSent) json(res, 500, { error: 'Server error', code: String(e.code || e.name || '').slice(0, 40) }); else res.end();
  }
};
