// Cloudflare Pages Function: handles every request under /api/*
// Needs a D1 binding named DB (Pages project -> Settings -> Bindings).

const STATUSES = ['available', 'in use', 'damaged', 'under maintenance'];
const ROLES = ['admin', 'staff', 'viewer'];
const SESSION_MS = 8 * 60 * 60 * 1000;
const MAX_FAILS = 5;
const LOCK_MS = 5 * 60 * 1000;
const ITER = 100000; // Cloudflare Workers caps PBKDF2 at 100000 iterations

const SCHEMA = {
  category: { pk: 'CategoryID', cols: ['CategoryName', 'Description'], req: ['CategoryName'] },
  supplier: { pk: 'SupplierID', cols: ['SupplierName', 'ContactPerson', 'Phone', 'Email', 'Address'], req: ['SupplierName'] },
  staff: { pk: 'StaffID', cols: ['FirstName', 'LastName', 'Email', 'Phone', 'Position'], req: ['FirstName', 'LastName'] },
  equipment: {
    pk: 'EquipmentID',
    cols: ['EquipmentName', 'Description', 'CategoryID', 'SupplierID', 'PurchaseDate', 'ExpiryDate', 'Quantity', 'EquipmentStatus'],
    req: ['EquipmentName', 'CategoryID', 'SupplierID', 'PurchaseDate', 'Quantity', 'EquipmentStatus'],
    int: ['CategoryID', 'SupplierID', 'Quantity'],
  },
  maintenance: {
    pk: 'MaintenanceID',
    cols: ['EquipmentID', 'StaffID', 'MaintenanceDate', 'MaintenanceType', 'Description', 'MaintenanceCost', 'Status'],
    req: ['EquipmentID', 'StaffID', 'MaintenanceDate', 'MaintenanceType', 'Status'],
    int: ['EquipmentID', 'StaffID'],
    num: ['MaintenanceCost'],
  },
};

const FKS = {
  equipment: [['CategoryID', 'category'], ['SupplierID', 'supplier']],
  maintenance: [['EquipmentID', 'equipment'], ['StaffID', 'staff']],
};

const LIST_SQL = {
  category: 'SELECT * FROM category ORDER BY CategoryID DESC',
  supplier: 'SELECT * FROM supplier ORDER BY SupplierID DESC',
  staff: 'SELECT * FROM staff ORDER BY StaffID DESC',
  equipment: `SELECT e.*, c.CategoryName, s.SupplierName FROM equipment e
              LEFT JOIN category c ON c.CategoryID = e.CategoryID
              LEFT JOIN supplier s ON s.SupplierID = e.SupplierID
              ORDER BY e.EquipmentID DESC`,
  maintenance: `SELECT m.*, e.EquipmentName, st.FirstName || ' ' || st.LastName AS StaffName FROM maintenance m
                LEFT JOIN equipment e ON e.EquipmentID = m.EquipmentID
                LEFT JOIN staff st ON st.StaffID = m.StaffID
                ORDER BY m.MaintenanceID DESC`,
};

/* ---------- helpers ---------- */

class HttpError extends Error { constructor(msg, status) { super(msg); this.status = status; } }
const fail = (msg, status) => new HttpError(msg, status);
const json = (data, status = 200, headers = {}) =>
  new Response(JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...headers } });

const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
const DUMMY_SALT = b64(new Uint8Array(16));
const blank = (v) => v === '' || v === undefined || v === null;

async function sha256hex(text) {
  return hex(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)));
}

async function hashPw(password, saltB64, iter = ITER) {
  const salt = saltB64 ? unb64(saltB64) : crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: iter }, key, 256);
  return { hash: b64(bits), salt: b64(salt), iter };
}

function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

function checkUsername(u) {
  if (typeof u !== 'string' || !/^[A-Za-z0-9_.-]{3,32}$/.test(u.trim()))
    throw fail('Username must be 3-32 characters: letters, numbers, dot, dash or underscore.', 400);
  return u.trim();
}

function checkPassword(p) {
  if (typeof p !== 'string' || p.length < 8 || p.length > 200) throw fail('Password must be at least 8 characters.', 400);
  return p;
}

const cookieHeader = (value, maxAgeS) => `sid=${value}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${maxAgeS}`;

async function createSession(env, userId) {
  const token = hex(crypto.getRandomValues(new Uint8Array(32)));
  const th = await sha256hex(token);
  await env.DB.batch([
    env.DB.prepare('DELETE FROM sessions WHERE expires < ?').bind(Date.now()),
    env.DB.prepare('INSERT INTO sessions (token_hash, user_id, expires) VALUES (?, ?, ?)').bind(th, userId, Date.now() + SESSION_MS),
  ]);
  return cookieHeader(token, SESSION_MS / 1000);
}

async function getUser(request, env) {
  const m = /(?:^|;\s*)sid=([a-f0-9]{64})/.exec(request.headers.get('Cookie') || '');
  if (!m) return null;
  const th = await sha256hex(m[1]);
  const row = await env.DB.prepare(
    'SELECT u.id, u.username, u.role, s.expires FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?'
  ).bind(th).first();
  if (!row || row.expires < Date.now()) return null;
  return { id: row.id, username: row.username, role: row.role, tokenHash: th };
}

async function normalize(env, table, body, partial) {
  const s = SCHEMA[table], out = {};
  const missing = s.req.filter((k) => (partial ? k in body && blank(body[k]) : blank(body[k])));
  if (missing.length) throw fail('Missing: ' + missing.join(', '), 400);
  for (const k of s.cols) {
    if (!(k in body)) continue;
    let v = blank(body[k]) ? null : body[k];
    if (v !== null && (s.int || []).includes(k)) { v = parseInt(v, 10); if (Number.isNaN(v)) throw fail('Invalid number in ' + k, 400); }
    if (v !== null && (s.num || []).includes(k)) { v = parseFloat(v); if (Number.isNaN(v)) throw fail('Invalid number in ' + k, 400); }
    if (v !== null && typeof v !== 'number') v = String(v).slice(0, 2000);
    out[k] = v;
  }
  if (table === 'equipment' && 'EquipmentStatus' in out && !STATUSES.includes(out.EquipmentStatus)) throw fail('Invalid equipment status', 400);
  if (table === 'equipment' && 'Quantity' in out && out.Quantity < 0) throw fail('Quantity cannot be negative', 400);
  for (const [col, parent] of FKS[table] || []) {
    if (col in out) {
      const hit = await env.DB.prepare(`SELECT 1 FROM ${parent} WHERE ${SCHEMA[parent].pk} = ?`).bind(out[col]).first();
      if (!hit) throw fail('Linked record does not exist: ' + col, 400);
    }
  }
  return out;
}

/* ---------- router ---------- */

async function handle(request, env) {
  if (!env.DB) throw fail('D1 binding "DB" is missing. Add it in Pages -> Settings -> Bindings.', 500);

  const url = new URL(request.url);
  const method = request.method.toUpperCase();
  const origin = request.headers.get('Origin');
  if (method !== 'GET' && origin && origin !== url.origin) throw fail('Bad origin.', 403);

  const [name, idRaw] = url.pathname.replace(/^\/api\/?/, '').split('/').filter(Boolean);
  let body = {};
  if (method === 'POST' || method === 'PUT') {
    try { body = await request.json(); } catch { body = {}; }
    if (!body || typeof body !== 'object' || Array.isArray(body)) body = {};
  }

  /* ----- public ----- */
  if (name === 'me') {
    const count = await env.DB.prepare('SELECT COUNT(*) AS n FROM users').first();
    const u = await getUser(request, env);
    return json({ setupNeeded: count.n === 0, user: u ? { username: u.username, role: u.role } : null });
  }

  if (name === 'setup' && method === 'POST') {
    const username = checkUsername(body.Username);
    const h = await hashPw(checkPassword(body.Password));
    const r = await env.DB.prepare(
      "INSERT INTO users (username, hash, salt, iter, role, created) SELECT ?, ?, ?, ?, 'admin', ? WHERE NOT EXISTS (SELECT 1 FROM users)"
    ).bind(username, h.hash, h.salt, h.iter, new Date().toISOString()).run();
    if (!r.meta.changes) throw fail('Setup already completed.', 403);
    return json({ ok: true }, 200, { 'Set-Cookie': await createSession(env, r.meta.last_row_id) });
  }

  if (name === 'login' && method === 'POST') {
    const uname = String(body.Username || '').trim().toLowerCase().slice(0, 64);
    const pw = String(body.Password || '').slice(0, 200);
    const att = await env.DB.prepare('SELECT fails, locked_until FROM login_attempts WHERE username = ?').bind(uname).first();
    if (att && att.locked_until > Date.now()) throw fail('Too many failed attempts. Try again in a few minutes.', 429);
    const u = await env.DB.prepare('SELECT * FROM users WHERE username = ?').bind(uname).first();
    const { hash } = await hashPw(pw, u ? u.salt : DUMMY_SALT, u ? u.iter : ITER);
    if (!u || !safeEqual(hash, u.hash)) {
      const expired = att && att.locked_until && att.locked_until < Date.now();
      let fails = (att && !expired ? att.fails : 0) + 1, until = null;
      if (fails >= MAX_FAILS) { until = Date.now() + LOCK_MS; fails = 0; }
      await env.DB.prepare(
        'INSERT INTO login_attempts (username, fails, locked_until) VALUES (?, ?, ?) ON CONFLICT(username) DO UPDATE SET fails = excluded.fails, locked_until = excluded.locked_until'
      ).bind(uname, fails, until).run();
      throw fail('Incorrect username or password.', 401);
    }
    await env.DB.prepare('DELETE FROM login_attempts WHERE username = ?').bind(uname).run();
    return json({ ok: true }, 200, { 'Set-Cookie': await createSession(env, u.id) });
  }

  /* ----- signed-in only ----- */
  const me = await getUser(request, env);
  if (!me) throw fail('Please sign in.', 401);

  if (name === 'logout') {
    await env.DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(me.tokenHash).run();
    return json({ ok: true }, 200, { 'Set-Cookie': cookieHeader('', 0) });
  }

  if (name === 'password' && method === 'POST') {
    const u = await env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(me.id).first();
    const cur = await hashPw(String(body.Current || '').slice(0, 200), u.salt, u.iter);
    if (!safeEqual(cur.hash, u.hash)) throw fail('Current password is incorrect.', 400);
    const h = await hashPw(checkPassword(body.New));
    await env.DB.batch([
      env.DB.prepare('UPDATE users SET hash = ?, salt = ?, iter = ? WHERE id = ?').bind(h.hash, h.salt, h.iter, me.id),
      env.DB.prepare('DELETE FROM sessions WHERE user_id = ? AND token_hash != ?').bind(me.id, me.tokenHash),
    ]);
    return json({ ok: true });
  }

  if (name === 'users') {
    if (me.role !== 'admin') throw fail('Admins only.', 403);
    const id = idRaw ? parseInt(idRaw, 10) : null;
    const adminCount = async () => (await env.DB.prepare("SELECT COUNT(*) AS n FROM users WHERE role = 'admin'").first()).n;

    if (method === 'GET') {
      const { results } = await env.DB.prepare(
        'SELECT id AS UserID, username AS Username, role AS Role, substr(created, 1, 10) AS CreatedAt FROM users ORDER BY id'
      ).all();
      return json(results);
    }
    if (method === 'POST') {
      const username = checkUsername(body.Username), role = body.Role || 'staff';
      if (!ROLES.includes(role)) throw fail('Invalid role.', 400);
      const h = await hashPw(checkPassword(body.Password));
      const dup = await env.DB.prepare('SELECT 1 FROM users WHERE username = ?').bind(username).first();
      if (dup) throw fail('That username is already taken.', 409);
      const r = await env.DB.prepare('INSERT INTO users (username, hash, salt, iter, role, created) VALUES (?, ?, ?, ?, ?, ?)')
        .bind(username, h.hash, h.salt, h.iter, role, new Date().toISOString()).run();
      return json({ id: r.meta.last_row_id });
    }
    const target = await env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(id).first();
    if (!target) throw fail('User not found.', 404);
    if (method === 'PUT') {
      if (body.Role !== undefined) {
        if (!ROLES.includes(body.Role)) throw fail('Invalid role.', 400);
        if (target.role === 'admin' && body.Role !== 'admin' && (await adminCount()) <= 1) throw fail('There must be at least one admin.', 409);
      }
      if (body.Role === undefined && !body.Password) throw fail('Nothing to update.', 400);
      const stmts = [];
      if (body.Password) {
        const h = await hashPw(checkPassword(body.Password));
        stmts.push(env.DB.prepare('UPDATE users SET hash = ?, salt = ?, iter = ? WHERE id = ?').bind(h.hash, h.salt, h.iter, id));
        if (id !== me.id) stmts.push(env.DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(id));
      }
      if (body.Role !== undefined) stmts.push(env.DB.prepare('UPDATE users SET role = ? WHERE id = ?').bind(body.Role, id));
      await env.DB.batch(stmts);
      return json({ ok: true });
    }
    if (method === 'DELETE') {
      if (target.id === me.id) throw fail('You cannot delete your own account.', 409);
      if (target.role === 'admin' && (await adminCount()) <= 1) throw fail('There must be at least one admin.', 409);
      await env.DB.batch([
        env.DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(id),
        env.DB.prepare('DELETE FROM users WHERE id = ?').bind(id),
      ]);
      return json({ ok: true });
    }
    throw fail('Method not allowed', 405);
  }

  if (name === 'summary') {
    const { results } = await env.DB.prepare(
      'SELECT EquipmentStatus AS status, COALESCE(SUM(Quantity), 0) AS units, COUNT(*) AS records FROM equipment GROUP BY EquipmentStatus'
    ).all();
    return json(STATUSES.map((st) => results.find((r) => r.status === st) || { status: st, units: 0, records: 0 }));
  }

  /* ----- equipment tables ----- */
  const s = SCHEMA[name];
  if (!s) throw fail('Unknown resource', 404);
  const id = idRaw ? parseInt(idRaw, 10) : null;

  if (method === 'GET') {
    const { results } = await env.DB.prepare(LIST_SQL[name]).all();
    return json(results);
  }
  if (method === 'DELETE' && me.role !== 'admin') throw fail('Only admins can delete records.', 403);
  if ((method === 'POST' || method === 'PUT') && me.role === 'viewer') throw fail('Your account is read-only.', 403);

  if (method === 'POST') {
    const rec = await normalize(env, name, body, false);
    const keys = Object.keys(rec);
    const r = await env.DB.prepare(`INSERT INTO ${name} (${keys.join(', ')}) VALUES (${keys.map(() => '?').join(', ')})`)
      .bind(...keys.map((k) => rec[k])).run();
    return json({ id: r.meta.last_row_id });
  }

  if (method === 'PUT') {
    const exists = await env.DB.prepare(`SELECT 1 FROM ${name} WHERE ${s.pk} = ?`).bind(id).first();
    if (!exists) throw fail('Record not found', 404);
    const rec = await normalize(env, name, body, true);
    const keys = Object.keys(rec);
    if (keys.length)
      await env.DB.prepare(`UPDATE ${name} SET ${keys.map((k) => `${k} = ?`).join(', ')} WHERE ${s.pk} = ?`)
        .bind(...keys.map((k) => rec[k]), id).run();
    return json({ ok: true });
  }

  if (method === 'DELETE') {
    for (const [child, links] of Object.entries(FKS))
      for (const [col, parent] of links)
        if (parent === name) {
          const used = await env.DB.prepare(`SELECT 1 FROM ${child} WHERE ${col} = ?`).bind(id).first();
          if (used) throw fail('This record is linked to other records. Remove those first.', 409);
        }
    await env.DB.prepare(`DELETE FROM ${name} WHERE ${s.pk} = ?`).bind(id).run();
    return json({ ok: true });
  }

  throw fail('Method not allowed', 405);
}

export async function onRequest({ request, env }) {
  try {
    return await handle(request, env);
  } catch (e) {
    if (e instanceof HttpError) return json({ error: e.message }, e.status);
    console.error(e);
    return json({ error: 'Server error.' }, 500);
  }
}