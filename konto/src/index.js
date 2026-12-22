// Speicher für das Glotzo-Konto (Cloudflare Worker mit D1-Datenbank).
// Er kennt nur Kontonamen und verschlüsselte Daten, nie Passwörter oder IPTV-Zugänge.
import SEITE from './seite.html';
import SCHLUESSEL from './schluessel.txt';

const MINUTE = 60, TAG = 86400, MAX_DOK = 1_400_000, MAX_DOKS = 60;
const jetzt = () => Math.floor(Date.now() / 1000);

const KOPF = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
  'Access-Control-Allow-Headers': 'Authorization, Content-Type',
  'Access-Control-Max-Age': '86400',
  'Cache-Control': 'no-store',
};
const json = (o, status = 200) => new Response(JSON.stringify(o), { status, headers: { ...KOPF, 'Content-Type': 'application/json' } });

class Fehler extends Error {
  constructor(status, text) { super(text); this.status = status; }
}

let bereit;
function tabellen(db) {
  return bereit ??= db.batch([
    `CREATE TABLE IF NOT EXISTS konto (id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, salz TEXT NOT NULL, auth TEXT NOT NULL, wrap TEXT NOT NULL,
      rauth TEXT NOT NULL, rwrap TEXT NOT NULL, fehl INTEGER NOT NULL DEFAULT 0, bis INTEGER NOT NULL DEFAULT 0, seit INTEGER NOT NULL)`,
    `CREATE TABLE IF NOT EXISTS geraet (token TEXT PRIMARY KEY, konto INTEGER NOT NULL, name TEXT NOT NULL, zuletzt INTEGER NOT NULL)`,
    `CREATE INDEX IF NOT EXISTS geraet_konto ON geraet (konto)`,
    `CREATE TABLE IF NOT EXISTS dok (konto INTEGER NOT NULL, k TEXT NOT NULL, rev INTEGER NOT NULL, daten TEXT NOT NULL, PRIMARY KEY (konto, k))`,
    `CREATE TABLE IF NOT EXISTS paar (id TEXT PRIMARY KEY, daten TEXT, bis INTEGER NOT NULL)`,
    `CREATE TABLE IF NOT EXISTS bremse (k TEXT PRIMARY KEY, n INTEGER NOT NULL, bis INTEGER NOT NULL)`,
  ].map((s) => db.prepare(s))).catch((e) => { bereit = undefined; throw e; });
}

const b64 = (u) => btoa(String.fromCharCode(...u));
const hash = async (s) => b64(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s))));
const neuesToken = () => b64(crypto.getRandomValues(new Uint8Array(32))).replace(/[+/=]/g, (c) => ({ '+': '-', '/': '_', '=': '' })[c]);
function gleich(a, b) {
  let d = a.length ^ b.length;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i % b.length);
  return d === 0;
}

function text(o, k, max, muster) {
  const v = o?.[k];
  if (typeof v !== 'string' || !v || v.length > max || muster && !muster.test(v)) throw new Fehler(400, 'Ungültige Anfrage');
  return v;
}
const B64 = /^[A-Za-z0-9+/]+=*$/;
function kontoname(o) {
  const n = typeof o?.name === 'string' ? o.name.trim().toLowerCase() : '';
  if (!/^[a-z0-9äöüß._@-]{3,40}$/.test(n)) throw new Fehler(400, 'Der Name braucht 3 bis 40 Zeichen: Buchstaben, Zahlen, Punkt, Strich oder @');
  return n;
}

// Zählt Versuche je Absender und bremst, bevor jemand massenhaft Anfragen schickt
async function bremse(db, req, art, max, dauer) {
  const k = await hash(art + '|' + (req.headers.get('CF-Connecting-IP') ?? '')), t = jetzt();
  const r = await db.prepare(`INSERT INTO bremse (k, n, bis) VALUES (?1, 1, ?2)
    ON CONFLICT (k) DO UPDATE SET n = CASE WHEN bis < ?3 THEN 1 ELSE n + 1 END, bis = CASE WHEN bis < ?3 THEN ?2 ELSE bis END RETURNING n`).bind(k, t + dauer, t).first();
  if (r.n > max) throw new Fehler(429, 'Zu viele Versuche. Bitte warte etwas.');
}

async function token(db, konto, geraet) {
  const t = neuesToken();
  await db.prepare('INSERT INTO geraet (token, konto, name, zuletzt) VALUES (?, ?, ?, ?)').bind(await hash(t), konto, geraet.slice(0, 40), jetzt()).run();
  return t;
}

async function pruefe(db, o, spalte) {
  const name = kontoname(o), auth = text(o, 'auth', 100, B64);
  const k = await db.prepare('SELECT * FROM konto WHERE name = ?').bind(name).first();
  if (k && k.bis > jetzt()) throw new Fehler(429, 'Zu viele falsche Versuche. Probiere es in 15 Minuten nochmal.');
  if (!k || !gleich(await hash(k.salz + auth), k[spalte])) {
    if (k) {
      const n = k.fehl + 1;
      await db.prepare('UPDATE konto SET fehl = ?, bis = ? WHERE id = ?').bind(n >= 10 ? 0 : n, n >= 10 ? jetzt() + 15 * MINUTE : 0, k.id).run();
    }
    throw new Fehler(401, spalte === 'auth' ? 'Name oder Passwort ist falsch.' : 'Name oder Rettungscode ist falsch.');
  }
  if (k.fehl) await db.prepare('UPDATE konto SET fehl = 0 WHERE id = ?').bind(k.id).run();
  return k;
}

async function wer(db, req) {
  const t = (req.headers.get('Authorization') ?? '').replace(/^Bearer /, '');
  const h = t && await hash(t);
  const g = h && await db.prepare('SELECT konto, zuletzt FROM geraet WHERE token = ?').bind(h).first();
  if (!g) throw new Fehler(401, 'Dieses Gerät ist abgemeldet. Bitte melde dich neu an.');
  if (jetzt() - g.zuletzt > TAG) await db.prepare('UPDATE geraet SET zuletzt = ? WHERE token = ?').bind(jetzt(), h).run();
  return { konto: g.konto, token: h };
}

async function bearbeite(req, env) {
  const db = env.DB, u = new URL(req.url), [, teil, id] = u.pathname.split('/'), weg = `${req.method} ${teil}`;
  if (weg === 'GET ' || weg === 'GET v') {
    return new Response(SEITE.replace('/*SCHLUESSEL*/', () => SCHLUESSEL), { headers: {
      'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'no-referrer',
      'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'",
    } });
  }
  await tabellen(db);
  const len = Number(req.headers.get('Content-Length') ?? 0);
  if (len > MAX_DOK + 1000) throw new Fehler(413, 'Zu viele Daten');
  const o = ['POST', 'PUT'].includes(req.method) ? await req.json().catch(() => { throw new Fehler(400, 'Ungültige Anfrage'); }) : null;

  switch (weg) {
    case 'POST neu': {
      const name = kontoname(o), salz = neuesToken();
      const auth = text(o, 'auth', 100, B64), wrap = text(o, 'wrap', 200, B64), rauth = text(o, 'rauth', 100, B64), rwrap = text(o, 'rwrap', 200, B64);
      await bremse(db, req, 'neu', 10, TAG);
      const r = await db.prepare('INSERT INTO konto (name, salz, auth, wrap, rauth, rwrap, seit) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT (name) DO NOTHING RETURNING id')
        .bind(name, salz, await hash(salz + auth), wrap, await hash(salz + rauth), rwrap, jetzt()).first();
      if (!r) throw new Fehler(409, 'Diesen Namen gibt es schon. Bitte nimm einen anderen.');
      return json({ token: await token(db, r.id, text(o, 'geraet', 100)) });
    }
    case 'POST an': {
      await bremse(db, req, 'an', 60, 15 * MINUTE);
      const k = await pruefe(db, o, 'auth');
      return json({ token: await token(db, k.id, text(o, 'geraet', 100)), wrap: k.wrap });
    }
    case 'POST rettung': {
      await bremse(db, req, 'an', 60, 15 * MINUTE);
      const k = await pruefe(db, o, 'rauth');
      return json({ token: await token(db, k.id, text(o, 'geraet', 100)), wrap: k.rwrap });
    }
    case 'POST paar': {
      if (id) {
        // Das Handy legt die verschlüsselte Anmeldung ab, der Fernseher holt sie genau einmal ab
        const r = await db.prepare('UPDATE paar SET daten = ? WHERE id = ? AND bis > ? AND daten IS NULL RETURNING id').bind(text(o, 'daten', 2000, B64), id, jetzt()).first();
        if (!r) throw new Fehler(404, 'Der QR-Code ist abgelaufen. Bitte lass dir auf dem Fernseher einen neuen zeigen.');
        return json({});
      }
      await bremse(db, req, 'paar', 60, 60 * MINUTE);
      await db.batch([
        db.prepare('DELETE FROM paar WHERE bis < ?').bind(jetzt()),
        db.prepare('INSERT INTO paar (id, bis) VALUES (?, ?)').bind(text(o, 'id', 16, /^[A-Za-z0-9]{16}$/), jetzt() + 10 * MINUTE),
      ]);
      return json({});
    }
    case 'GET paar': {
      const p = await db.prepare('SELECT daten FROM paar WHERE id = ? AND bis > ?').bind(id ?? '', jetzt()).first();
      if (!p) throw new Fehler(404, 'Der QR-Code ist abgelaufen.');
      if (p.daten) await db.prepare('DELETE FROM paar WHERE id = ?').bind(id).run();
      return json({ daten: p.daten });
    }
  }
  const ich = await wer(db, req);
  switch (weg) {
    case 'POST passwort': {
      const k = await db.prepare('SELECT salz FROM konto WHERE id = ?').bind(ich.konto).first();
      await db.batch([
        db.prepare('UPDATE konto SET auth = ?, wrap = ? WHERE id = ?').bind(await hash(k.salz + text(o, 'auth', 100, B64)), text(o, 'wrap', 200, B64), ich.konto),
        // Alle anderen Geräte müssen sich danach neu anmelden
        db.prepare('DELETE FROM geraet WHERE konto = ? AND token <> ?').bind(ich.konto, ich.token),
      ]);
      return json({});
    }
    case 'GET stand': {
      const r = await db.prepare('SELECT k, rev FROM dok WHERE konto = ?').bind(ich.konto).all();
      return json({ doks: Object.fromEntries(r.results.map((d) => [d.k, d.rev])) });
    }
    case 'GET dok': {
      const d = await db.prepare('SELECT rev, daten FROM dok WHERE konto = ? AND k = ?').bind(ich.konto, id ?? '').first();
      return json(d ?? { rev: 0, daten: null });
    }
    case 'PUT dok': {
      const daten = text(o, 'daten', MAX_DOK, B64);
      if (!/^[a-z0-9]{1,40}$/.test(id ?? '') || !Number.isInteger(o.rev) || o.rev < 0) throw new Fehler(400, 'Ungültige Anfrage');
      // rev ist der Stand, auf dem die Änderung beruht. Passt er nicht mehr, war ein anderes Gerät schneller.
      const r = o.rev === 0
        ? await db.prepare('INSERT INTO dok (konto, k, rev, daten) SELECT ?1, ?2, 1, ?3 WHERE (SELECT COUNT(*) FROM dok WHERE konto = ?1) < ?4 ON CONFLICT DO NOTHING RETURNING rev')
          .bind(ich.konto, id, daten, MAX_DOKS).first()
        : await db.prepare('UPDATE dok SET rev = rev + 1, daten = ? WHERE konto = ? AND k = ? AND rev = ? RETURNING rev').bind(daten, ich.konto, id, o.rev).first();
      return r ? json({ rev: r.rev }) : json({ fehler: 'Ein anderes Gerät war schneller.' }, 409);
    }
    case 'DELETE dok':
      await db.prepare('DELETE FROM dok WHERE konto = ? AND k = ?').bind(ich.konto, id ?? '').run();
      return json({});
    case 'GET geraete': {
      const r = await db.prepare('SELECT name, zuletzt, token = ? AS ich FROM geraet WHERE konto = ? ORDER BY zuletzt DESC').bind(ich.token, ich.konto).all();
      return json({ geraete: r.results });
    }
    case 'DELETE geraet':
      await db.prepare('DELETE FROM geraet WHERE token = ?').bind(ich.token).run();
      return json({});
    case 'DELETE konto':
      await db.batch(['geraet', 'dok'].map((t) => db.prepare(`DELETE FROM ${t} WHERE konto = ?`).bind(ich.konto)).concat(db.prepare('DELETE FROM konto WHERE id = ?').bind(ich.konto)));
      return json({});
  }
  throw new Fehler(404, 'Unbekannt');
}

export default {
  async fetch(req, env) {
    if (req.method === 'OPTIONS') return new Response(null, { headers: KOPF });
    try {
      return await bearbeite(req, env);
    } catch (e) {
      if (e instanceof Fehler) return json({ fehler: e.message }, e.status);
      console.error(e);
      return json({ fehler: 'Der Speicher antwortet gerade nicht.' }, 500);
    }
  },
};
