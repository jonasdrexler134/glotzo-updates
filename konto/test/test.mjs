// Prüft den Speicher: node test/test.mjs <Adresse> (vorher `npx wrangler dev`)
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';
const S = new Function(readFileSync(new URL('../src/schluessel.js', import.meta.url), 'utf8') + ';return Schluessel;')();
const URLB = process.argv[2] ?? 'http://127.0.0.1:8787';
const ruf = async (m, p, o, t) => {
  const r = await fetch(URLB + p, { method: m, headers: { 'Content-Type': 'application/json', ...(t && { Authorization: 'Bearer ' + t }) }, body: o && JSON.stringify(o) });
  return { s: r.status, ...(await r.json()) };
};
const name = 'Test' + Date.now(), pw = 'Geheim-äß 1', code = S.rettungscode();
assert.match(code, /^([A-Z2-9]{4}-){4}[A-Z2-9]{4}$/);
const key = S.zufall(32), a = await S.ausPasswort(name, pw), c = await S.ausCode(name, code);
const neu = { name, auth: a.auth, wrap: await S.zu(a.schloss, key), rauth: c.auth, rwrap: await S.zu(c.schloss, key), geraet: 'PC' };
const r1 = await ruf('POST', '/neu', neu); assert.equal(r1.s, 200);
assert.equal((await ruf('POST', '/neu', neu)).s, 409);
assert.equal((await ruf('POST', '/neu', { ...neu, name: 'x' })).s, 400);
// anmelden, auch mit anderer Schreibweise
const r2 = await ruf('POST', '/an', { name: ' ' + name.toUpperCase() + ' ', auth: (await S.ausPasswort(' ' + name.toUpperCase(), pw)).auth, geraet: 'TV' });
assert.equal(r2.s, 200); assert.deepEqual(await S.auf(a.schloss, r2.wrap), key);
assert.equal((await ruf('POST', '/an', { name, auth: (await S.ausPasswort(name, 'falsch')).auth, geraet: 'X' })).s, 401);
// Dokumente
const zug = { server: 'http://Beispiel.test:80', user: 'u', pass: 'p' }, k = await S.kennung(key, zug);
assert.match(k, /^[0-9a-f]{24}$/);
const d1 = await S.zuJson(key, zug);
assert.equal((await ruf('PUT', '/dok/' + k, { rev: 0, daten: d1 }, r1.token)).rev, 1);
assert.equal((await ruf('PUT', '/dok/' + k, { rev: 0, daten: d1 }, r2.token)).s, 409);
assert.equal((await ruf('PUT', '/dok/' + k, { rev: 1, daten: d1 }, r2.token)).rev, 2);
assert.deepEqual((await ruf('GET', '/stand', null, r1.token)).doks, { [k]: 2 });
assert.deepEqual(await S.aufJson(key, (await ruf('GET', '/dok/' + k, null, r1.token)).daten), zug);
assert.equal((await ruf('GET', '/dok/fehlt', null, r1.token)).rev, 0);
assert.equal((await ruf('GET', '/stand')).s, 401);
assert.equal((await ruf('GET', '/stand', null, 'quatsch')).s, 401);
const gross = await S.zu(key, new Uint8Array(1_000_000));
assert.equal((await ruf('PUT', '/dok/gross', { rev: 0, daten: gross }, r1.token)).s, 200);
assert.equal((await ruf('PUT', '/dok/zugross', { rev: 0, daten: 'A'.repeat(1_400_004) }, r1.token)).s, 400);
// fremdes Konto sieht nichts
const f = await ruf('POST', '/neu', { ...neu, name: name + 'b' });
assert.deepEqual((await ruf('GET', '/stand', null, f.token)).doks, {});
assert.equal((await ruf('GET', '/dok/' + k, null, f.token)).daten, null);
assert.equal((await ruf('DELETE', '/konto', null, f.token)).s, 200);
// QR
const id = 'abcdefgh' + String(Date.now()).slice(-8), qk = S.zufall(32);
assert.equal((await ruf('POST', '/paar', { id })).s, 200);
assert.equal((await ruf('GET', '/paar/' + id)).daten, null);
assert.equal((await ruf('POST', '/paar/' + id, { daten: await S.zuJson(qk, { token: 't' }) })).s, 200);
assert.equal((await ruf('POST', '/paar/' + id, { daten: 'AAAA' })).s, 404);
assert.deepEqual(await S.aufJson(qk, (await ruf('GET', '/paar/' + id)).daten), { token: 't' });
assert.equal((await ruf('GET', '/paar/' + id)).s, 404);
// Rettungscode, neues Passwort: andere Geräte fliegen raus
const r3 = await ruf('POST', '/rettung', { name, auth: 'x', rauth: 'x', geraet: 'Handy' }); assert.ok(r3.s >= 400);
const c2 = await S.ausCode(name, code.toLowerCase().replace(/-/g, ' '));
const r4 = await ruf('POST', '/rettung', { name, auth: c2.auth, geraet: 'Handy' });
assert.equal(r4.s, 200); assert.deepEqual(await S.auf(c2.schloss, r4.wrap), key);
const n = await S.ausPasswort(name, 'neu');
assert.equal((await ruf('POST', '/passwort', { auth: n.auth, wrap: await S.zu(n.schloss, key) }, r4.token)).s, 200);
assert.equal((await ruf('GET', '/stand', null, r1.token)).s, 401);
assert.equal((await ruf('GET', '/geraete', null, r4.token)).geraete.length, 1);
assert.equal((await ruf('POST', '/an', { name, auth: a.auth, geraet: 'X' })).s, 401);
// Sperre nach 10 falschen Versuchen
let s; for (let i = 0; i < 10; i++) s = (await ruf('POST', '/an', { name, auth: a.auth, geraet: 'X' })).s;
assert.equal(s, 429);
// löschen
assert.equal((await ruf('DELETE', '/konto', null, r4.token)).s, 200);
assert.equal((await ruf('GET', '/stand', null, r4.token)).s, 401);
// Zusammenführen
const g = (b, l, f) => S.abgleich(b, l, f);
assert.deepEqual(g(null, { a: 1 }, { b: 2 }), { a: 1, b: 2 });
assert.deepEqual(g({ a: 1, b: 2 }, { b: 2 }, { a: 1, b: 2 }), { b: 2 });
assert.deepEqual(g({ a: 1, b: 2 }, { a: 1, b: 2 }, { a: 1 }), { a: 1 });
assert.deepEqual(g({ a: 1 }, { a: 1 }, { a: 2 }), { a: 2 });
assert.deepEqual(g({ a: 1 }, { a: 3 }, { a: 2 }), { a: 3 });
assert.deepEqual(g({ h: { t: 1 } }, { h: { t: 5 } }, { h: { t: 9 } }), { h: { t: 9 } });
// feste Werte, mit denen Kotlin und Swift verglichen werden
const v = await S.ausPasswort('Jemand', 'Paßwort 1'), vc = await S.ausCode('Jemand', 'ABCD-EFGH-JKLM-NPQR-STUV');
console.log(JSON.stringify({ auth: v.auth, schloss: S.b64(v.schloss), rauth: vc.auth, kennung: await S.kennung(v.schloss, zug), text: await S.zuJson(v.schloss, { a: 'ä' }) }));
console.log('alles bestanden');
