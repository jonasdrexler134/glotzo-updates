// Verschlüsselung und Abgleich des Glotzo-Kontos. Derselbe Code läuft auf der Anmeldeseite und auf dem Samsung-Fernseher,
// Konto.kt und Konto.swift machen genau dasselbe. Der Speicher im Internet sieht nur verschlüsselte Daten.
var Schluessel = (function () {
  'use strict';
  var enc = new TextEncoder(), dec = new TextDecoder(), RUNDEN = 200000;
  var ABC = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

  function b64(u) { var s = ''; for (var i = 0; i < u.length; i++) s += String.fromCharCode(u[i]); return btoa(s); }
  function un64(s) { var b = atob(s), u = new Uint8Array(b.length); for (var i = 0; i < b.length; i++) u[i] = b.charCodeAt(i); return u; }
  function zufall(n) { return crypto.getRandomValues(new Uint8Array(n)); }

  function hmac(key, text) {
    return crypto.subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])
      .then(function (k) { return crypto.subtle.sign('HMAC', k, enc.encode(text)); })
      .then(function (r) { return new Uint8Array(r); });
  }

  function teile(x) {
    return Promise.all([hmac(x, 'anmelden'), hmac(x, 'schloss')]).then(function (r) { return { auth: b64(r[0]), schloss: r[1] }; });
  }

  function name(n) { return n.trim().toLowerCase(); }

  // Aus Name und Passwort: ein Teil zum Anmelden, ein Teil als Schloss, der das Gerät nie verlässt
  function ausPasswort(n, pass) {
    return crypto.subtle.importKey('raw', enc.encode(pass), 'PBKDF2', false, ['deriveBits'])
      .then(function (k) { return crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: enc.encode('glotzo|' + name(n)), iterations: RUNDEN }, k, 256); })
      .then(function (r) { return teile(new Uint8Array(r)); });
  }

  function rettungscode() {
    var z = zufall(20), s = '';
    for (var i = 0; i < 20; i++) s += (i && i % 4 === 0 ? '-' : '') + ABC[z[i] & 31];
    return s;
  }

  function ausCode(n, code) {
    return crypto.subtle.digest('SHA-256', enc.encode('rettung|' + name(n) + '|' + code.toUpperCase().replace(/[^A-Z0-9]/g, '')))
      .then(function (r) { return teile(new Uint8Array(r)); });
  }

  function aes(key, was) { return crypto.subtle.importKey('raw', key, 'AES-GCM', false, [was]); }

  // Ergebnis: 12 Byte Zufall, Daten, 16 Byte Prüfsumme, zusammen als Base64
  function zu(key, bytes) {
    var iv = zufall(12);
    return aes(key, 'encrypt').then(function (k) { return crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv }, k, bytes); }).then(function (r) {
      var c = new Uint8Array(r), o = new Uint8Array(12 + c.length);
      o.set(iv); o.set(c, 12);
      return b64(o);
    });
  }
  function auf(key, s) {
    var u = un64(s);
    return aes(key, 'decrypt').then(function (k) { return crypto.subtle.decrypt({ name: 'AES-GCM', iv: u.slice(0, 12) }, k, u.slice(12)); })
      .then(function (r) { return new Uint8Array(r); });
  }
  function zuJson(key, o) { return zu(key, enc.encode(JSON.stringify(o))); }
  function aufJson(key, s) { return auf(key, s).then(function (u) { return JSON.parse(dec.decode(u)); }); }

  // Name eines Zugangs im Speicher, ohne Server und Benutzer zu verraten
  function kennung(key, c) {
    return hmac(key, c.server.toLowerCase() + '|' + c.user).then(function (u) {
      return Array.prototype.map.call(u.slice(0, 12), function (b) { return (b < 16 ? '0' : '') + b.toString(16); }).join('');
    });
  }

  function gleich(a, b) {
    if (a === b) return true;
    if (!a || !b || typeof a !== 'object' || typeof b !== 'object' || Array.isArray(a) !== Array.isArray(b)) return false;
    var k = Object.keys(a);
    return k.length === Object.keys(b).length && k.every(function (x) { return Object.prototype.hasOwnProperty.call(b, x) && gleich(a[x], b[x]); });
  }

  // Führt zwei Stände zusammen. basis: was beim letzten Abgleich galt, null beim ersten Mal.
  // Was sich hier geändert hat, gilt; sonst gilt der Stand aus dem Internet. Bei Einträgen mit Zeit (t) gilt immer der neuere.
  function abgleich(basis, lokal, fern) {
    var alle = {}, neu = {}, k;
    for (k in lokal) alle[k] = 1;
    for (k in fern) alle[k] = 1;
    for (k in alle) {
      var l = lokal[k], f = fern[k], b = basis ? basis[k] : undefined, w;
      if (l !== undefined && f !== undefined) {
        if (l && f && l.t !== undefined && f.t !== undefined) w = l.t > f.t ? l : f;
        else w = basis && !gleich(l, b) ? l : f;
      } else if (l !== undefined) w = b === undefined || !gleich(l, b) ? l : undefined;   // im Internet gelöscht, hier unverändert: weg
      else w = b === undefined || !gleich(f, b) ? f : undefined;                          // hier gelöscht, dort unverändert: weg
      if (w !== undefined) neu[k] = w;
    }
    return neu;
  }

  return { b64: b64, un64: un64, zufall: zufall, name: name, ausPasswort: ausPasswort, rettungscode: rettungscode, ausCode: ausCode,
    zu: zu, auf: auf, zuJson: zuJson, aufJson: aufJson, kennung: kennung, gleich: gleich, abgleich: abgleich };
})();
