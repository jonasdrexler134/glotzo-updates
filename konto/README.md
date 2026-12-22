# Glotzo-Konto

Speicher für das Glotzo-Konto: ein Cloudflare Worker mit einer D1-Datenbank. Er speichert nur Kontonamen und Daten,
die schon auf dem Gerät verschlüsselt wurden. Passwörter und IPTV-Zugänge kann er nicht lesen.

- Prüfen: `npx wrangler dev`, danach `npm test`
- `src/schluessel.txt` ist eine Kopie von `src/schluessel.js` für die Anmeldeseite (`npm run vor`)
