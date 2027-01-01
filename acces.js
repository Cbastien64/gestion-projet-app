// Page d'ouverture : le mot de passe déverrouille la clé privée, qui déchiffre l'application. Rien n'est envoyé sur Internet.
(() => {
  const s = crypto.subtle, EC = { name: 'ECDH', namedCurve: 'P-256' }, $ = (id) => document.getElementById(id);
  const oct = (b) => Uint8Array.from(atob(b), (c) => c.charCodeAt(0));
  const base = () => new Promise((ok, ko) => { const r = indexedDB.open('gestion-projet-acces', 1); r.onupgradeneeded = () => r.result.createObjectStore('cle'); r.onsuccess = () => ok(r.result); r.onerror = () => ko(r.error); });
  const mem = async (mode, f) => { const db = await base(); try { return await new Promise((ok, ko) => { const t = db.transaction('cle', mode), r = f(t.objectStore('cle')); t.oncomplete = () => ok(r.result); t.onerror = t.onabort = () => ko(t.error); }); } finally { db.close(); } };
  async function cle(l, mdp) {
    const k = await s.importKey('raw', new TextEncoder().encode(mdp.normalize('NFC')), 'PBKDF2', false, ['deriveKey']);
    const a = await s.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt: oct(l.sel), iterations: l.tours }, k, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
    return s.importKey('pkcs8', await s.decrypt({ name: 'AES-GCM', iv: oct(l.iv) }, a, oct(l.prive)), EC, false, ['deriveBits']);
  }
  async function dechiffrer(p, prive) {
    const bits = await s.deriveBits({ name: 'ECDH', public: await s.importKey('raw', oct(p.e), EC, false, []) }, prive, 256);
    const hk = await s.importKey('raw', bits, 'HKDF', false, ['deriveKey']);
    const k = await s.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: new TextEncoder().encode('gestion-projet application v1') }, hk, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
    const clair = await s.decrypt({ name: 'AES-GCM', iv: oct(p.iv) }, k, oct(p.c));
    return new Response(new Blob([clair]).stream().pipeThrough(new DecompressionStream('gzip'))).json();
  }
  function lancer({ js, css }) {
    $('acces-css').remove(); document.body.innerHTML = '<div id="app"><p class="p-6">Ouverture de vos projets…</p></div>';
    const st = document.createElement('style'); st.textContent = css; document.head.append(st);
    const sc = document.createElement('script'); sc.src = URL.createObjectURL(new Blob([js], { type: 'text/javascript' })); document.body.append(sc);
  }
  (async () => {
    const f = $('acces'), dire = (t) => { $('message').textContent = t; f.hidden = false; };
    let p; try { p = await (await fetch('application.json')).json(); } catch { dire("L'application n'a pas pu être chargée. Vérifiez la connexion, puis rechargez la page."); return; }
    const connue = await mem('readonly', (o) => o.get('prive')).catch(() => null);
    if (connue) try { lancer(await dechiffrer(p, connue)); return; } catch { dire('Le mot de passe a changé. Entrez le nouveau.'); }
    f.hidden = false; $('mdp').focus();
    f.addEventListener('submit', async (ev) => {
      ev.preventDefault(); const b = $('ouvrir'); if (b.disabled) return; b.disabled = true; b.textContent = 'Ouverture…'; $('message').textContent = '';
      try {
        let k; try { k = await cle(p.serrure, $('mdp').value); } catch { throw new Error('Mot de passe incorrect.'); }
        const app = await dechiffrer(p, k).catch(() => { throw new Error("Cette version n'a pas pu être ouverte. Rechargez la page."); });
        if ($('rester').checked) await mem('readwrite', (o) => o.put(k, 'prive')).catch(() => {});
        lancer(app);
      } catch (e) { b.disabled = false; b.textContent = 'Ouvrir'; $('message').textContent = e.message; $('mdp').select(); }
    });
  })();
})();
