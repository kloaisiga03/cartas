// Cifrado de las cartas. El mensaje y las fotos se cifran con una clave
// aleatoria (AES-GCM); esa clave se guarda envuelta con el código del amigo
// (PBKDF2). Sin el código, el archivo de la carta es ilegible.
(function (root) {
  const C = root.crypto || globalThis.crypto;
  const te = new TextEncoder(), td = new TextDecoder();
  const AES = { name: 'AES-GCM', length: 256 };

  const norm = s => String(s).normalize('NFC').trim().toLowerCase().replace(/\s+/g, ' ');
  const slugify = s => String(s).normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase()
    .replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40);
  const b64 = u8 => { let s = ''; for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode(...u8.subarray(i, i + 0x8000)); return btoa(s); };
  const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  const rand = n => C.getRandomValues(new Uint8Array(n));
  const cat = (a, b) => { const o = new Uint8Array(a.length + b.length); o.set(a); o.set(b, a.length); return o; };

  async function kekFrom(code, salt) {
    const base = await C.subtle.importKey('raw', te.encode(norm(code)), 'PBKDF2', false, ['deriveKey']);
    return C.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: 250000, hash: 'SHA-256' }, base, AES, false, ['wrapKey', 'unwrapKey']);
  }
  const newKey = () => C.subtle.generateKey(AES, true, ['encrypt', 'decrypt']);
  async function wrapKey(ck, code) {
    const salt = rand(16), iv = rand(12), kek = await kekFrom(code, salt);
    const w = new Uint8Array(await C.subtle.wrapKey('raw', ck, kek, { name: 'AES-GCM', iv }));
    return { salt: b64(salt), wrap: b64(cat(iv, w)) };
  }
  async function unwrapKey(doc, code) {
    const kek = await kekFrom(code, unb64(doc.salt)), w = unb64(doc.wrap);
    return C.subtle.unwrapKey('raw', w.slice(12), kek, { name: 'AES-GCM', iv: w.slice(0, 12) }, AES, true, ['encrypt', 'decrypt']);
  }
  async function seal(ck, u8) { const iv = rand(12); return cat(iv, new Uint8Array(await C.subtle.encrypt({ name: 'AES-GCM', iv }, ck, u8))); }
  async function unseal(ck, u8) { return new Uint8Array(await C.subtle.decrypt({ name: 'AES-GCM', iv: u8.slice(0, 12) }, ck, u8.slice(12))); }

  // meta: {name, greet, hint}; payload: {msg, from, photos:[base64 jpeg]}
  // code: código nuevo (o vacío para conservar el de prev); ck: clave (o null para una nueva)
  async function makeLetter(meta, payload, code, ck, prev) {
    const key = ck || await newKey();
    const lock = norm(code) ? await wrapKey(key, code) : { salt: prev.salt, wrap: prev.wrap };
    const data = b64(await seal(key, te.encode(JSON.stringify(payload))));
    return { letter: { v: 1, name: meta.name, greet: meta.greet, hint: meta.hint || '', ...lock, data }, key };
  }
  async function openLetter(doc, code) {
    const key = await unwrapKey(doc, code);
    const payload = JSON.parse(td.decode(await unseal(key, unb64(doc.data))));
    return { key, payload };
  }

  root.Cripto = { norm, slugify, makeLetter, openLetter, ready: !!(C && C.subtle) };
})(typeof window !== 'undefined' ? window : globalThis);
