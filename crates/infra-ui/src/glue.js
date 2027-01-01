// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
// Le peu de JavaScript nécessaire : API du navigateur que WebAssembly ne peut
// pas appeler seul. Aucune logique de sécurité ici, sauf la clé de session.
const enc = new TextEncoder();
const b64 = (b) => btoa(Array.from(new Uint8Array(b), (c) => String.fromCharCode(c)).join('')).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64 = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
const hex = (b) => Array.from(new Uint8Array(b), (x) => x.toString(16).padStart(2, '0')).join('');

// Une erreur du programme fige la page sans rien dire : on le dit.
addEventListener('error', (e) => {
  if (!(e.error instanceof WebAssembly.RuntimeError) || document.getElementById('crash')) return;
  const en = document.documentElement.lang === 'en';
  const d = document.createElement('button');
  d.id = 'crash';
  d.textContent = en ? 'The page got stuck. Click to reload it.' : 'La page s\'est bloquée. Clique pour la recharger.';
  d.onclick = () => location.reload();
  document.body.append(d);
});

export const nonce = () => b64(crypto.getRandomValues(new Uint8Array(16)));
export const encode = (s) => b64(enc.encode(s));
export const now = () => Date.now() / 1000;
export const agent = () => navigator.userAgent;
export const device = () => navigator.userAgent.replace(/^Mozilla\/5.0 \(([^)]*)\).*/, '$1').slice(0, 60);
export const utc_offset = () => -new Date().getTimezoneOffset();
export const when = (t, l) => new Date(t * 1000).toLocaleString(l, { dateStyle: 'short', timeStyle: 'short' });
export const sha256 = async (s) => hex(await crypto.subtle.digest('SHA-256', enc.encode(s)));
export const sha256_b64 = async (s) => b64(await crypto.subtle.digest('SHA-256', enc.encode(s)));

export async function http(method, url, headers, body) {
  const r = await fetch(url, { method, headers: JSON.parse(headers), body: body ?? undefined, credentials: 'same-origin', cache: 'no-store', redirect: 'error' });
  return JSON.stringify({ status: r.status, body: await r.json().catch(() => null) });
}

// Confort seulement : sans stockage local, les cases repartent des valeurs par défaut.
export function remember(k, v) { try { localStorage.setItem(k, v); } catch { /* navigation privée */ } }
export function recall(k) { try { return localStorage.getItem(k) ?? ''; } catch { return ''; } }

// --- passkeys ---
// Une seule demande à la fois, qu'on peut toujours arrêter : une extension peut
// ne jamais répondre (coffre verrouillé, page ouverte avant sa mise à jour…).
let asking = null;
export const passkey_stop = () => asking?.abort();
async function ask(ms, f) {
  asking?.abort();
  const c = new AbortController();
  asking = c;
  const late = setTimeout(() => c.abort(new DOMException('', 'TimeoutError')), ms + 3000);
  const stopped = new Promise((_, no) => c.signal.addEventListener('abort', () => no(c.signal.reason)));
  try { return await Promise.race([f(c.signal, ms), stopped]); } finally { clearTimeout(late); if (asking === c) asking = null; }
}
export async function passkey_create(o) {
  const p = JSON.parse(o);
  const c = await ask(120000, (signal, timeout) => navigator.credentials.create({ signal, publicKey: {
    challenge: unb64(p.challenge), rp: { id: p.rp_id, name: 'Infra' },
    user: { id: unb64(p.user_id), name: p.user_name, displayName: p.user_name },
    pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -8 }],
    authenticatorSelection: { userVerification: 'required', residentKey: 'preferred' }, attestation: 'none', timeout,
    excludeCredentials: p.exclude.map((id) => ({ type: 'public-key', id: unb64(id) })),
  } }));
  return JSON.stringify({ attestation: b64(c.response.attestationObject), client_data_json: b64(c.response.clientDataJSON) });
}
export async function passkey_get(rp, challenge, allow) {
  // Une action signée n'est valable que 2 minutes : la demande finit avant.
  const c = await ask(100000, (signal, timeout) => navigator.credentials.get({ signal, publicKey: {
    challenge: unb64(challenge), rpId: rp, userVerification: 'required', timeout,
    allowCredentials: JSON.parse(allow).map((id) => ({ type: 'public-key', id: unb64(id) })),
  } }));
  const r = c.response;
  return JSON.stringify({ credential: b64(c.rawId), authenticator_data: b64(r.authenticatorData), client_data_json: b64(r.clientDataJSON), signature: b64(r.signature) });
}

// --- accès par IP : clé de signature gardée chiffrée par le serveur ---
// Le mot de passe ne part jamais. PBKDF2 en tire deux moitiés : la preuve
// envoyée au serveur, et la clé qui ouvre la clé de signature, qui reste ici.
const EC = { name: 'ECDSA', namedCurve: 'P-256' };
const aad = enc.encode('infraligator-sign-key-v1');
let seal = null;
export const new_salt = nonce;
export async function password_proof(password, salt) {
  const k = await crypto.subtle.importKey('raw', enc.encode(password.normalize('NFC')), 'PBKDF2', false, ['deriveBits']);
  const b = new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-512', salt: unb64(salt), iterations: 600000 }, k, 512));
  seal = await crypto.subtle.importKey('raw', b.slice(32), 'AES-GCM', false, ['encrypt', 'decrypt']);
  return b64(b.slice(0, 32));
}
async function close_key(pkcs8) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  return { iv: b64(iv), data: b64(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, seal, pkcs8)) };
}
const open_key = (k) => crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(k.iv), additionalData: aad }, seal, unb64(k.data));
// Entier DER : sans zéros inutiles, et jamais négatif.
const der_int = (b) => { let i = 0; while (i < b.length - 1 && !b[i]) i++; const v = [...b.slice(i)]; if (v[0] & 128) v.unshift(0); return [2, v.length, ...v]; };
// Même format qu'une passkey : les machines vérifient les deux pareil.
async function assertion(key, rp, challenge) {
  const client = enc.encode(JSON.stringify({ type: 'webauthn.get', challenge, origin: location.origin, crossOrigin: false }));
  const auth = new Uint8Array([...new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(rp))), 5, 0, 0, 0, 0]);
  const msg = new Uint8Array([...auth, ...new Uint8Array(await crypto.subtle.digest('SHA-256', client))]);
  const s = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, msg));
  const body = [...der_int(s.slice(0, 32)), ...der_int(s.slice(32))];
  return { authenticator_data: b64(auth), client_data_json: b64(client), signature: b64(new Uint8Array([48, body.length, ...body])) };
}
export async function key_create(rp, challenge) {
  const k = await crypto.subtle.generateKey(EC, true, ['sign', 'verify']);
  const p = new Uint8Array(await crypto.subtle.exportKey('raw', k.publicKey));
  const cose = new Uint8Array([0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32, ...p.slice(1, 33), 0x22, 0x58, 32, ...p.slice(33)]);
  const key = await close_key(await crypto.subtle.exportKey('pkcs8', k.privateKey));
  seal = null;
  return JSON.stringify({ cose: b64(cose), credential: nonce(), key, ...(await assertion(k.privateKey, rp, challenge)) });
}
export async function key_sign(sealed, rp, challenges) {
  const k = await crypto.subtle.importKey('pkcs8', await open_key(JSON.parse(sealed)), EC, false, ['sign']);
  seal = null;
  return JSON.stringify(await Promise.all(JSON.parse(challenges).map((c) => assertion(k, rp, c))));
}
export async function key_reseal(sealed, password, salt) {
  const raw = await open_key(JSON.parse(sealed));
  const proof = await password_proof(password, salt);
  const key = await close_key(raw);
  seal = null;
  return JSON.stringify({ new: proof, salt, key });
}

// --- clé de session : non exportable, perdue au rechargement de la page ---
let session = null;
export async function session_new() {
  session = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  return b64(await crypto.subtle.exportKey('raw', session.publicKey));
}
export const session_sign = async (s) => b64(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, session.privateKey, enc.encode(s)));

// --- fichiers ---
// Un fichier choisi reste à nous même si sa case disparaît de l'écran.
const kept = new Map();
export const file_keep = (from, to) => { const f = document.getElementById(from)?.files?.[0]; if (f) kept.set(to, f); };
export const file_drop = (id) => kept.delete(id);
const chosen = (id) => kept.get(id) ?? document.getElementById(id)?.files?.[0];
/** Noms des images d'un « docker save », lus dans son manifest.json. Les couches sont sautées, pas lues. */
export async function tar_names(id) {
  const f = chosen(id); const magic = new Uint8Array(await f.slice(0, 2).arrayBuffer());
  let at = 0; let read = async (n) => { const b = new Uint8Array(await f.slice(at, at + n).arrayBuffer()); at += n; return b; }; let skip = async (n) => { at += n; };
  if (magic[0] === 0x1f && magic[1] === 0x8b) {
    const r = f.stream().pipeThrough(new DecompressionStream('gzip')).getReader(); let buf = new Uint8Array(0);
    const more = async () => { const x = await r.read(); buf = x.done ? null : x.value; return !!buf; };
    skip = async (n) => { while (n > 0) { if (!buf.length && !await more()) return void (buf = new Uint8Array(0)); const k = Math.min(n, buf.length); buf = buf.subarray(k); n -= k; } };
    read = async (n) => { const out = new Uint8Array(n); let k = 0; while (k < n) { if (!buf.length && !await more()) { buf = new Uint8Array(0); return out.subarray(0, k); } const m = Math.min(n - k, buf.length); out.set(buf.subarray(0, m), k); buf = buf.subarray(m); k += m; } return out; };
  }
  const word = (b) => new TextDecoder().decode(b).split('\0')[0].trim();
  for (let i = 0; i < 100000; i++) {
    const h = await read(512); if (h.length < 512 || !h[0]) break;
    const size = h[124] & 128 ? h.subarray(128, 136).reduce((a, b) => a * 256 + b, 0) : parseInt(word(h.subarray(124, 136)) || '0', 8);
    if (!(size >= 0) || size > 1e13) break;
    if (word(h.subarray(0, 100)).replace(/^\.\//, '') === 'manifest.json') {
      if (size > 4e6) break;
      const l = JSON.parse(new TextDecoder().decode(await read(size))).flatMap((x) => x.RepoTags ?? []);
      return JSON.stringify([...new Set(l)].filter((n) => /^[a-z0-9][\w./:-]{0,254}$/.test(n)).slice(0, 50));
    }
    await skip(Math.ceil(size / 512) * 512);
  }
  throw new Error('bad_tar');
}
// Un fichier à garder, fait ici : rien n'est demandé au serveur.
export const save_file = (name, text) => {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([text], { type: 'application/yaml' }));
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 10e3);
};
export const file_name = (id) => chosen(id)?.name ?? '';
export const file_size = (id) => chosen(id)?.size ?? 0;
export const stamp = (s) => Date.parse(s) / 1000;
export const day = (s) => { const d = new Date(s * 1000); return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`; };
export const file_text = async (id) => (chosen(id) ? await chosen(id).text() : '');
export const file_sha = async (id) => hex(await crypto.subtle.digest('SHA-256', await chosen(id).arrayBuffer()));
export async function file_send(id, url, headers) {
  const r = await fetch(url, { method: 'POST', headers: JSON.parse(headers), body: chosen(id), credentials: 'same-origin', redirect: 'error' });
  return JSON.stringify({ status: r.status, body: await r.json().catch(() => null) });
}

// --- divers ---
// Coupé pendant une mise à jour, puis revenu : on relit tout. Le navigateur
// abandonne si un proxy répond par une erreur, alors on réessaie nous-mêmes.
export function events(cb, again = false) {
  const e = new EventSource('/api/events');
  e.onopen = () => { if (again) cb('state'); again = true; };
  e.onerror = () => { if (e.readyState === 2) setTimeout(() => events(cb, true), 5000); };
  e.addEventListener('change', (m) => cb(m.data));
  e.addEventListener('logout', () => { e.onerror = null; e.close(); cb('logout'); });
}
// Avec un certificat maison, le navigateur refuse le service qui reçoit les notifications.
let worker = false;
navigator.serviceWorker?.getRegistration().then((r) => (worker = !!r)).catch(() => {});
export const push_state = () => (worker && 'PushManager' in window && 'serviceWorker' in navigator ? Notification.permission : 'unsupported');
export async function push_subscribe(key) {
  if ((await Notification.requestPermission()) !== 'granted') throw new Error('denied');
  const reg = await navigator.serviceWorker.ready;
  const s = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: unb64(key) });
  const j = s.toJSON();
  return JSON.stringify({ endpoint: j.endpoint, p256dh: j.keys.p256dh, auth: j.keys.auth });
}
export const span_of = (e) => { const r = e.getBoundingClientRect(); return new Float64Array([r.left, r.width]); };
export const copy = (s) => navigator.clipboard.writeText(s);

// --- images : toujours redessinées ici, puis envoyées en petit PNG ---
async function shrink(blob) {
  const b = await createImageBitmap(blob).catch(() => { throw new Error('bad_image'); });
  const c = document.createElement('canvas');
  c.width = c.height = 128;
  const k = Math.min(128 / b.width, 128 / b.height);
  const x = c.getContext('2d');
  x.imageSmoothingQuality = 'high';
  x.drawImage(b, (128 - b.width * k) / 2, (128 - b.height * k) / 2, b.width * k, b.height * k);
  b.close();
  const out = await new Promise((ok) => c.toBlob(ok, 'image/png'));
  if (!out) throw new Error('bad_image');
  return b64(await out.arrayBuffer());
}
export const image_file = async (id) => { const f = chosen(id); if (!f || f.size > 20e6) throw new Error('bad_image'); return shrink(f); };
export const image_data = async (type, data) => shrink(new Blob([unb64(data)], { type }));
export const image_url = (data) => `data:image/png;base64,${data.replace(/-/g, '+').replace(/_/g, '/')}`;

// --- terminaux ---
// xterm.js écrit ses styles dans des balises <style>, que notre politique
// interdit : ils passent par des feuilles construites, limitées à ce terminal.
function own_styles(sheets, f) {
  const real = document.createElement;
  document.createElement = function (name, ...rest) {
    const e = real.call(document, name, ...rest);
    if (String(name).toLowerCase() === 'style') {
      const s = new CSSStyleSheet();
      sheets.push(s);
      document.adoptedStyleSheets = [...document.adoptedStyleSheets, s];
      Object.defineProperty(e, 'textContent', { get: () => '', set: (v) => s.replaceSync(v) });
    }
    return e;
  };
  try { f(); } finally { document.createElement = real; }
}
const terms = new Map();
export async function term_open(id, url, cb) {
  const [{ Terminal }, { FitAddon }] = await Promise.all([import('/vendor/xterm.js'), import('/vendor/addon-fit.js')]);
  if (!document.getElementById('xterm-css')) {
    const l = document.createElement('link');
    Object.assign(l, { id: 'xterm-css', rel: 'stylesheet', href: '/vendor/xterm.css' });
    await new Promise((ok) => { l.onload = l.onerror = ok; document.head.append(l); });
  }
  const box = document.getElementById(id);
  if (!box) throw new Error('cancelled');
  term_close(id);
  const sheets = [];
  const term = new Terminal({ cursorBlink: true, fontSize: 14, allowProposedApi: false, linkHandler: null });
  const fit = new FitAddon();
  own_styles(sheets, () => { term.loadAddon(fit); term.open(box); });
  const ws = new WebSocket(url.replace(/^http/, 'ws'));
  ws.binaryType = 'arraybuffer';
  let ready = false;
  const size = () => ready && ws.readyState === 1 && ws.send(JSON.stringify({ cols: term.cols, rows: term.rows }));
  const watch = new ResizeObserver(() => box.offsetWidth && fit.fit());
  watch.observe(box);
  terms.set(id, { term, ws, watch, sheets });
  // Texte : la machine est vraiment jointe. Avant, rien n'est tapé.
  ws.onmessage = (m) => {
    if (typeof m.data !== 'string') return term.write(new Uint8Array(m.data));
    ready = true; cb('open'); size(); term.focus();
  };
  ws.onclose = (e) => cb(e.code === 4000 ? `closed ${e.reason}` : e.code === 1006 ? 'closed term_lost' : 'closed');
  term.onData((d) => ready && ws.readyState === 1 && ws.send(enc.encode(d)));
  term.onResize(size);
}
export function term_close(id) {
  const t = terms.get(id);
  if (!t) return;
  terms.delete(id);
  t.watch.disconnect();
  t.ws.onclose = null;
  t.ws.close();
  t.term.dispose();
  document.adoptedStyleSheets = document.adoptedStyleSheets.filter((s) => !t.sheets.includes(s));
}
export const term_focus = (id) => terms.get(id)?.term.focus();

// --- apparence et accueil ---
const dark = matchMedia('(prefers-color-scheme: dark)');
let last = null;
/** Choix gardés par le serveur (déjà vérifiés), posés sur la page. */
export function look(s) {
  let l; try { l = JSON.parse(s); } catch { l = {}; }
  last = s;
  const r = document.documentElement;
  const night = ['nuit', 'prune', 'ocean'];
  const th = !l.theme || l.theme === 'auto' ? (dark.matches ? 'nuit' : 'brume') : String(l.theme);
  Object.assign(r.dataset, { th, night: night.includes(th) ? 1 : 0, corners: l.corners ?? 1, space: l.space ?? 1, text: l.text ?? 1, font: l.font ?? 0, back: l.back ?? 0 });
  if (/^#[0-9a-f]{6}$/i.test(l.accent ?? '')) {
    const c = [1, 3, 5].map((i) => parseInt(l.accent.slice(i, i + 2), 16) / 255).map((x) => (x <= 0.04045 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4));
    r.style.setProperty('--ac', l.accent);
    r.style.setProperty('--on', 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2] > 0.18 ? '#17211e' : '#ffffff');
  } else { r.style.removeProperty('--ac'); r.style.removeProperty('--on'); }
}
dark.addEventListener('change', () => { if (last !== null) look(last); });
/** Pas de la grille : largeur d'une colonne et hauteur d'une ligne, espaces compris. */
export const steps = (e) => { const s = getComputedStyle(e); const g = parseFloat(s.columnGap) || 0; return new Float64Array([(e.getBoundingClientRect().width + g) / 12, parseFloat(s.gridAutoRows) + g]); };
export const hold = (e, id) => { try { e.setPointerCapture(id); } catch { /* doigt déjà levé */ } };
export const narrow = () => matchMedia('(max-width: 800px)').matches;
export const clock = (l) => { const d = new Date(); return [d.toLocaleTimeString(l, { hour: '2-digit', minute: '2-digit' }), d.toLocaleDateString(l, { weekday: 'long', day: 'numeric', month: 'long' })].join('|'); };

// --- accueil : données tirées à la souris, petit menu ---
export const frame_of = (e) => { const r = e.getBoundingClientRect(); return new Float64Array([r.left, r.top, r.width, r.height]); };
export const under_at = (x, y) => {
  const b = document.elementsFromPoint(x, y).map((e) => e.closest('.block')).find(Boolean); const f = b?.querySelector('.facts');
  return f ? new Float64Array([Number(b.dataset.b), ...frame_of(f)]) : new Float64Array();
};
export const coarse = () => matchMedia('(pointer: coarse)').matches;
export const reveal = (at) => { setTimeout(() => document.querySelector(at)?.scrollIntoView({ block: 'nearest', behavior: 'smooth' }), 60); };
export const place = (at) => {
  const p = document.querySelector('.tune'); const e = document.querySelector(at); if (!p) return;
  if (narrow() || !e) { p.style.left = p.style.top = ''; return; }
  const r = e.getBoundingClientRect(); const o = p.offsetParent.getBoundingClientRect(); const h = p.offsetHeight; const w = document.documentElement.clientWidth;
  // Dessous, sinon dessus, sinon à côté : jamais hors de l'écran.
  let y = r.bottom + 8; let x = r.left;
  if (y + h > innerHeight - 8) { if (r.top - h - 8 > 0) y = r.top - h - 8; else { y = Math.max(8, innerHeight - h - 8); x = r.right + 8 + p.offsetWidth < w ? r.right + 8 : r.left - p.offsetWidth - 8; } }
  p.style.left = `${Math.max(12, Math.min(x, w - p.offsetWidth - 12)) - o.left}px`; p.style.top = `${y - o.top}px`;
};
export const log_end = (id) => { setTimeout(() => { const e = document.getElementById(id); if (e) e.scrollTop = e.scrollHeight; }, 60); };
