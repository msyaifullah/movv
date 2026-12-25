'use strict';
// movv desktop UI. Everything that comes from the vault or from other devices
// (device names, file names, audit details) is inserted with textContent only.

const T = window.__TAURI__;
const invoke = (cmd, args) => T.core.invoke(cmd, args);
let lockMinutes = 15; // from Settings; 0 = never

// ---------- tiny DOM helpers ----------
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'value') el.value = v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const kid of kids.flat()) {
    if (kid === null || kid === undefined || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}
const ICONS = {
  lock: '<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>',
  home: '<path d="M3 11l9-7 9 7"/><path d="M5 10v10h14V10"/>',
  shield: '<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/><path d="M9 12l2 2 4-4"/>',
  clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
  folder: '<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>',
  file: '<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5"/>',
  left: '<path d="M15 6l-6 6 6 6"/>', right: '<path d="M9 6l6 6-6 6"/>',
  plus: '<path d="M12 5v14M5 12h14"/>', copy: '<rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v1"/>',
  send: '<path d="M22 2L11 13"/><path d="M22 2l-7 20-4-9-9-4z"/>', x: '<path d="M6 6l12 12M18 6L6 18"/>',
  users: '<circle cx="9" cy="8" r="4"/><path d="M2 21a7 7 0 0 1 14 0"/><path d="M16 4a4 4 0 0 1 0 8M22 21a7 7 0 0 0-5-6.7"/>',
  alert: '<path d="M12 3l10 18H2z"/><path d="M12 10v4M12 18h.01"/>',
  download: '<path d="M12 3v12"/><path d="M7 10l5 5 5-5"/><path d="M4 20h16"/>',
  pin: '<path d="M12 17v5"/><path d="M8 3h8l-1 6 3 4H6l3-4z"/>',
  gear: '<circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M4.2 4.2l2.1 2.1M17.7 17.7l2.1 2.1M2 12h3M19 12h3M4.2 19.8l2.1-2.1M17.7 6.3l2.1-2.1"/>',
  down: '<path d="M6 9l6 6 6-6"/>',
  folderplus: '<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/><path d="M12 11v5M9.5 13.5h5"/>',
  edit: '<path d="M4 20h4L19 9l-4-4L4 16z"/><path d="M14 6l4 4"/>',
  eye: '<path d="M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/>',
  eyeoff: '<path d="M3 3l18 18"/><path d="M10.6 5.1A10 10 0 0 1 12 5c6 0 10 7 10 7a17 17 0 0 1-3.2 3.9M6.6 6.6A17 17 0 0 0 2 12s4 7 10 7a9.7 9.7 0 0 0 4.4-1"/>',
  filetext: '<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5"/><path d="M9 13h6M9 17h4"/>',
  trash: '<path d="M4 7h16"/><path d="M9 7V4h6v3"/><path d="M6 7l1 13h10l1-13"/>',
};
function icon(name, cls) {
  const s = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  s.setAttribute('viewBox', '0 0 24 24');
  s.setAttribute('class', 'i' + (cls ? ' ' + cls : ''));
  s.setAttribute('aria-hidden', 'true');
  s.innerHTML = ICONS[name]; // static constants only
  return s;
}
const $app = document.getElementById('app');
const $modal = document.getElementById('modal-root');
function mount(root, node) { root.replaceChildren(node); }

// ---------- formatting ----------
function size(n) {
  const u = ['B', 'KB', 'MB', 'GB', 'TB']; let i = 0; let x = n;
  while (x >= 1024 && i < 4) { x /= 1024; i++; }
  return i === 0 ? `${n} B` : `${x.toFixed(1)} ${u[i]}`;
}
function ago(t) {
  const d = Math.max(0, Date.now() / 1000 - t);
  if (d < 60) return 'just now';
  if (d < 3600) return `${Math.floor(d / 60)} min ago`;
  if (d < 86400) return `${Math.floor(d / 3600)} h ago`;
  return `${Math.floor(d / 86400)} days ago`;
}
function stamp(t) {
  const d = new Date(t * 1000), now = new Date();
  const time = d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  if (d.toDateString() === now.toDateString()) return `Today ${time}`;
  const y = new Date(now); y.setDate(now.getDate() - 1);
  if (d.toDateString() === y.toDateString()) return `Yesterday ${time}`;
  return d.toLocaleDateString([], { day: 'numeric', month: 'short' }) + ` ${time}`;
}
function date(t) { return new Date(t * 1000).toLocaleDateString([], { day: 'numeric', month: 'short', year: 'numeric' }); }
function daysLeft(t) { return Math.max(0, Math.ceil((t - Date.now() / 1000) / 86400)); }
function shortId(id) { return id.length > 16 ? `${id.slice(0, 8)}…${id.slice(-8)}` : id; }
function mmss(s) { return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`; }
const roleName = { owner: 'Owner', editor: 'Can edit', viewer: 'View only' };

function joinPath(a, b) { return !a ? b : !b ? a : `${a}/${b}`; }
function folderName(p) { return p.includes('/') ? p.slice(p.lastIndexOf('/') + 1) : p; }

// A small dropdown menu under a button. items: [{ label, icon, onclick }]
function menuButton(label, ic, items, primary) {
  const wrap = h('div', { class: 'menuwrap' });
  const list = h('div', { class: 'menu', role: 'menu', hidden: true });
  const btn = h('button', { class: 'btn' + (primary ? ' primary' : ''), 'aria-haspopup': 'menu', 'aria-expanded': 'false' }, icon(ic, 'sm'), label, icon('down', 'sm'));
  const close = () => { list.hidden = true; btn.setAttribute('aria-expanded', 'false'); document.removeEventListener('mousedown', outside); };
  const outside = (e) => { if (!wrap.contains(e.target)) close(); };
  btn.addEventListener('click', () => {
    if (!list.hidden) return close();
    list.hidden = false; btn.setAttribute('aria-expanded', 'true');
    document.addEventListener('mousedown', outside);
    const first = list.querySelector('button'); first && first.focus();
  });
  list.addEventListener('keydown', (e) => {
    const items = [...list.querySelectorAll('button')];
    const i = items.indexOf(document.activeElement);
    if (e.key === 'Escape') { close(); btn.focus(); }
    else if (e.key === 'ArrowDown') { e.preventDefault(); items[(i + 1) % items.length].focus(); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); items[(i - 1 + items.length) % items.length].focus(); }
    else if (e.key === 'Tab') close();
  });
  items.forEach((it) => list.append(h('button', { role: 'menuitem', onclick: () => { close(); it.onclick(); } }, icon(it.icon, 'sm'), it.label)));
  wrap.append(btn, list);
  return wrap;
}

// ---------- text formats ----------
const FORMATS = [
  { key: 'env', label: 'Environment variables', file: '.env', badge: '.env', template: '# Environment variables. One KEY=value per line.\nDATABASE_URL=\nAPI_KEY=\n' },
  { key: 'json', label: 'JSON', file: 'config.json', badge: 'JSON', template: '{\n  "name": ""\n}\n' },
  { key: 'yaml', label: 'YAML', file: 'config.yaml', badge: 'YAML', template: '# YAML\nname: \n' },
  { key: 'xml', label: 'XML', file: 'config.xml', badge: 'XML', template: '<?xml version="1.0" encoding="UTF-8"?>\n<config>\n</config>\n' },
  { key: 'md', label: 'Markdown notes', file: 'notes.md', badge: 'Markdown', template: '# Notes\n\n' },
  { key: 'toml', label: 'TOML', file: 'config.toml', badge: 'TOML', template: '[settings]\n' },
  { key: 'ini', label: 'INI / config', file: 'settings.ini', badge: 'INI', template: '[section]\nkey = value\n' },
  { key: 'txt', label: 'Plain text or code', file: 'notes.txt', badge: 'Text', template: '' },
];
const TEXT_EXT = new Set(('txt log csv tsv sh bash zsh fish ps1 bat cmd py rb php pl lua js mjs cjs ts jsx tsx vue svelte rs go java kt kts swift scala ' +
  'c h cc cpp hpp cs m sql graphql html htm css scss sass less svg tf hcl nix gradle properties conf cfg ini toml yaml yml json jsonc xml plist ' +
  'md markdown rst tex pem crt cer key pub csr gitignore gitattributes editorconfig dockerignore npmrc nvmrc dockerfile makefile procfile').split(' '));
function formatOf(name) {
  const n = name.toLowerCase();
  if (n === '.env' || n.startsWith('.env.') || n.endsWith('.env')) return 'env';
  const ext = n.includes('.') ? n.slice(n.lastIndexOf('.') + 1) : n;
  if (ext === 'json' || ext === 'jsonc') return 'json';
  if (ext === 'yaml' || ext === 'yml') return 'yaml';
  if (ext === 'xml' || ext === 'plist' || ext === 'svg') return 'xml';
  if (ext === 'md' || ext === 'markdown') return 'md';
  if (ext === 'toml') return 'toml';
  if (['ini', 'conf', 'cfg', 'properties'].includes(ext)) return 'ini';
  if (TEXT_EXT.has(ext)) return 'txt';
  return null;
}
function badgeOf(key) { return (FORMATS.find((f) => f.key === key) || FORMATS[FORMATS.length - 1]).badge; }

// Returns a short problem description, or '' when the text looks valid.
function validate(fmt, text) {
  if (!text.trim()) return '';
  try {
    if (fmt === 'json') { JSON.parse(text); return ''; }
    if (fmt === 'xml') {
      const doc = new DOMParser().parseFromString(text, 'application/xml');
      const e = doc.getElementsByTagName('parsererror')[0];
      return e ? 'XML: ' + (e.textContent || '').split('\n')[0].slice(0, 160) : '';
    }
    if (fmt === 'env') {
      const seen = new Set(); const lines = text.split('\n');
      for (let i = 0; i < lines.length; i++) {
        const l = lines[i].trim();
        if (!l || l.startsWith('#')) continue;
        const m = /^(export\s+)?([A-Za-z_][A-Za-z0-9_.]*)\s*=/.exec(l);
        if (!m) return `Line ${i + 1}: expected KEY=value`;
        if (seen.has(m[2])) return `Line ${i + 1}: ${m[2]} is defined twice`;
        seen.add(m[2]);
      }
      return '';
    }
    if (fmt === 'yaml') {
      const i = text.split('\n').findIndex((l) => /^\t/.test(l));
      return i >= 0 ? `Line ${i + 1}: YAML can't be indented with tabs` : '';
    }
  } catch (e) { return `${badgeOf(fmt)}: ${String(e.message).replace(/^JSON Parse error:\s*/i, '').replace(/^JSON\.parse:\s*/i, '')}`; }
  return '';
}
function maskLine(fmt, line) {
  if (fmt !== 'env' && fmt !== 'ini' && fmt !== 'toml' && fmt !== 'yaml') return '•'.repeat(Math.min(line.length, 24));
  const m = /^(\s*(?:export\s+)?[^=:#\s][^=:]*?\s*[=:]\s*)(.*)$/.exec(line);
  if (!m || line.trim().startsWith('#') || line.trim().startsWith('[')) return line;
  return m[1] + (m[2] ? '•'.repeat(Math.min(Math.max(m[2].length, 6), 16)) : '');
}

// ---------- toasts & modals ----------
function toast(msg, bad) {
  const t = h('div', { class: 'toast' + (bad ? ' bad' : '') }, msg);
  document.getElementById('toasts').append(t);
  setTimeout(() => t.remove(), bad ? 7000 : 4000);
}
function cap(t) { t = String(t || ''); return t.charAt(0).toUpperCase() + t.slice(1); }
function fail(e) { toast(cap(typeof e === 'string' ? e : (e && e.message) || 'Something went wrong.'), true); }
let modalClose = null;
function openModal(node, onClose) {
  // Replacing one dialog with the next step of the same flow must not run the old one's cancel action.
  if (modalClose) modalClose(true);
  const overlay = h('div', { class: 'overlay', onmousedown: (e) => { if (e.target === overlay) closeModal(); } }, node);
  const key = (e) => { if (e.key === 'Escape') closeModal(); };
  document.addEventListener('keydown', key);
  modalClose = (silent) => { document.removeEventListener('keydown', key); $modal.replaceChildren(); modalClose = null; if (!silent && onClose) onClose(); };
  mount($modal, overlay);
  const f = node.querySelector('input, select, button.primary');
  f && f.focus();
}
function closeModal() { if (modalClose) modalClose(false); }
function confirmModal({ title, body, ok, danger }) {
  return new Promise((resolve) => {
    let done = false;
    const finish = (v) => { if (!done) { done = true; resolve(v); closeModal(); } };
    openModal(h('div', { class: 'modal', role: 'dialog', 'aria-modal': 'true', 'aria-label': title },
      h('h2', {}, title), h('p', {}, body),
      h('div', { class: 'foot' },
        h('button', { class: 'btn big', onclick: () => finish(false) }, 'Cancel'),
        h('button', { class: 'btn big ' + (danger ? 'danger' : 'primary'), onclick: () => finish(true) }, ok))),
    () => { if (!done) { done = true; resolve(false); } });
  });
}

// ---------- app state ----------
const S = { status: null, route: { view: 'home' }, back: [], fwd: [], incoming: null, search: '' };
let renderToken = 0;

async function leaveEditorOk() {
  if (!S.dirty) return true;
  const ok = await confirmModal({ title: 'Discard unsaved changes?', body: 'Your edits to this file have not been saved.', ok: 'Discard changes', danger: true });
  if (ok) S.dirty = false;
  return ok;
}
async function go(route, replace) {
  if (!(await leaveEditorOk())) return;
  if (!replace) { S.back.push(S.route); S.fwd = []; }
  S.route = route; S.search = '';
  render();
}
async function goBack() { if (S.back.length && (await leaveEditorOk())) { S.fwd.push(S.route); S.route = S.back.pop(); render(); } }
async function goFwd() { if (S.fwd.length && (await leaveEditorOk())) { S.back.push(S.route); S.route = S.fwd.pop(); render(); } }

async function refreshStatus() { S.status = await invoke('status'); return S.status; }

async function boot() {
  try { await refreshStatus(); } catch (e) { fail(e); return; }
  try { lockMinutes = (await invoke('get_settings')).lock_minutes; bump(); } catch (e) { /* defaults */ }
  if (!S.status.initialized) return renderSetup();
  if (!S.status.unlocked) return renderUnlock();
  render();
}

// ---------- setup & unlock ----------
function strength(pw) {
  let s = 0;
  if (pw.length >= 12) s += 2; if (pw.length >= 16) s += 1;
  if (/[a-z]/.test(pw) && /[A-Z]/.test(pw)) s += 1; if (/\d/.test(pw)) s += 1; if (/[^\w\s]/.test(pw) || / /.test(pw)) s += 1;
  return Math.min(s, 6);
}
function renderSetup() {
  const name = h('input', { class: 'input', id: 'dev-name', placeholder: "e.g. Ravi's MacBook", maxlength: '60' });
  const pw = h('input', { class: 'input', id: 'pw1', type: 'password', autocomplete: 'new-password' });
  const pw2 = h('input', { class: 'input', id: 'pw2', type: 'password', autocomplete: 'new-password' });
  const bar = h('div', {}); const err = h('div', { class: 'error', id: 'setup-err', 'aria-live': 'polite' });
  pw.addEventListener('input', () => { const s = strength(pw.value); bar.style.width = `${(s / 6) * 100}%`; bar.className = pw.value.length >= 12 && s >= 4 ? 'good' : ''; err.textContent = ''; });
  const btn = h('button', { class: 'btn primary big', type: 'submit' }, 'Create vault');
  const form = h('form', { class: 'auth-card', onsubmit: async (e) => {
    e.preventDefault(); err.textContent = '';
    if (!name.value.trim()) { err.textContent = 'Give this computer a name.'; name.focus(); return; }
    if (pw.value.length < 12) { err.textContent = 'Use at least 12 characters.'; pw.focus(); return; }
    if (pw.value !== pw2.value) { err.textContent = "The passwords don't match."; pw2.focus(); return; }
    btn.disabled = true; btn.textContent = 'Creating…';
    try {
      const phrase = await invoke('init', { name: name.value.trim(), password: pw.value }); pw.value = pw2.value = '';
      await refreshStatus();
      renderPhrase(phrase, { first: true, done: () => { S.takeover = false; render(); } });
    }
    catch (x) { err.textContent = String(x); btn.disabled = false; btn.textContent = 'Create vault'; }
  } },
    h('div', { class: 'logo' }, h('div', { class: 'mark' }, icon('lock')), 'movv'),
    h('h1', {}, 'Set up this computer'),
    h('p', {}, 'movv keeps your files encrypted on this computer and shares them only with devices you approve.'),
    h('div', { class: 'field' }, h('label', { class: 'lbl', for: 'dev-name' }, 'Device name'), name, h('div', { class: 'hint' }, 'Other devices see this name.')),
    h('div', { class: 'field' }, h('label', { class: 'lbl', for: 'pw1' }, 'Vault password'), pw, h('div', { class: 'meter' }, bar), h('div', { class: 'hint' }, 'At least 12 characters. A short sentence works well.')),
    h('div', { class: 'field' }, h('label', { class: 'lbl', for: 'pw2' }, 'Repeat password'), pw2),
    h('div', { class: 'note' }, 'Next you’ll get a 12-word recovery phrase. It’s the only way back in if you forget this password. Nobody else, including us, can open your vault.'),
    err, btn);
  mount($app, h('div', { class: 'auth' }, form));
  name.focus();
}
function renderUnlock(message) {
  const pw = h('input', { class: 'input', id: 'unlock-pw', type: 'password', autocomplete: 'current-password', 'aria-describedby': 'unlock-err' });
  const err = h('div', { class: 'error', id: 'unlock-err', 'aria-live': 'polite' }, message || '');
  const btn = h('button', { class: 'btn primary big', type: 'submit' }, 'Unlock');
  const form = h('form', { class: 'auth-card', onsubmit: async (e) => {
    e.preventDefault(); err.textContent = '';
    if (!pw.value) { err.textContent = 'Enter your password.'; return; }
    btn.disabled = true; btn.textContent = 'Unlocking…';
    try { await invoke('unlock', { password: pw.value }); pw.value = ''; await refreshStatus(); S.route = { view: 'home' }; S.back = []; S.fwd = []; render(); }
    catch (x) { err.textContent = String(x); btn.disabled = false; btn.textContent = 'Unlock'; pw.select(); }
  } },
    h('div', { class: 'logo' }, h('div', { class: 'mark' }, icon('lock')), 'movv'),
    h('h1', {}, 'Unlock your vault'),
    h('p', {}, 'Your files and trusted devices are encrypted with your password.'),
    h('div', { class: 'field' }, h('label', { class: 'lbl', for: 'unlock-pw' }, 'Password'), pw), err, btn,
    S.status && S.status.has_recovery ? h('button', { class: 'linkbtn', type: 'button', onclick: () => renderRecover() }, 'Forgot your password? Use your recovery phrase')
      : h('div', { class: 'hint center' }, 'This vault has no recovery phrase, so a forgotten password can’t be reset.'));
  S.takeover = false;
  mount($app, h('div', { class: 'auth' }, form));
  pw.focus();
}

// ---------- recovery phrase ----------
function logoEl() { return h('div', { class: 'logo' }, h('div', { class: 'mark' }, icon('lock')), 'movv'); }
function pickPositions() {
  const p = new Set(); const a = new Uint32Array(1);
  while (p.size < 3) { crypto.getRandomValues(a); p.add(a[0] % 12); }
  return [...p].sort((x, y) => x - y);
}
// Shows a new phrase full screen. It takes effect when the user says it's saved. opts: { first, done(saved) }
function renderPhrase(phrase, opts) {
  S.takeover = true; closeModal();
  const words = phrase.split(' ');
  const ack = h('input', { type: 'checkbox', id: 'ph-ack' });
  const err = h('div', { class: 'error', 'aria-live': 'polite' });
  const next = h('button', { class: 'btn primary big', disabled: true, onclick: async () => {
    next.disabled = true; next.textContent = 'Saving…';
    try {
      await invoke('recovery_save');
      const had = S.status && S.status.has_recovery;
      await refreshStatus();
      toast(had ? 'New recovery phrase is active. The old one no longer works.' : 'Recovery phrase is active.');
      opts.done(true);
    } catch (x) { err.textContent = cap(x); next.disabled = false; next.textContent = 'Continue'; }
  } }, 'Continue');
  ack.addEventListener('change', () => { next.disabled = !ack.checked; });
  const download = h('button', { class: 'btn', onclick: async () => {
    const path = await T.dialog.save({ defaultPath: 'movv-recovery-phrase.txt', title: 'Save your recovery phrase' });
    if (!path) return;
    try { await invoke('recovery_export', { path }); toast('Saved. Keep that file somewhere only you can reach.'); } catch (e) { fail(e); }
  } }, icon('download', 'sm'), 'Download');
  const copy = h('button', { class: 'btn', onclick: async () => {
    try { await navigator.clipboard.writeText(words.map((w, i) => `${i + 1}. ${w}`).join('\n')); toast('Copied. Paste it where you keep it, then copy something else to clear the clipboard.'); }
    catch (e) { fail('Copy failed. Download the words instead.'); }
  } }, icon('copy', 'sm'), 'Copy');
  const cancel = h('button', { class: 'btn big', onclick: async () => {
    const ok = await confirmModal(opts.first
      ? { title: 'Skip the recovery phrase?', body: 'Without it, a forgotten password means everything in this vault is lost. You can set one up later in Settings.', ok: 'Skip for now', danger: true }
      : { title: 'Cancel the new phrase?', body: 'Nothing changes. Your current recovery phrase, if you have one, keeps working.', ok: 'Cancel new phrase' });
    if (ok) { await invoke('recovery_cancel').catch(() => {}); opts.done(false); } else renderPhrase(phrase, opts);
  } }, opts.first ? 'Skip for now' : 'Cancel');
  mount($app, h('div', { class: 'auth' }, h('div', { class: 'auth-card wide' },
    logoEl(),
    h('h1', {}, opts.first ? 'Save your recovery phrase' : 'Your new recovery phrase'),
    h('p', {}, 'If you forget your password, these 12 words are the only way back into this vault. Download them, copy them, or write them down, and keep them somewhere safe.'),
    h('ol', { class: 'phrase', 'aria-label': 'Recovery phrase, 12 words' }, words.map((w) => h('li', {}, h('span', {}, w)))),
    h('div', { class: 'row' }, download, copy),
    h('div', { class: 'note warnnote' }, h('b', {}, 'Anyone with these words can open your vault. '),
      'Keep them somewhere only you can reach. movv only asks for them on the “Forgot your password?” screen.'),
    !opts.first ? h('div', { class: 'hint' }, 'Your old phrase keeps working until you press Continue.') : null,
    h('label', { class: 'check' }, ack, 'I saved my recovery phrase'),
    err,
    h('div', { class: 'foot' }, cancel, next))));
}
function recoveryStartModal() {
  const pw = h('input', { class: 'input', id: 'rp-pw', type: 'password', autocomplete: 'current-password' });
  const err = h('div', { class: 'error', 'aria-live': 'polite' });
  const btn = h('button', { class: 'btn primary big', type: 'submit' }, 'Continue');
  const has = S.status && S.status.has_recovery;
  openModal(h('form', { class: 'modal', role: 'dialog', 'aria-modal': 'true', 'aria-label': 'Confirm your password', onsubmit: async (e) => {
    e.preventDefault(); err.textContent = '';
    if (!pw.value) { err.textContent = 'Enter your password.'; return; }
    btn.disabled = true; btn.textContent = 'Checking…';
    try {
      const phrase = await invoke('recovery_begin', { password: pw.value }); pw.value = '';
      renderPhrase(phrase, { first: false, done: () => { S.takeover = false; render(); } });
    } catch (x) { err.textContent = cap(x); btn.disabled = false; btn.textContent = 'Continue'; pw.select(); }
  } },
    h('h2', {}, has ? 'Make a new recovery phrase' : 'Set up a recovery phrase'),
    h('p', {}, has ? 'You’ll get 12 new words. Once you confirm them, the old phrase stops working.' : 'You’ll get 12 words that can reset your password if you forget it.', ' Enter your password to continue.'),
    h('div', { class: 'field' }, h('label', { class: 'lbl', for: 'rp-pw' }, 'Vault password'), pw), err,
    h('div', { class: 'foot' }, h('button', { class: 'btn big', type: 'button', onclick: closeModal }, 'Cancel'), btn)));
}
function renderRecover() {
  S.takeover = true;
  const boxes = Array.from({ length: 12 }, (_, i) => h('input', { class: 'input mono', id: `rw-${i}`, autocomplete: 'off', autocapitalize: 'off', spellcheck: 'false', 'aria-label': `Word ${i + 1}` }));
  boxes.forEach((b, i) => b.addEventListener('paste', (e) => {
    const words = (e.clipboardData.getData('text') || '').trim().split(/[\s,]+/).map((w) => w.replace(/^\d+\.?/, '')).filter(Boolean);
    if (words.length > 1) { e.preventDefault(); words.slice(0, 12 - i).forEach((w, k) => { boxes[i + k].value = w.toLowerCase(); }); boxes[Math.min(i + words.length, 11)].focus(); }
  }));
  boxes.forEach((b, i) => b.addEventListener('keydown', (e) => { if (e.key === ' ' && b.value.trim()) { e.preventDefault(); if (boxes[i + 1]) boxes[i + 1].focus(); } }));
  const pw = h('input', { class: 'input', id: 'rc-pw1', type: 'password', autocomplete: 'new-password' });
  const pw2 = h('input', { class: 'input', id: 'rc-pw2', type: 'password', autocomplete: 'new-password' });
  const err = h('div', { class: 'error', 'aria-live': 'polite' });
  const btn = h('button', { class: 'btn primary big', type: 'submit' }, 'Recover vault');
  const form = h('form', { class: 'auth-card wide', onsubmit: async (e) => {
    e.preventDefault(); err.textContent = '';
    const missing = boxes.findIndex((b) => !b.value.trim());
    if (missing >= 0) { err.textContent = `Enter word ${missing + 1}.`; boxes[missing].focus(); return; }
    if (pw.value.length < 12) { err.textContent = 'Choose a new password of at least 12 characters.'; pw.focus(); return; }
    if (pw.value !== pw2.value) { err.textContent = "The new passwords don't match."; pw2.focus(); return; }
    btn.disabled = true; btn.textContent = 'Recovering…';
    try {
      await invoke('recover', { phrase: boxes.map((b) => b.value.trim()).join(' '), password: pw.value });
      boxes.forEach((b) => { b.value = ''; }); pw.value = pw2.value = '';
      S.takeover = false; S.route = { view: 'home' }; S.back = []; S.fwd = [];
      toast('Vault recovered and your new password is set. If anyone else may have seen your phrase, make a new one in Settings.');
      render();
    } catch (x) { err.textContent = cap(x); btn.disabled = false; btn.textContent = 'Recover vault'; }
  } },
    logoEl(), h('h1', {}, 'Recover your vault'),
    h('p', {}, 'Enter your 12-word recovery phrase in order, then choose a new password. You can paste all the words into the first box.'),
    h('fieldset', { class: 'words' }, h('legend', { class: 'sr-only' }, 'Recovery phrase'), boxes.map((b, i) => h('label', { class: 'word' }, h('span', {}, String(i + 1)), b))),
    h('div', { class: 'two' },
      h('div', { class: 'field' }, h('label', { class: 'lbl', for: 'rc-pw1' }, 'New password'), pw),
      h('div', { class: 'field' }, h('label', { class: 'lbl', for: 'rc-pw2' }, 'Repeat new password'), pw2)),
    err,
    h('div', { class: 'foot' }, h('button', { class: 'btn big', type: 'button', onclick: () => renderUnlock() }, 'Back'), btn));
  mount($app, h('div', { class: 'auth' }, form));
  boxes[0].focus();
}
async function lockNow(msg) {
  closeModal(); S.takeover = false; S.incoming = null; S.dirty = false; S.editor = null;
  try { await invoke('lock'); } catch (e) { /* already locked */ }
  renderUnlock(msg);
}

// ---------- shell ----------
function shell(crumbs, actions, body) {
  const st = S.status || {};
  const v = S.route.view;
  const navBtn = (view, ic, label, badge) => h('button', { class: v === view || (view === 'home' && v === 'dir') ? 'active' : '', 'aria-current': v === view ? 'page' : null, onclick: () => go({ view }) },
    icon(ic), label, badge ? h('span', { class: 'badge', 'aria-label': `${badge} waiting` }, badge) : null);
  const side = h('nav', { class: 'side', 'aria-label': 'Main' },
    h('div', { class: 'logo' }, h('div', { class: 'mark' }, icon('lock')), 'movv'),
    h('div', { class: 'nav' },
      h('button', { class: v === 'home' || v === 'dir' || v === 'edit' ? 'active' : '', onclick: () => go({ view: 'home' }) }, icon('home'), 'Home'),
      navBtn('devices', 'shield', 'Trusted devices', S.incoming ? 1 : 0),
      navBtn('audit', 'clock', 'Audit history'),
      navBtn('settings', 'gear', 'Settings')),
    h('div', { class: 'vault-card' },
      h('div', { class: 'row okline' }, h('span', { class: 'dot' }), 'Vault unlocked'),
      h('div', { class: 'hint' }, st.device_name || ''),
      h('div', { class: 'idline', title: st.device_id || '' }, st.device_id ? shortId(st.device_id) : ''),
      h('div', { class: 'hint' }, lockMinutes ? `Locks after ${lockMinutes >= 60 ? lockMinutes / 60 + ' h' : lockMinutes + ' min'} idle` : 'Auto-lock is off'),
      h('button', { class: 'btn', onclick: () => lockNow() }, icon('lock', 'sm'), 'Lock now')));
  const top = h('div', { class: 'topbar' },
    h('div', { class: 'navarrows' },
      h('button', { class: 'iconbtn', 'aria-label': 'Back', disabled: !S.back.length, onclick: goBack }, icon('left')),
      h('button', { class: 'iconbtn', 'aria-label': 'Forward', disabled: !S.fwd.length, onclick: goFwd }, icon('right'))),
    h('nav', { class: 'crumbs', 'aria-label': 'Path' }, crumbs),
    h('div', { class: 'top-actions' }, actions));
  return h('div', { class: 'shell' }, side, h('main', { class: 'main' }, top, h('div', { class: 'content' }, body)));
}
function crumbHome(isHere) {
  return isHere ? h('span', { class: 'here', 'aria-current': 'page' }, 'Home') : h('button', { onclick: () => go({ view: 'home' }) }, icon('home', 'sm'), 'Home');
}
function searchBox(label, onInput) {
  return h('input', { class: 'input', type: 'search', placeholder: label, 'aria-label': label, value: S.search, oninput: (e) => { S.search = e.target.value; onInput(); } });
}

async function render() {
  if (S.takeover) return; // a full-screen step (recovery phrase) is showing
  const token = ++renderToken;
  try {
    await refreshStatus();
    if (!S.status.unlocked) return renderUnlock();
    let node;
    switch (S.route.view) {
      case 'dir': node = await viewDir(S.route.id, S.route.folder || ''); break;
      case 'settings': node = await viewSettings(); break;
      case 'devices': node = await viewDevices(); break;
      case 'audit': node = await viewAudit(); break;
      case 'edit': node = await viewEdit(S.route.id); break;
      default: node = await viewHome();
    }
    if (token !== renderToken) return;
    const active = document.activeElement && document.activeElement.id;
    mount($app, node);
    if (active) { const el = document.getElementById(active); if (el) { el.focus(); if (el.setSelectionRange && el.type === 'search') el.setSelectionRange(el.value.length, el.value.length); } }
  } catch (e) {
    if (String(e).includes('locked')) return renderUnlock();
    if (S.route.view === 'dir') { toast(String(e), true); return go({ view: 'home' }, true); }
    fail(e);
  }
}

// ---------- home ----------
function newDirModal() {
  const name = h('input', { class: 'input', id: 'nd-name', maxlength: '120', placeholder: 'e.g. Family' });
  const err = h('div', { class: 'error' });
  const submit = async (e) => {
    e.preventDefault();
    if (!name.value.trim()) { err.textContent = 'Give the directory a name.'; return; }
    try { const id = await invoke('create_dir', { name: name.value.trim() }); closeModal(); go({ view: 'dir', id }); }
    catch (x) { err.textContent = String(x); }
  };
  openModal(h('form', { class: 'modal', role: 'dialog', 'aria-modal': 'true', 'aria-label': 'New directory', onsubmit: submit },
    h('h2', {}, 'New directory'),
    h('p', {}, 'It stays personal, on this computer only, until you share it with trusted devices.'),
    h('div', { class: 'field' }, h('label', { class: 'lbl', for: 'nd-name' }, 'Name'), name), err,
    h('div', { class: 'foot' }, h('button', { class: 'btn big', type: 'button', onclick: closeModal }, 'Cancel'), h('button', { class: 'btn primary big', type: 'submit' }, 'Create'))));
}
async function sendNow(btn) {
  btn && (btn.disabled = true);
  try {
    const r = await invoke('sync_now');
    const sent = r.reduce((a, x) => a + x.delivered, 0);
    const waiting = r.filter((x) => x.error).map((x) => x.device);
    toast(sent ? `Delivered ${sent} item(s).` + (waiting.length ? ` Still waiting for ${waiting.join(', ')}.` : '') : `Nothing delivered. ${waiting.length ? waiting.join(', ') + ' not reachable right now.' : ''}`);
  } catch (e) { fail(e); }
  render();
}
async function viewHome() {
  const dirs = await invoke('home');
  const q = S.search.trim().toLowerCase();
  const match = (d) => !q || d.name.toLowerCase().includes(q) || d.members.some((m) => m.toLowerCase().includes(q));
  const personal = dirs.filter((d) => d.personal && match(d));
  const shared = dirs.filter((d) => !d.personal && match(d));
  const temp = dirs.reduce((a, d) => a + d.temporary, 0);
  const st = S.status;
  const body = [
    h('div', { class: 'banner' }, icon('lock'), 'Everything here is stored encrypted on this computer. Shared directories sync only with the trusted devices you add.'),
    !st.has_recovery ? h('div', { class: 'banner alert' }, icon('alert'), 'No recovery phrase yet. If you forget your password, your files can’t be recovered.',
      h('button', { class: 'btn small', onclick: recoveryStartModal }, 'Set up now')) : null,
    st.queued ? h('div', { class: 'banner alert' }, icon('send'), `${st.queued} item(s) waiting for ${st.pending_devices} device(s) to come online.`,
      h('button', { class: 'btn small', onclick: (e) => sendNow(e.currentTarget) }, 'Send now')) : null,
    h('section', { 'aria-label': 'Personal' }, h('h2', { class: 'section' }, 'Personal · only you'),
      h('div', { class: 'cards' }, personal.map((d) => h('button', { class: 'card', onclick: () => go({ view: 'dir', id: d.id }) },
        h('div', { class: 'ic' }, icon('lock', 'lg')), h('div', {}, h('div', { class: 't' }, d.name), h('div', { class: 'd' }, `${d.items} items · ${d.is_main ? 'never shared' : 'not shared yet'}`)))),
        temp ? h('div', { class: 'card' }, h('div', { class: 'ic' }, icon('clock', 'lg')), h('div', {}, h('div', { class: 't' }, 'Temporary copies'), h('div', { class: 'd' }, `${temp} received file(s) clear after 7 days unless you keep them`))) : null)),
    h('section', { 'aria-label': 'Shared directories' }, h('h2', { class: 'section' }, 'Shared directories'),
      shared.length ? h('table', { class: 't' },
        h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Name'), h('th', { scope: 'col' }, 'Shared with'), h('th', { scope: 'col' }, 'Items'), h('th', { scope: 'col' }, 'Your role'), h('th', { scope: 'col' }, 'Last activity'))),
        h('tbody', {}, shared.map((d) => h('tr', { class: 'click', tabindex: '0', onclick: () => go({ view: 'dir', id: d.id }), onkeydown: (e) => { if (e.key === 'Enter') go({ view: 'dir', id: d.id }); } },
          h('th', { scope: 'row' }, h('div', { class: 'namecell' }, h('span', { class: 'folder' }, icon('folder')), h('span', {}, d.name))),
          h('td', { class: 'muted' }, d.members.length ? `${d.members.slice(0, 3).join(', ')}${d.members.length > 3 ? ` +${d.members.length - 3}` : ''}` : 'Nobody yet'),
          h('td', { class: 'muted' }, String(d.items)), h('td', {}, roleName[d.role] || '—'), h('td', { class: 'muted' }, d.last_activity ? ago(d.last_activity) : '—')))))
        : h('div', { class: 'empty' }, q ? 'No directories match your search.' : 'No shared directories yet. Create a directory and share it, or share a file or folder from My vault.', q ? null : h('button', { class: 'btn primary', onclick: newDirModal }, icon('plus', 'sm'), 'New directory'))),
  ];
  return shell(crumbHome(true), [searchBox('Search directories', render), h('button', { class: 'btn primary', onclick: newDirModal }, icon('plus', 'sm'), 'New directory')], body);
}

// ---------- directory ----------
function shareModal(d) {
  if (!d.can_invite.length) {
    openModal(h('div', { class: 'modal', role: 'dialog', 'aria-modal': 'true', 'aria-label': 'Add a member' },
      h('h2', {}, 'Add a member'), h('p', {}, 'Every trusted device is already a member. To add someone new, pair with their computer first.'),
      h('div', { class: 'foot' }, h('button', { class: 'btn big', onclick: closeModal }, 'Close'), h('button', { class: 'btn primary big', onclick: () => { closeModal(); go({ view: 'devices' }); } }, 'Pair a device'))));
    return;
  }
  const dev = h('select', { class: 'input', id: 'sh-dev' }, d.can_invite.map((x) => h('option', { value: x.id }, x.name)));
  const role = h('select', { class: 'input', id: 'sh-role' }, h('option', { value: 'viewer' }, 'View only'), h('option', { value: 'editor' }, 'Can edit (add files)'));
  const err = h('div', { class: 'error' });
  openModal(h('form', { class: 'modal', role: 'dialog', 'aria-modal': 'true', 'aria-label': `Share ${d.name}`, onsubmit: async (e) => {
    e.preventDefault();
    try { await invoke('share', { dir: d.id, device: dev.value, role: role.value }); closeModal(); toast('Shared. It will be delivered when that device is online.'); render(); }
    catch (x) { err.textContent = String(x); }
  } },
    h('h2', {}, 'Share “', d.name, '”'),
    h('p', {}, d.personal ? '“' + d.name + '” becomes a shared directory. The device gets it and every file in it.' : 'Only trusted devices are listed. The device gets this directory and every file in it.'),
    h('div', { class: 'field' }, h('label', { class: 'lbl', for: 'sh-dev' }, 'Device'), dev),
    h('div', { class: 'field' }, h('label', { class: 'lbl', for: 'sh-role' }, 'Access'), role), err,
    h('div', { class: 'foot' }, h('button', { class: 'btn big', type: 'button', onclick: closeModal }, 'Cancel'), h('button', { class: 'btn primary big', type: 'submit' }, 'Share'))));
}
// Share a file or folder: copy it into a new shared directory, or into one you already have.
// item: { kind: 'file', id, name } or { kind: 'folder', path, name }
async function shareItemModal(d, item) {
  let targets, devices;
  try { [targets, devices] = await Promise.all([invoke('targets'), invoke('devices')]); } catch (e) { return fail(e); }
  const others = targets.filter((t) => t.id !== d.id);
  const canMove = d.role === 'owner' || d.role === 'editor';
  const isFolder = item.kind === 'folder';
  const base = isFolder ? item.name : (item.name.replace(/\.[^.]+$/, '') || item.name);
  const name = h('input', { class: 'input', id: 'si-name', maxlength: '120', value: base });
  const people = devices.map((dv) => {
    const cb = h('input', { type: 'checkbox', id: `si-p-${dv.id.slice(0, 12)}` });
    const role = h('select', { class: 'input small', 'aria-label': `Access for ${dv.name}` }, h('option', { value: 'viewer' }, 'View only'), h('option', { value: 'editor' }, 'Can edit'));
    return { dv, cb, role, row: h('div', { class: 'person' }, h('label', { class: 'check grow' }, cb, dv.name), role) };
  });
  const tsel = h('select', { class: 'input', id: 'si-target' }, others.map((t) => h('option', { value: t.id },
    t.name + (t.is_main ? ' (only you)' : t.personal ? ' (personal, not shared yet)' : ` (shared with ${t.members})`))));
  const move = canMove ? h('input', { type: 'checkbox', id: 'si-move' }) : null;
  const rNew = h('input', { type: 'radio', name: 'si-mode', value: 'new', checked: true });
  const rOld = h('input', { type: 'radio', name: 'si-mode', value: 'old', disabled: !others.length });
  const secNew = h('div', { class: 'stack' },
    h('div', { class: 'field' }, h('label', { class: 'lbl', for: 'si-name' }, 'Directory name'), name),
    h('div', { class: 'field' }, h('div', { class: 'lbl' }, 'Share with'),
      people.length ? h('div', { class: 'people' }, people.map((p) => p.row))
        : h('div', { class: 'hint' }, 'No trusted devices yet. The directory is created now; pair a device later to share it.')));
  const secOld = h('div', { class: 'field', hidden: true }, h('label', { class: 'lbl', for: 'si-target' }, 'Directory'), tsel,
    h('div', { class: 'hint' }, 'Members of that directory get it on the next sync.'));
  const sync = () => { secNew.hidden = !rNew.checked; secOld.hidden = rNew.checked; };
  rNew.addEventListener('change', sync); rOld.addEventListener('change', sync);
  const err = h('div', { class: 'error', 'aria-live': 'polite' });
  const btn = h('button', { class: 'btn primary big', type: 'submit' }, 'Share');
  const where = d.folder ? folderName(d.folder) : d.name;
  openModal(h('form', { class: 'modal wide', role: 'dialog', 'aria-modal': 'true', 'aria-label': `Share ${item.name}`, onsubmit: async (e) => {
    e.preventDefault(); err.textContent = '';
    const remove = !!(move && move.checked);
    const args = { file: isFolder ? null : item.id, dir: d.id, folder: isFolder ? item.path : null, toFolder: '', remove };
    btn.disabled = true; btn.textContent = remove ? 'Moving…' : 'Copying…';
    try {
      if (rNew.checked) {
        if (!name.value.trim()) throw new Error('Give the new directory a name.');
        const picked = people.filter((p) => p.cb.checked);
        const id = await invoke('create_dir', { name: name.value.trim() });
        const n = await invoke('copy_item', { ...args, toDir: id, keepName: false });
        for (const p of picked) await invoke('share', { dir: id, device: p.dv.id, role: p.role.value });
        closeModal();
        toast(picked.length ? `Shared ${n} file(s) with ${picked.map((p) => p.dv.name).join(', ')}. They get them when their device is online.` : `Copied ${n} file(s) into “${name.value.trim()}”. Share it when you’re ready.`);
        go({ view: 'dir', id });
      } else {
        const t = others.find((x) => x.id === tsel.value);
        const n = await invoke('copy_item', { ...args, toDir: t.id, keepName: true });
        closeModal();
        toast(`${remove ? 'Moved' : 'Copied'} ${isFolder ? `${n} file(s)` : item.name} to “${t.name}”.` + (t.members ? ' Members get it on the next sync.' : ''));
        render();
      }
    } catch (x) { err.textContent = cap(x && x.message ? x.message : x); btn.disabled = false; btn.textContent = 'Share'; }
  } },
    h('h2', {}, 'Share “', item.name, '”'),
    h('p', {}, 'movv makes a separate encrypted copy', isFolder ? ' of this folder and everything in it' : '', '. Editing one copy doesn’t change the other.'),
    h('fieldset', { class: 'modes' }, h('legend', { class: 'lbl' }, 'Put it in'),
      h('label', { class: 'check' }, rNew, 'A new shared directory'),
      h('label', { class: 'check' + (others.length ? '' : ' off') }, rOld, 'A directory I already have')),
    secNew, secOld,
    move ? h('label', { class: 'check' }, move, `Remove it from “${where}” afterwards (move instead of copy)`) : null,
    err,
    h('div', { class: 'foot' }, h('button', { class: 'btn big', type: 'button', onclick: closeModal }, 'Cancel'), btn)));
}
function newFileModal(d) {
  let picked = FORMATS[0];
  const name = h('input', { class: 'input mono', id: 'nf-name', value: picked.file, maxlength: '200', spellcheck: 'false' });
  const err = h('div', { class: 'error' });
  const opts = FORMATS.map((f) => h('label', { class: 'fmt' + (f === picked ? ' on' : '') },
    h('input', { type: 'radio', name: 'nf-fmt', value: f.key, checked: f === picked, onchange: () => {
      const prevDefault = name.value === picked.file || !name.value;
      picked = f; if (prevDefault) name.value = f.file;
      opts.forEach((o) => o.classList.toggle('on', o.querySelector('input').checked));
    } }),
    h('span', { class: 'fmt-badge' }, f.badge), h('span', {}, f.label)));
  openModal(h('form', { class: 'modal wide', role: 'dialog', 'aria-modal': 'true', 'aria-label': 'New file', onsubmit: async (e) => {
    e.preventDefault(); err.textContent = '';
    if (!name.value.trim()) { err.textContent = 'Give the file a name.'; return; }
    try {
      const id = await invoke('create_text', { dir: d.id, folder: d.folder, name: name.value.trim(), content: picked.template });
      closeModal(); go({ view: 'edit', id, dir: d.id });
    } catch (x) { err.textContent = cap(x); }
  } },
    h('h2', {}, 'New file in “', d.folder ? folderName(d.folder) : d.name, '”'),
    h('p', {}, 'Write it here; it is encrypted as you save and never stored unencrypted. Members get each saved version.'),
    h('fieldset', { class: 'fmts' }, h('legend', { class: 'lbl' }, 'Type'), opts),
    h('div', { class: 'field' }, h('label', { class: 'lbl', for: 'nf-name' }, 'File name'), name), err,
    h('div', { class: 'foot' }, h('button', { class: 'btn big', type: 'button', onclick: closeModal }, 'Cancel'), h('button', { class: 'btn primary big', type: 'submit' }, 'Create and edit'))));
}
async function addFiles(d) {
  const picked = await T.dialog.open({ multiple: true, directory: false, title: `Add files to ${d.folder ? folderName(d.folder) : d.name}` });
  if (!picked) return;
  const paths = (Array.isArray(picked) ? picked : [picked]).map((p) => (typeof p === 'string' ? p : p.path));
  toast(`Encrypting ${paths.length} file(s)…`);
  try { const n = await invoke('add_files', { dir: d.id, folder: d.folder, paths }); toast(`Added ${n} file(s).`); } catch (e) { fail(e); }
  render();
}
async function addFolder(d) {
  const picked = await T.dialog.open({ multiple: false, directory: true, title: `Add a folder to ${d.folder ? folderName(d.folder) : d.name}` });
  if (!picked) return;
  const path = typeof picked === 'string' ? picked : picked.path;
  toast('Encrypting the folder and everything in it…');
  try { const n = await invoke('add_folder', { dir: d.id, folder: d.folder, path }); toast(`Added ${n} file(s), keeping their folders.`); } catch (e) { fail(e); }
  render();
}
function newFolderModal(d) {
  const name = h('input', { class: 'input', id: 'nfo-name', maxlength: '120', placeholder: 'e.g. Photos' });
  const err = h('div', { class: 'error' });
  openModal(h('form', { class: 'modal', role: 'dialog', 'aria-modal': 'true', 'aria-label': 'New folder', onsubmit: async (e) => {
    e.preventDefault();
    if (!name.value.trim()) { err.textContent = 'Give the folder a name.'; return; }
    if (name.value.includes('/')) { err.textContent = 'Use a name without "/". Open the folder to make one inside it.'; return; }
    try { const f = await invoke('create_folder', { dir: d.id, folder: joinPath(d.folder, name.value.trim()) }); closeModal(); go({ view: 'dir', id: d.id, folder: f }); }
    catch (x) { err.textContent = cap(x); }
  } },
    h('h2', {}, 'New folder'),
    h('p', {}, 'Inside “', d.folder ? folderName(d.folder) : d.name, '”. Members see it once it has files in it.'),
    h('div', { class: 'field' }, h('label', { class: 'lbl', for: 'nfo-name' }, 'Folder name'), name), err,
    h('div', { class: 'foot' }, h('button', { class: 'btn big', type: 'button', onclick: closeModal }, 'Cancel'), h('button', { class: 'btn primary big', type: 'submit' }, 'Create folder'))));
}
async function exportFile(f) {
  const path = await T.dialog.save({ defaultPath: f.name, title: 'Save a decrypted copy' });
  if (!path) return;
  try { await invoke('export_file', { file: f.id, path }); toast('Saved. That copy is not encrypted.'); } catch (e) { fail(e); }
  render();
}
async function viewDir(id, folder) {
  const d = await invoke('dir', { id, folder });
  const canWrite = d.role === 'owner' || d.role === 'editor';
  const q = S.search.trim().toLowerCase();
  const files = d.files.filter((f) => !q || f.name.toLowerCase().includes(q));
  const subs = d.subfolders.filter((f) => !q || f.name.toLowerCase().includes(q));
  const folderRows = subs.map((f) => h('tr', { class: 'click', tabindex: '0', onclick: () => go({ view: 'dir', id: d.id, folder: f.path }), onkeydown: (e) => { if (e.key === 'Enter') go({ view: 'dir', id: d.id, folder: f.path }); } },
    h('th', { scope: 'row' }, h('div', { class: 'namecell', title: f.name }, h('span', { class: 'folder' }, icon('folder')), h('span', {}, f.name))),
    h('td', { class: 'muted' }, '—'), h('td', { class: 'muted' }, `${f.items} item${f.items === 1 ? '' : 's'}`), h('td', { class: 'muted' }, 'Folder'),
    h('td', {}, h('div', { class: 'actions' }, h('button', { class: 'iconbtn bordered', title: 'Share or copy this folder', 'aria-label': `Share ${f.name}`,
      onclick: (e) => { e.stopPropagation(); shareItemModal(d, { kind: 'folder', path: f.path, name: f.name }); }, onkeydown: (e) => e.stopPropagation() }, icon('send', 'sm'))))));
  const status = (f) => (f.expires_at ? h('span', { class: 'pill warn' }, `Temporary · ${daysLeft(f.expires_at)} days left`) : h('span', { class: 'pill ok' }, 'Kept'));
  const rows = files.map((f) => h('tr', {},
    h('th', { scope: 'row' }, formatOf(f.name)
      ? h('button', { class: 'namecell link', title: `Open ${f.name}`, onclick: () => go({ view: 'edit', id: f.id, dir: d.id }) }, h('span', { class: 'file' }, icon('filetext')), h('span', {}, f.name), f.version > 1 ? h('span', { class: 'ver' }, `v${f.version}`) : null)
      : h('div', { class: 'namecell', title: f.name }, h('span', { class: 'file' }, icon('file')), h('span', {}, f.name))),
    h('td', { class: 'muted' }, f.added_by), h('td', { class: 'muted' }, size(f.size)), h('td', {}, status(f)),
    h('td', {}, h('div', { class: 'actions' },
      formatOf(f.name) ? h('button', { class: 'iconbtn bordered', title: canWrite ? 'Open in editor' : 'View', 'aria-label': `${canWrite ? 'Edit' : 'View'} ${f.name}`, onclick: () => go({ view: 'edit', id: f.id, dir: d.id }) }, icon(canWrite ? 'edit' : 'eye', 'sm')) : null,
      h('button', { class: 'iconbtn bordered', title: 'Share or copy to another directory', 'aria-label': `Share ${f.name}`, onclick: () => shareItemModal(d, { kind: 'file', id: f.id, name: f.name }) }, icon('send', 'sm')),
      h('button', { class: 'iconbtn bordered', title: 'Save a decrypted copy', 'aria-label': `Save a copy of ${f.name}`, onclick: () => exportFile(f) }, icon('download', 'sm')),
      f.expires_at ? h('button', { class: 'iconbtn bordered', title: 'Keep (stop it expiring)', 'aria-label': `Keep ${f.name}`, onclick: async () => { try { await invoke('keep_file', { file: f.id }); toast(`Keeping ${f.name}.`); } catch (e) { fail(e); } render(); } }, icon('pin', 'sm')) : null,
      (canWrite || f.expires_at) ? h('button', { class: 'iconbtn bordered danger', title: 'Delete from this computer', 'aria-label': `Delete ${f.name}`, onclick: async () => {
        if (await confirmModal({ title: `Delete “${f.name}”?`, body: 'It will be removed from this computer and its key destroyed. Copies on other devices are not affected.', ok: 'Delete', danger: true })) {
          try { await invoke('delete_file', { file: f.id }); toast('Deleted.'); } catch (e) { fail(e); } render();
        }
      } }, icon('trash', 'sm')) : null))));
  const members = d.personal ? null : h('aside', { class: 'panel', 'aria-label': 'Members' },
    h('div', { class: 'row' }, h('h2', {}, 'Members'), d.is_owner ? h('button', { class: 'btn small', style: null, onclick: () => shareModal(d) }, icon('plus', 'sm'), 'Add') : null),
    d.members.map((m) => h('div', { class: 'member' },
      h('span', { class: 'dot' + (m.is_me || m.trusted ? '' : ' off') }),
      h('div', { class: 'who' }, h('div', { title: m.label }, m.label), h('div', {}, m.is_me ? 'This computer' : m.trusted ? 'Trusted device' : 'Not paired with you')),
      h('span', { class: 'role' }, roleName[m.role]),
      d.is_owner && !m.is_me ? h('button', { class: 'iconbtn', 'aria-label': `Remove ${m.label}`, onclick: async () => {
        if (await confirmModal({ title: `Remove ${m.label}?`, body: 'They stop getting updates, and their copies are deleted when their device next syncs.', ok: 'Remove', danger: true })) {
          try { await invoke('unshare', { dir: d.id, device: m.id }); toast('Removed.'); } catch (e) { fail(e); } render();
        }
      } }, icon('x', 'sm')) : null)));
  const note = d.is_main ? h('div', { class: 'banner' }, icon('lock'), 'My vault stays encrypted on this computer and is never shared. To share something from it, use the share button on a file or folder.')
    : d.personal ? h('div', { class: 'banner' }, icon('lock'), 'Personal until you share it. Nothing here leaves this computer until you add trusted devices with Share.')
    : !canWrite ? h('div', { class: 'banner' }, icon('users'), 'You have view-only access. Files here come from the owner and editors.') : null;
  const body = [note,
    h('div', { class: 'split' },
      h('section', { class: 'grow', 'aria-label': `Contents of ${d.name}` },
        h('div', { class: 'headrow' }, h('h1', { class: 'title' }, d.folder ? folderName(d.folder) : d.name),
          h('span', { class: 'sub' }, d.folder ? `Folder in ${d.name} · ` : `${d.personal ? 'Personal' : 'Shared'} directory · `, `${d.subfolders.length ? d.subfolders.length + ' folder(s), ' : ''}${d.files.length} file(s)`)),
        (files.length || subs.length) ? h('table', { class: 't fixed' },
          h('colgroup', {}, h('col', {}), h('col', { class: 'c-by' }), h('col', { class: 'c-size' }), h('col', { class: 'c-status' }), h('col', { class: 'c-act' })),
          h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Name'), h('th', { scope: 'col' }, 'Added by'), h('th', { scope: 'col' }, 'Size'), h('th', { scope: 'col' }, 'On this computer'), h('th', { scope: 'col' }, h('span', { class: 'sr-only' }, 'Actions')))),
          h('tbody', {}, folderRows, rows))
          : h('div', { class: 'empty' }, q ? 'Nothing here matches your search.' : canWrite ? 'Empty. Add files or a whole folder, or write a file here: an .env, JSON, YAML, XML, notes or code.' : 'No files yet.',
            canWrite && !q ? h('div', { class: 'row' }, h('button', { class: 'btn', onclick: () => newFileModal(d) }, icon('filetext', 'sm'), 'New file'), h('button', { class: 'btn', onclick: () => addFolder(d) }, icon('folderplus', 'sm'), 'Add a folder'), h('button', { class: 'btn primary', onclick: () => addFiles(d) }, icon('plus', 'sm'), 'Add files')) : null)),
      members)];
  const crumbs = dirCrumbs(d.id, d.name, d.folder, true);
  const actions = [searchBox(`Search in ${d.folder ? folderName(d.folder) : d.name}`, render),
    d.is_owner || d.can_share ? h('button', { class: 'btn', onclick: () => shareModal(d) }, icon('users', 'sm'), 'Share') : null,
    d.folder ? h('button', { class: 'btn', title: 'Share or copy this folder', onclick: () => shareItemModal(d, { kind: 'folder', path: d.folder, name: folderName(d.folder) }) }, icon('send', 'sm'), 'Share folder') : null,
    canWrite ? menuButton('New', 'plus', [{ label: 'Folder', icon: 'folderplus', onclick: () => newFolderModal(d) }, { label: 'File (.env, JSON, notes…)', icon: 'filetext', onclick: () => newFileModal(d) }]) : null,
    canWrite ? menuButton('Add', 'plus', [{ label: 'Files…', icon: 'file', onclick: () => addFiles(d) }, { label: 'A folder…', icon: 'folder', onclick: () => addFolder(d) }], true) : null];
  return shell(crumbs, actions, body);
}

// Home › Directory › folder › folder. The last part is plain text when `last` is true.
function dirCrumbs(id, name, folder, last) {
  const out = [crumbHome(false), h('span', { class: 'sep' }, icon('right', 'sm'))];
  const parts = folder ? folder.split('/') : [];
  const atDir = !parts.length && last;
  out.push(atDir ? h('span', { class: 'here', 'aria-current': 'page', title: name }, name) : h('button', { onclick: () => go({ view: 'dir', id, folder: '' }) }, name));
  let acc = '';
  parts.forEach((p, i) => {
    acc = joinPath(acc, p);
    const path = acc;
    out.push(h('span', { class: 'sep' }, icon('right', 'sm')));
    out.push(i === parts.length - 1 && last ? h('span', { class: 'here', 'aria-current': 'page', title: p }, p) : h('button', { onclick: () => go({ view: 'dir', id, folder: path }) }, p));
  });
  return out;
}

// ---------- editor ----------
async function viewEdit(id) {
  const f = await invoke('read_text', { file: id });
  const fmt = formatOf(f.name) || 'txt';
  const ed = { id, dir: f.dir, folder: f.folder, base: f.version, original: f.content, hidden: fmt === 'env' && f.content.trim().length > 0 };
  S.editor = ed; S.dirty = false;
  const ta = h('textarea', { class: 'code', id: 'editor-text', spellcheck: 'false', autocapitalize: 'off', autocomplete: 'off', wrap: 'off',
    'aria-label': `Contents of ${f.name}`, readonly: !f.can_edit });
  ta.value = f.content;
  const gutter = h('div', { class: 'gutter', 'aria-hidden': 'true' });
  const masked = h('pre', { class: 'code masked', tabindex: '0', 'aria-label': 'Contents with values hidden' });
  const vmsg = h('span', { class: 'vmsg', 'aria-live': 'polite' });
  const counts = h('span', {});
  const saved = h('span', {});
  const verText = h('span', {});
  const notice = h('div', {});
  const saveBtn = h('button', { class: 'btn primary', disabled: true, onclick: () => save() }, 'Save');
  const eyeBtn = h('button', { class: 'btn', onclick: () => { ed.hidden = !ed.hidden; paint(); } });
  const setVer = () => { verText.textContent = `Version ${ed.base}` + (f.edited_by && ed.base === f.version ? ` · last edited by ${f.edited_by}${f.edited_at ? ', ' + ago(f.edited_at) : ''}` : ''); };
  function paint() {
    const lines = ta.value.split('\n');
    gutter.textContent = lines.map((_, i) => i + 1).join('\n');
    counts.textContent = `${lines.length} lines · ${ta.value.length} characters`;
    const dirty = ta.value !== ed.original;
    S.dirty = dirty;
    saveBtn.disabled = !dirty || !f.can_edit;
    saved.textContent = !f.can_edit ? 'View only' : dirty ? 'Unsaved changes' : 'Saved';
    saved.className = dirty ? 'unsaved' : '';
    const problem = validate(fmt, ta.value);
    vmsg.textContent = problem || (['json', 'xml', 'env'].includes(fmt) && ta.value.trim() ? `Valid ${badgeOf(fmt)}` : '');
    vmsg.className = 'vmsg' + (problem ? ' bad' : ' ok');
    masked.textContent = lines.map((l) => maskLine(fmt, l)).join('\n');
    ta.hidden = ed.hidden; masked.hidden = !ed.hidden;
    eyeBtn.replaceChildren(icon(ed.hidden ? 'eye' : 'eyeoff', 'sm'), ed.hidden ? 'Show values' : 'Hide values');
  }
  async function save() {
    if (!f.can_edit || ta.value === ed.original) return;
    saveBtn.disabled = true; saveBtn.textContent = 'Saving…';
    try {
      ed.base = await invoke('save_text', { file: id, content: ta.value, baseVersion: ed.base });
      ed.original = ta.value; f.version = ed.base; f.edited_by = 'You'; f.edited_at = Date.now() / 1000;
      notice.replaceChildren(); setVer(); toast(`Saved ${f.name} (version ${ed.base}).`);
    } catch (e) {
      notice.replaceChildren(h('div', { class: 'banner alert', role: 'alert' }, icon('alert'), cap(e),
        h('button', { class: 'btn small', onclick: () => reloadLatest() }, 'Open latest version')));
    }
    saveBtn.textContent = 'Save'; paint();
  }
  async function reloadLatest() {
    if (S.dirty && !(await confirmModal({ title: 'Open the latest version?', body: 'Your unsaved changes in this window will be lost. Copy them first if you need them.', ok: 'Open latest', danger: true }))) return;
    S.dirty = false; render();
  }
  ed.remoteChanged = (v, by) => {
    if (v <= ed.base) return;
    notice.replaceChildren(h('div', { class: 'banner alert', role: 'status' }, icon('users'), `${by || 'Another device'} saved version ${v} of this file.`,
      h('button', { class: 'btn small', onclick: () => reloadLatest() }, S.dirty ? 'Open latest (discard mine)' : 'Open latest')));
  };
  ta.addEventListener('input', paint);
  ta.addEventListener('scroll', () => { gutter.scrollTop = ta.scrollTop; });
  masked.addEventListener('scroll', () => { gutter.scrollTop = masked.scrollTop; });
  ta.addEventListener('keydown', (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 's') { e.preventDefault(); save(); return; }
    if (e.key === 'Tab' && !e.shiftKey && !ta.readOnly) {
      e.preventDefault();
      const a = ta.selectionStart, b = ta.selectionEnd;
      ta.setRangeText('  ', a, b, 'end'); paint();
    }
  });
  setVer(); paint();
  const body = [
    notice,
    !f.can_edit ? h('div', { class: 'banner' }, icon('users'), 'You have view-only access to this directory, so this file opens read-only.') : null,
    h('div', { class: 'edhead' },
      h('div', {}, h('div', { class: 'row' }, h('h1', { class: 'title' }, f.name), h('span', { class: 'pill gray' }, badgeOf(fmt))), h('div', { class: 'sub' }, verText)),
      h('div', { class: 'row' }, eyeBtn, saveBtn)),
    h('div', { class: 'editor' }, gutter, ta, masked),
    h('div', { class: 'statusbar' }, saved, vmsg, h('span', { class: 'grow' }), counts,
      h('span', { class: 'hint' }, navigator.platform.includes('Mac') ? '⌘S to save' : 'Ctrl+S to save')),
  ];
  const crumbs = [...dirCrumbs(f.dir, f.dir_name, f.folder, false), h('span', { class: 'sep' }, icon('right', 'sm')),
    h('span', { class: 'here', 'aria-current': 'page', title: f.name }, f.name)];
  setTimeout(() => { if (!ed.hidden && f.can_edit) ta.focus(); }, 0);
  return shell(crumbs, [h('button', { class: 'btn', onclick: () => go({ view: 'dir', id: f.dir, folder: f.folder }) }, 'Close')], body);
}

// ---------- trusted devices & pairing ----------
let pairTick = null;
function codeModal(name, error) {
  const boxes = Array.from({ length: 6 }, (_, i) => h('input', { inputmode: 'numeric', maxlength: '1', autocomplete: 'one-time-code', 'aria-label': `Digit ${i + 1}` }));
  const err = h('div', { class: 'error', 'aria-live': 'polite' }, error ? cap(error) : '');
  const submit = h('button', { class: 'btn primary big', type: 'submit' }, 'Confirm and connect');
  boxes.forEach((b, i) => {
    b.addEventListener('input', () => { b.value = b.value.replace(/\D/g, '').slice(-1); err.textContent = ''; if (b.value && boxes[i + 1]) boxes[i + 1].focus(); });
    b.addEventListener('keydown', (e) => { if (e.key === 'Backspace' && !b.value && boxes[i - 1]) boxes[i - 1].focus(); });
    b.addEventListener('paste', (e) => { const t = (e.clipboardData.getData('text') || '').replace(/\D/g, '').slice(0, 6); if (t.length) { e.preventDefault(); t.split('').forEach((c, k) => { boxes[k].value = c; }); boxes[Math.min(t.length, 5)].focus(); } });
  });
  const form = h('form', { class: 'modal', role: 'dialog', 'aria-modal': 'true', 'aria-label': `Enter the code from ${name}`, onsubmit: async (e) => {
    e.preventDefault();
    const code = boxes.map((b) => b.value).join('');
    if (code.length !== 6) { err.textContent = 'Enter all 6 digits.'; return; }
    submit.disabled = true; submit.textContent = 'Checking…';
    try { await invoke('pair_code', { code }); } catch (x) { err.textContent = String(x); submit.disabled = false; submit.textContent = 'Confirm and connect'; }
  } },
    h('div', { class: 'headline' }, h('div', { class: 'halo' }, icon('shield', 'lg')),
      h('div', {}, h('h2', {}, 'Enter the code from ', name), h('p', {}, 'Your request reached their computer. Ask them to read you the 6-digit code on their screen.'))),
    h('fieldset', { class: 'digits', style: null }, h('legend', { class: 'sr-only' }, 'Pairing code'), boxes.slice(0, 3), h('div', { class: 'gap' }), boxes.slice(3)),
    err,
    h('div', { class: 'note' }, 'After this, ', name, ' becomes a trusted device and can reconnect any time without a new code.'),
    h('div', { class: 'foot' }, h('button', { class: 'btn big', type: 'button', onclick: closeModal }, 'Cancel'), submit));
  openModal(form, () => invoke('pair_cancel').catch(() => {}));
  boxes[0].focus();
}
function waitingModal(text) {
  openModal(h('div', { class: 'modal', role: 'dialog', 'aria-modal': 'true', 'aria-label': 'Connecting' },
    h('div', { class: 'row' }, h('div', { class: 'spinner' }), h('h2', {}, 'Connecting…')),
    h('p', {}, text),
    h('div', { class: 'foot' }, h('button', { class: 'btn big', onclick: closeModal }, 'Cancel'))), () => invoke('pair_cancel').catch(() => {}));
}
async function viewDevices() {
  const list = await invoke('devices');
  const st = S.status;
  clearInterval(pairTick); pairTick = null;
  let left;
  if (S.incoming) {
    const r = S.incoming;
    left = h('section', { class: 'request', 'aria-label': 'Connection request' },
      h('div', { class: 'kicker' }, 'NEW CONNECTION REQUEST'),
      h('div', { class: 'who' }, r.name, ' wants to connect'),
      h('div', { class: 'meta' }, 'Device ID ', r.device_id),
      h('div', {}, 'If you are expecting this, read this code to them. If you are not, ignore it and stop pairing.'),
      h('div', { class: 'bigcode', 'aria-label': `Pairing code ${r.code}` }, r.code),
      h('div', { class: 'hint' }, `${r.tries} tries · valid ${r.minutes} minutes`),
      h('div', { class: 'row' }, h('button', { class: 'btn', onclick: async () => { await invoke('close_pairing'); S.incoming = null; toast('Pairing stopped.'); render(); } }, 'Stop pairing')));
  } else {
    const timer = h('span', {});
    let remaining = st.pairing_left;
    if (remaining) {
      timer.textContent = mmss(remaining);
      pairTick = setInterval(() => { remaining -= 1; if (remaining <= 0) { clearInterval(pairTick); render(); } else timer.textContent = mmss(remaining); }, 1000);
    }
    left = h('section', { class: 'idle', 'aria-label': 'Let a device connect' },
      h('h2', {}, 'Let another device connect'),
      h('div', { class: 'hint' }, 'Give them your device ID, then open pairing. When their request arrives, a 6-digit code appears here for you to read to them.'),
      h('div', { class: 'myid' }, h('span', { class: 'mono' }, st.device_id),
        h('button', { class: 'iconbtn', 'aria-label': 'Copy device ID', onclick: async () => { try { await navigator.clipboard.writeText(st.device_id); toast('Device ID copied.'); } catch (e) { fail('Copy failed. Select the ID and copy it.'); } } }, icon('copy', 'sm'))),
      remaining
        ? h('div', { class: 'row' }, h('span', { class: 'pill alert' }, 'Pairing open · ', timer, ' left'), h('button', { class: 'btn', onclick: async () => { await invoke('close_pairing'); render(); } }, 'Stop'))
        : h('div', { class: 'row' }, h('button', { class: 'btn primary', onclick: async () => { try { await invoke('open_pairing'); toast('Pairing is open for 5 minutes.'); } catch (e) { fail(e); } render(); } }, 'Open pairing for 5 minutes')));
  }
  const idInput = h('input', { class: 'input mono', id: 'peer-id', placeholder: 'Paste their device ID', spellcheck: 'false', autocomplete: 'off' });
  const cerr = h('div', { class: 'error' });
  const connect = h('form', { class: 'connect', 'aria-label': 'Connect to another device', onsubmit: async (e) => {
    e.preventDefault(); cerr.textContent = '';
    const id = idInput.value.trim();
    if (!/^[0-9a-f]{64}$/i.test(id)) { cerr.textContent = 'A device ID is 64 letters and numbers.'; return; }
    if (id === st.device_id) { cerr.textContent = "That's this computer's ID."; return; }
    waitingModal('Asking that device to pair. They need to have pairing open in movv.');
    try { await invoke('pair_start', { deviceId: id }); } catch (x) { closeModal(); cerr.textContent = String(x); }
  } },
    h('h2', {}, 'Connect to another device'),
    h('div', { class: 'hint' }, 'Ask them to open pairing first. They will see a code to read to you.'),
    h('label', { class: 'lbl', for: 'peer-id' }, 'Their device ID'), idInput, cerr,
    h('button', { class: 'btn primary big', type: 'submit' }, icon('send', 'sm'), 'Send request'));
  const table = list.length ? h('table', { class: 't' },
    h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Device'), h('th', { scope: 'col' }, 'Device ID'), h('th', { scope: 'col' }, 'Trusted since'), h('th', { scope: 'col' }, 'Waiting to send'), h('th', { scope: 'col' }, h('span', { class: 'sr-only' }, 'Actions')))),
    h('tbody', {}, list.map((d) => h('tr', {},
      h('th', { scope: 'row' }, d.name), h('td', { class: 'mono', title: d.id }, shortId(d.id)), h('td', { class: 'muted' }, date(d.trusted_since)),
      h('td', { class: 'muted' }, d.queued ? `${d.queued} item(s)` : '—'),
      h('td', {}, h('div', { class: 'actions' }, h('button', { class: 'btn small danger', onclick: async () => {
        if (await confirmModal({ title: `Remove ${d.name}?`, body: 'It will be refused from now on, and would need a new 6-digit code to connect again. Directory memberships stay until you change them.', ok: 'Remove device', danger: true })) {
          try { await invoke('untrust', { device: d.id }); toast('Device removed.'); } catch (e) { fail(e); } render();
        }
      } }, 'Remove')))))))
    : h('div', { class: 'empty' }, 'No trusted devices yet. Pair with a family member or colleague to start sharing.');
  const body = [
    h('div', {}, h('h1', { class: 'title' }, 'Trusted devices'), h('div', { class: 'sub' }, 'A device is approved once with a 6-digit code. After that it can reconnect any time. Every other device is refused.')),
    h('div', { class: 'pairgrid' }, left, connect),
    table];
  return shell(h('span', { class: 'here' }, 'Trusted devices'), [], body);
}

// ---------- settings ----------
async function viewSettings() {
  const cfg = await invoke('get_settings');
  const st = S.status;
  const save = async (patch) => {
    const next = { keepRunning: cfg.keep_running, lockMinutes: cfg.lock_minutes, startAtLogin: cfg.start_at_login, ...patch };
    try {
      await invoke('set_settings', next);
      cfg.keep_running = next.keepRunning; cfg.lock_minutes = next.lockMinutes; cfg.start_at_login = next.startAtLogin;
      lockMinutes = next.lockMinutes; bump(); toast('Saved.');
    } catch (e) { fail(e); }
    render();
  };
  const toggle = (id, on, label, hint, onchange) => h('div', { class: 'setting' },
    h('div', {}, h('label', { class: 'lbl', for: id }, label), h('div', { class: 'hint' }, hint)),
    h('input', { type: 'checkbox', class: 'switch', id, role: 'switch', checked: on, onchange: (e) => onchange(e.target.checked) }));
  const lockSel = h('select', { class: 'input', id: 'set-lock', onchange: (e) => save({ lockMinutes: Number(e.target.value) }) },
    [[5, '5 minutes'], [15, '15 minutes'], [30, '30 minutes'], [60, '1 hour'], [240, '4 hours'], [0, 'Never']].map(([v, l]) => h('option', { value: String(v), selected: cfg.lock_minutes === v }, l)));
  const body = [
    h('div', {}, h('h1', { class: 'title' }, 'Settings'), h('div', { class: 'sub' }, 'These settings are for this computer only.')),
    h('section', { class: 'settings', 'aria-label': 'Running in the background' },
      h('h2', {}, 'Running in the background'),
      toggle('set-bg', cfg.keep_running, 'Keep movv running when the window is closed',
        'movv stays in the menu bar (Mac) or system tray (Windows, Linux) so files keep arriving. Use Quit in its menu to stop it.', (v) => save({ keepRunning: v })),
      toggle('set-login', cfg.start_at_login, 'Start movv when I log in', 'It starts in the menu bar or tray. You still unlock it with your password.', (v) => save({ startAtLogin: v }))),
    h('section', { class: 'settings', 'aria-label': 'Security' },
      h('h2', {}, 'Security'),
      h('div', { class: 'setting' },
        h('div', {}, h('label', { class: 'lbl', for: 'set-lock' }, 'Lock the vault after inactivity'),
          h('div', { class: 'hint' }, 'While locked, nothing can be read and movv can’t receive files. To receive while you’re away, choose a longer time.')),
        lockSel),
      h('div', { class: 'setting' },
        h('div', {}, h('div', { class: 'lbl' }, 'Recovery phrase'),
          h('div', { class: 'hint' }, st.has_recovery ? 'Set up. If you forget your password, choose “Forgot your password?” on the unlock screen and enter your 12 words.'
            : 'Not set up. If you forget your password, your files can’t be recovered.')),
        h('button', { class: 'btn' + (st.has_recovery ? '' : ' primary'), onclick: recoveryStartModal }, st.has_recovery ? 'Make a new phrase' : 'Set up'))),
    h('section', { class: 'settings', 'aria-label': 'This device' },
      h('h2', {}, 'This device'),
      h('div', { class: 'setting' }, h('div', {}, h('div', { class: 'lbl' }, 'Name'), h('div', { class: 'hint' }, st.device_name || ''))),
      h('div', { class: 'setting' }, h('div', { class: 'grow' }, h('div', { class: 'lbl' }, 'Device ID'), h('div', { class: 'mono idfull' }, st.device_id || '')),
        h('button', { class: 'iconbtn', 'aria-label': 'Copy device ID', onclick: async () => { try { await navigator.clipboard.writeText(st.device_id); toast('Device ID copied.'); } catch (e) { fail('Copy failed.'); } } }, icon('copy', 'sm'))),
      h('div', { class: 'setting' }, h('div', {}, h('div', { class: 'lbl' }, 'movv version'), h('div', { class: 'hint' }, cfg.version)))),
  ];
  return shell(h('span', { class: 'here' }, 'Settings'), [], body);
}

// ---------- audit ----------
const EVENT_GROUPS = {
  connections: ['pair_request', 'pair_request_refused', 'pair_failed', 'device_trusted', 'device_removed', 'connection_refused'],
  files: ['file_added', 'file_created', 'file_edited', 'file_received', 'file_exported', 'file_kept', 'file_deleted', 'file_copied', 'file_moved', 'folder_copied', 'folder_moved', 'temporary_file_cleared', 'delivered', 'delivery_refused', 'transfer_rejected'],
  sharing: ['folder_created', 'directory_created', 'directory_shared', 'directory_joined', 'directory_updated', 'member_added', 'member_removed', 'removed_from_directory'],
  vault: ['vault_created', 'recovery_phrase_created', 'recovery_phrase_replaced', 'recovery_phrase_exported', 'vault_recovered'],
};
function eventPill(ev) {
  const label = ev.replace(/_/g, ' ').replace(/^./, (c) => c.toUpperCase());
  let cls = 'gray';
  if (['pair_failed', 'connection_refused', 'transfer_rejected', 'delivery_refused', 'pair_request_refused'].includes(ev)) cls = 'bad';
  else if (ev === 'pair_request' || ev === 'vault_recovered' || ev === 'recovery_phrase_replaced') cls = 'alert';
  else if (['device_trusted', 'vault_created', 'delivered', 'file_kept', 'recovery_phrase_created'].includes(ev)) cls = 'ok';
  else if (EVENT_GROUPS.sharing.includes(ev) || ev === 'device_removed') cls = 'perm';
  else if (EVENT_GROUPS.files.includes(ev)) cls = 'info';
  return h('span', { class: 'pill ' + cls }, label);
}
let auditFilter = 'all';
async function viewAudit() {
  const a = await invoke('audit');
  const q = S.search.trim().toLowerCase();
  const rows = a.entries.filter((e) => (auditFilter === 'all' || (EVENT_GROUPS[auditFilter] || []).includes(e.event)) && (!q || e.details.toLowerCase().includes(q) || e.event.includes(q)));
  const sel = h('select', { class: 'input', id: 'audit-type', onchange: (e) => { auditFilter = e.target.value; render(); } },
    [['all', 'All events'], ['connections', 'Connections and pairing'], ['files', 'Files'], ['sharing', 'Sharing'], ['vault', 'Vault and recovery']].map(([v, l]) => h('option', { value: v, selected: auditFilter === v }, l)));
  const body = [
    h('div', { class: 'row spread' }, h('div', {}, h('h1', { class: 'title' }, 'Audit history'), h('div', { class: 'sub' }, 'Every connection, share and change. Each entry is encrypted, signed by this computer and chained to the one before.')),
      h('span', { class: 'pill ' + (a.verified ? 'ok' : 'bad'), style: null }, a.verified ? `Verified · ${a.entries.length} entries` : 'Verification failed')),
    !a.verified ? h('div', { class: 'banner alert', role: 'alert' }, icon('alert'), 'The audit log failed verification: ', a.error || '', '. Someone may have changed or deleted entries.') : null,
    h('div', { class: 'filters' },
      h('div', { class: 'field grow' }, h('label', { class: 'lbl', for: 'audit-search' }, 'Search'), h('input', { class: 'input', id: 'audit-search', type: 'search', placeholder: 'File, device or event', value: S.search, oninput: (e) => { S.search = e.target.value; render(); } })),
      h('div', { class: 'field' }, h('label', { class: 'lbl', for: 'audit-type' }, 'Event'), sel)),
    rows.length ? h('table', { class: 't fixed' },
      h('colgroup', {}, h('col', { class: 'c-time' }), h('col', { class: 'c-ev' }), h('col', {}), h('col', { class: 'c-seq' })),
      h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Time'), h('th', { scope: 'col' }, 'Event'), h('th', { scope: 'col' }, 'Details'), h('th', { scope: 'col' }, '#'))),
      h('tbody', {}, rows.map((e) => h('tr', {}, h('td', { class: 'mono muted' }, stamp(e.time)), h('td', {}, eventPill(e.event)), h('td', { class: 'wrap' }, e.details), h('td', { class: 'muted' }, String(e.seq))))))
      : h('div', { class: 'empty' }, 'No entries match.'),
  ];
  return shell(h('span', { class: 'here' }, 'Audit history'), [h('button', { class: 'btn', onclick: () => render() }, 'Refresh')], body);
}

// ---------- live events from the core ----------
let refreshTimer = null;
function softRefresh() {
  clearTimeout(refreshTimer);
  refreshTimer = setTimeout(async () => {
    if (S.route.view === 'edit' && S.editor) {
      // Never rebuild the editor under someone's typing; tell them a newer version arrived instead.
      try {
        const d = await invoke('dir', { id: S.editor.dir, folder: S.editor.folder || '' });
        const f = d.files.find((x) => x.id === S.editor.id);
        if (f && S.editor.remoteChanged) S.editor.remoteChanged(f.version, f.added_by === 'You' ? null : null);
      } catch (e) { /* directory gone */ }
      return;
    }
    if (!document.querySelector('.overlay')) render();
  }, 300);
}
T.event.listen('movv-event', ({ payload: e }) => {
  switch (e.kind) {
    case 'pair_request':
      S.incoming = e; toast(`${e.name} wants to connect. Open Trusted devices to see the code.`);
      if (S.route.view !== 'devices') go({ view: 'devices' }); else render();
      break;
    case 'pair_succeeded': S.incoming = null; toast(`Paired with ${e.name}. It is now a trusted device.`); render(); break;
    case 'pair_failed': toast(`Pairing with ${e.name} failed: ${cap(e.reason)}`, true); S.incoming = null; render(); break;
    case 'pairing_closed': S.incoming = null; toast(`Pairing ${e.reason}.`, true); render(); break;
    case 'changed': softRefresh(); break;
  }
});
T.event.listen('pair-need-code', ({ payload }) => codeModal(payload.name, payload.error));
T.event.listen('pair-outgoing', ({ payload }) => {
  closeModal();
  if (payload.ok) toast(`Paired with ${payload.name}. You can now share directories with it.`);
  else if (payload.error && !payload.error.includes('cancelled')) toast(cap(payload.error), true);
  render();
});

// ---------- idle auto-lock ----------
let idleTimer = null;
function bump() {
  clearTimeout(idleTimer);
  if (!lockMinutes) return;
  idleTimer = setTimeout(() => {
    if (S.status && S.status.unlocked) lockNow(`Locked after ${lockMinutes} minutes without activity.` + (S.dirty ? ' Unsaved edits were discarded.' : ''));
  }, lockMinutes * 60 * 1000);
}
T.event.listen('vault-locked', () => { S.dirty = false; S.editor = null; closeModal(); renderUnlock('Locked from the menu bar.'); });
['mousemove', 'keydown', 'mousedown', 'wheel'].forEach((ev) => document.addEventListener(ev, bump, { passive: true }));
bump();

window.addEventListener('beforeunload', (e) => { if (S.dirty) { e.preventDefault(); e.returnValue = ''; } });
boot();
