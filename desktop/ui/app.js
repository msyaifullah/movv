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
    else if (k === 'style' && typeof v === 'object') Object.assign(el.style, v); // CSSOM: allowed by the strict CSP
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const kid of kids.flat(Infinity)) {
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
  search: '<circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/>',
  bell: '<path d="M6 16V11a6 6 0 0 1 12 0v5l1.5 2h-15z"/><path d="M10 20.5a2 2 0 0 0 4 0"/>',
  activity: '<path d="M3 12h4l3-8 4 16 3-8h4"/>',
  grid: '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
  inbox: '<path d="M3 13l3-8h12l3 8v6H3z"/><path d="M3 13h5l1 2h6l1-2h5"/>',
  more: '<circle cx="5" cy="12" r="1.3"/><circle cx="12" cy="12" r="1.3"/><circle cx="19" cy="12" r="1.3"/>',
  check: '<path d="M5 12l5 5L20 7"/>',
  key: '<circle cx="8" cy="15" r="4"/><path d="M11 12l9-9M17 6l3 3M15 8l2 2"/>',
  image: '<rect x="3" y="4" width="18" height="16" rx="2"/><circle cx="9" cy="10" r="2"/><path d="M21 17l-5-5-9 8"/>',
  play: '<path d="M8 5v14l11-7z"/>',
  sync: '<path d="M20 11a8 8 0 0 0-14.3-4.9L4 8"/><path d="M4 4v4h4"/><path d="M4 13a8 8 0 0 0 14.3 4.9L20 16"/><path d="M20 20v-4h-4"/>',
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
function menuButton(label, ic, items, primary, up, ariaLabel) {
  const wrap = h('div', { class: 'menuwrap' });
  const list = h('div', { class: 'menu' + (up ? ' up' : '') + (label ? '' : ' right'), role: 'menu', hidden: true });
  const btn = label
    ? h('button', { class: 'btn' + (primary ? ' primary' : ''), 'aria-haspopup': 'menu', 'aria-expanded': 'false' }, icon(ic, 'sm'), label, icon(up ? 'down' : 'down', 'sm'))
    : h('button', { class: 'btn icon', 'aria-haspopup': 'menu', 'aria-expanded': 'false', 'aria-label': ariaLabel || 'More', title: ariaLabel || 'More' }, icon(ic, 'sm'));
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
    logoEl(),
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
    logoEl(),
    h('h1', {}, 'Welcome back'),
    h('p', {}, 'Your vault is locked. Your files and trusted devices are encrypted with your password.'),
    h('div', { class: 'field' }, h('label', { class: 'lbl', for: 'unlock-pw' }, 'Password'), pw), err, btn,
    S.status && S.status.touchid ? h('button', { class: 'btn big', type: 'button', onclick: async (e) => {
      const b = e.currentTarget; err.textContent = ''; b.disabled = true; b.textContent = 'Waiting for Touch ID…';
      try { await invoke('unlock_touchid'); await refreshStatus(); S.route = { view: 'home' }; S.back = []; S.fwd = []; render(); }
      catch (x) { err.textContent = String(x); b.disabled = false; b.textContent = 'Unlock with Touch ID'; }
    } }, 'Unlock with Touch ID') : null,
    S.status && S.status.has_recovery ? h('button', { class: 'linkbtn', type: 'button', onclick: () => renderRecover() }, 'Forgot your password? Use your recovery phrase')
      : h('div', { class: 'hint center' }, 'This vault has no recovery phrase, so a forgotten password can’t be reset.'));
  S.takeover = false;
  mount($app, h('div', { class: 'auth' }, form, h('div', { class: 'authfoot' }, icon('shield', 'sm'), 'End-to-end encrypted. Nothing leaves this computer unencrypted.')));
  pw.focus();
}

// ---------- recovery phrase ----------
function logoEl() { return h('div', { class: 'logo' }, emblem('md'), h('div', {}, h('div', { class: 'lname' }, 'movv'), h('div', { class: 'ltag' }, 'Private file vault'))); }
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
function touchIdModal() {
  const pw = h('input', { class: 'input', id: 'ti-pw', type: 'password', autocomplete: 'current-password' });
  const err = h('div', { class: 'error', 'aria-live': 'polite' });
  const btn = h('button', { class: 'btn primary big', type: 'submit' }, 'Turn on');
  openModal(h('form', { class: 'modal', role: 'dialog', 'aria-modal': 'true', 'aria-label': 'Turn on Touch ID unlock', onsubmit: async (e) => {
    e.preventDefault(); err.textContent = '';
    if (!pw.value) { err.textContent = 'Enter your password.'; return; }
    btn.disabled = true; btn.textContent = 'Turning on…';
    try { await invoke('set_touchid', { on: true, password: pw.value }); pw.value = ''; closeModal(); await refreshStatus(); toast('Touch ID unlock is on.'); render(); }
    catch (x) { err.textContent = cap(x); btn.disabled = false; btn.textContent = 'Turn on'; pw.select(); }
  } },
    h('h2', {}, 'Turn on Touch ID unlock'),
    h('p', {}, 'Anyone whose fingerprint is enrolled on this Mac will be able to unlock the vault here. Your password keeps working. Enter it to continue.'),
    h('div', { class: 'field' }, h('label', { class: 'lbl', for: 'ti-pw' }, 'Vault password'), pw), err,
    h('div', { class: 'foot' }, h('button', { class: 'btn big', type: 'button', onclick: closeModal }, 'Cancel'), btn)));
  pw.focus();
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
  closeModal(); S.takeover = false; if (S.panel) toggleNotices(false); S.incoming = null; S.dirty = false; S.editor = null;
  try { await invoke('lock'); } catch (e) { /* already locked */ }
  renderUnlock(msg);
}

// ---------- layout: sidebar, notification panel, page shells ----------
function hashOf(s) { let x = 0; for (const c of String(s)) x = (x * 31 + c.charCodeAt(0)) >>> 0; return x; }
const DOTS = ['#38BDF8', '#A78BFA', '#FB923C', '#F472B6', '#4ADE80', '#FACC15', '#2DD4BF', '#F87171'];
function dotColor(id) { return DOTS[hashOf(id) % DOTS.length]; }
const AVATARS = ['#1E5B45', '#5B21B6', '#9D174D', '#1E40AF', '#9A3412', '#475569', '#0E7490', '#854D0E'];
function initials(name) {
  const p = String(name || '?').replace(/[^\p{L}\p{N} ]/gu, ' ').trim().split(/\s+/).filter(Boolean);
  return ((p[0] || '?')[0] + (p[1] ? p[1][0] : '')).toUpperCase();
}
function avatar(name, cls) {
  const el = h('span', { class: 'av' + (cls ? ' ' + cls : ''), 'aria-hidden': 'true' }, initials(name));
  el.style.background = name === 'You' ? '#1E5B45' : AVATARS[hashOf(name) % AVATARS.length];
  return el;
}
function dirDot(id) { const s = h('span', { class: 'dot2', 'aria-hidden': 'true' }); s.style.background = dotColor(id); return h('span', { class: 'dotwrap' }, s); }

const TILE = {
  folder: ['#E0F2FE', '#0369A1', 'folder'], pdf: ['#FEE2E2', '#B91C1C', 'PDF'], env: ['#EDE9FE', '#6D28D9', 'ENV'],
  key: ['#EDE9FE', '#6D28D9', 'key'], img: ['#FEF3C7', '#92400E', 'image'], md: ['#E2E8F0', '#334155', 'MD'],
  yaml: ['#DCFCE7', '#166534', 'YML'], json: ['#FFEDD5', '#9A3412', '{ }'], xml: ['#FFEDD5', '#9A3412', 'XML'],
  code: ['#E0E7FF', '#3730A3', '</>'], txt: ['#E2E8F0', '#334155', 'TXT'], ini: ['#E2E8F0', '#334155', 'CFG'],
  toml: ['#E2E8F0', '#334155', 'TOML'], zip: ['#F1F5F9', '#334155', 'ZIP'], media: ['#FCE7F3', '#9D174D', 'play'],
  doc: ['#DBEAFE', '#1E40AF', 'DOC'], sheet: ['#DCFCE7', '#166534', 'XLS'], file: ['#F1F5F9', '#475569', 'file'],
};
const SECRET_EXT = new Set(['pem', 'key', 'p12', 'pfx', 'jks', 'keystore', 'kdbx', 'asc', 'gpg', 'ovpn']);
function extOf(n) { n = n.toLowerCase(); return n.includes('.') ? n.slice(n.lastIndexOf('.') + 1) : ''; }
function tileKind(name) {
  const e = extOf(name); const f = formatOf(name);
  if (f === 'env') return 'env';
  if (SECRET_EXT.has(e)) return 'key';
  if (e === 'pdf') return 'pdf';
  if (['png', 'jpg', 'jpeg', 'gif', 'webp', 'heic', 'bmp', 'tiff', 'svg'].includes(e)) return 'img';
  if (['mp4', 'mov', 'mkv', 'avi', 'mp3', 'wav', 'm4a', 'flac'].includes(e)) return 'media';
  if (['zip', 'tar', 'gz', 'tgz', '7z', 'rar', 'dmg', 'iso'].includes(e)) return 'zip';
  if (['doc', 'docx', 'pages', 'odt', 'rtf'].includes(e)) return 'doc';
  if (['xls', 'xlsx', 'numbers', 'ods', 'csv'].includes(e)) return 'sheet';
  if (f === 'md') return 'md'; if (f === 'yaml') return 'yaml'; if (f === 'json') return 'json'; if (f === 'xml') return 'xml';
  if (f === 'ini') return 'ini'; if (f === 'toml') return 'toml';
  if (f === 'txt') return ['txt', 'log', ''].includes(e) ? 'txt' : 'code';
  return 'file';
}
function isSecret(name) {
  const n = name.toLowerCase();
  return tileKind(name) === 'env' || tileKind(name) === 'key' || /secret|password|passwd|token|credential/.test(n);
}
function tile(kind, size) {
  const [bg, ink, what] = TILE[kind] || TILE.file;
  const el = h('span', { class: 'tile' + (size ? ' ' + size : ''), 'aria-hidden': 'true' }, ICONS[what] ? icon(what) : h('span', { class: 'tl' }, what));
  el.style.background = bg; el.style.color = ink;
  return el;
}
function emblem(cls) {
  const s = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  s.setAttribute('viewBox', '0 0 56 56'); s.setAttribute('class', 'emblem' + (cls ? ' ' + cls : '')); s.setAttribute('aria-hidden', 'true');
  s.innerHTML = '<circle cx="28" cy="28" r="27" class="e1"/><circle cx="28" cy="28" r="20" class="e2"/><circle cx="28" cy="28" r="13" class="e3"/>' +
    '<rect x="23.5" y="27" width="9" height="7.5" rx="1.6" class="e4"/><path d="M25.5 27v-2.2a2.5 2.5 0 0 1 5 0V27" class="e4"/>'; // static markup only
  return s;
}

let SIDE = { dirs: [] };
async function loadSide() { SIDE.dirs = await invoke('home'); return SIDE; }
function mainDirId() { const m = SIDE.dirs.find((d) => d.is_main); return m ? m.id : (SIDE.dirs[0] || {}).id; }
function curDirId() { const r = S.route; return r.view === 'dir' ? r.id : r.view === 'edit' ? r.dir : null; }

function sidebar() {
  const st = S.status || {};
  const v = S.route.view; const cur = curDirId();
  const nav = (on, ic, label, n, onclick, extra) => h('button', { class: 'nav' + (on ? ' on' : ''), 'aria-current': on ? 'page' : null, onclick },
    ic, h('span', { class: 'nl' }, label), n ? h('span', { class: 'n' }, String(n)) : null, extra || null);
  const personal = SIDE.dirs.filter((d) => d.personal).sort((a, b) => (b.is_main - a.is_main) || a.name.localeCompare(b.name));
  const shared = SIDE.dirs.filter((d) => !d.personal).sort((a, b) => a.name.localeCompare(b.name));
  const all = SIDE.dirs.reduce((a, d) => a + d.items, 0);
  const temp = SIDE.dirs.reduce((a, d) => a + d.temporary, 0);
  const unread = st.unread || 0;
  const bell = h('button', { class: 'bell' + (S.panel ? ' on' : ''), id: 'bell', 'aria-label': unread ? `Notifications, ${unread} unread` : 'Notifications', 'aria-expanded': S.panel ? 'true' : 'false', onclick: () => toggleNotices() },
    icon('bell'), unread ? h('span', { class: 'bb' }, unread > 99 ? '99+' : String(unread)) : null);
  return h('nav', { class: 'side', 'aria-label': 'Vaults' },
    h('div', { class: 'brand' }, emblem('sm'), h('span', { class: 'bname' }, 'movv'), bell),
    h('div', { class: 'grp' },
      nav(v === 'all', icon('grid'), 'All items', all, () => go({ view: 'all' })),
      nav(v === 'received', icon('inbox'), 'Received', temp, () => go({ view: 'received' }))),
    h('div', { class: 'grp' }, h('div', { class: 'sec' }, 'Personal'),
      personal.map((d) => nav(cur === d.id, icon(d.is_main ? 'lock' : 'folder'), d.name, d.items, () => go({ view: 'dir', id: d.id })))),
    h('div', { class: 'grp grow' }, h('div', { class: 'sec' }, 'Shared', h('button', { class: 'secbtn', 'aria-label': 'New directory', title: 'New directory', onclick: newDirModal }, icon('plus', 'sm'))),
      shared.length ? shared.map((d) => nav(cur === d.id, dirDot(d.id), d.name, d.items, () => go({ view: 'dir', id: d.id })))
        : h('div', { class: 'sidehint' }, 'Nothing shared yet. Share a file or folder from My vault, or create a directory.')),
    h('div', { class: 'grp' },
      nav(v === 'devices', icon('shield'), 'Trusted devices', '', () => go({ view: 'devices' }), S.incoming ? h('span', { class: 'badge' }, '1') : null),
      nav(v === 'audit', icon('activity'), 'Activity', '', () => go({ view: 'audit' })),
      nav(v === 'settings', icon('gear'), 'Settings', '', () => go({ view: 'settings' }))),
    h('div', { class: 'me' }, avatar(st.device_name || '?', 'md'),
      h('div', { class: 'mi' }, h('div', { class: 'mn', title: st.device_name || '' }, st.device_name || ''),
        h('div', { class: 'ms' }, st.queued
          ? h('button', { class: 'linkish', title: `${st.queued} item(s) waiting for ${st.pending_devices} device(s)`, onclick: (e) => sendNow(e.currentTarget) }, icon('sync', 'xs'), `Send ${st.queued} waiting`)
          : [h('span', { class: 'okdot' }), 'Unlocked'])),
      h('button', { class: 'lockbtn', 'aria-label': 'Lock vault', title: lockMinutes ? `Lock now (locks by itself after ${lockMinutes >= 60 ? lockMinutes / 60 + ' h' : lockMinutes + ' min'} idle)` : 'Lock now', onclick: () => lockNow() }, icon('lock', 'sm'))));
}

// A page with a top bar (title / path and actions), used by editor, devices, activity and settings.
function shell(crumbs, actions, body) {
  const top = h('div', { class: 'topbar' },
    h('div', { class: 'navarrows' },
      h('button', { class: 'iconbtn', 'aria-label': 'Back', disabled: !S.back.length, onclick: goBack }, icon('left')),
      h('button', { class: 'iconbtn', 'aria-label': 'Forward', disabled: !S.fwd.length, onclick: goFwd }, icon('right'))),
    h('nav', { class: 'crumbs', 'aria-label': 'Path' }, crumbs),
    h('div', { class: 'top-actions' }, actions));
  return h('div', { class: 'app' }, sidebar(), h('main', { class: 'main' }, top, h('div', { class: 'content' }, body)));
}
// The three-pane vault layout: sidebar, item list, details.
function shell3(list, detail) { return h('div', { class: 'app' }, sidebar(), list, detail); }
function crumbHome() { return h('button', { onclick: () => go({ view: 'dir', id: mainDirId() }) }, icon('lock', 'sm'), 'My vault'); }
function searchBox(label, onInput, id) {
  return h('label', { class: 'search' }, icon('search', 'sm'), h('span', { class: 'sr-only' }, label),
    h('input', { id: id || 'list-search', type: 'search', placeholder: label, value: S.search, autocomplete: 'off', spellcheck: 'false', oninput: (e) => { S.search = e.target.value; onInput(); } }));
}

async function render() {
  if (S.takeover) return; // a full-screen step (recovery phrase) is showing
  const token = ++renderToken;
  try {
    await refreshStatus();
    if (!S.status.unlocked) return renderUnlock();
    await loadSide();
    if (S.route.view === 'home' || (S.route.view === 'dir' && !S.route.id)) S.route = { view: 'dir', id: mainDirId() };
    let node;
    switch (S.route.view) {
      case 'dir': node = await viewDir(S.route.id, S.route.folder || '', S.route.sel); break;
      case 'all': node = await viewAll(false); break;
      case 'received': node = await viewAll(true); break;
      case 'settings': node = await viewSettings(); break;
      case 'devices': node = await viewDevices(); break;
      case 'audit': node = await viewAudit(); break;
      case 'edit': node = await viewEdit(S.route.id); break;
      default: node = await viewDir(mainDirId(), '', null);
    }
    if (token !== renderToken) return;
    const active = document.activeElement && document.activeElement.id;
    mount($app, node);
    if (S.panel) drawNotices();
    if (active) { const el = document.getElementById(active); if (el) { el.focus(); if (el.setSelectionRange && el.type === 'search') el.setSelectionRange(el.value.length, el.value.length); } }
  } catch (e) {
    if (String(e).includes('locked')) return renderUnlock();
    if (S.route.view === 'dir' || S.route.view === 'edit') { toast(cap(String(e)), true); S.route = { view: 'dir', id: mainDirId() }; return render(); }
    fail(e);
  }
}

// ---------- notifications ----------
const NOTE_LOOK = {
  opened: ['eye', '#E9F2ED', '#1E5B45'], saved: ['download', '#FEF3C7', '#92400E'], delivered: ['check', '#DCFCE7', '#166534'],
  changed: ['edit', '#EDE9FE', '#6D28D9'], added: ['plus', '#E0F2FE', '#0369A1'], expiring: ['clock', '#F1F4F8', '#334155'],
  pairing: ['shield', '#FFEDD5', '#9A3412'], refused: ['alert', '#FEE2E2', '#991B1B'],
};
const NOTE_TABS = { all: null, unread: 'unread', files: ['opened', 'saved', 'delivered', 'changed', 'added', 'expiring'], devices: ['pairing', 'refused'] };
let noteTab = 'all';
function toggleNotices(force) {
  S.panel = force === undefined ? !S.panel : force;
  const b = document.getElementById('bell'); if (b) { b.classList.toggle('on', S.panel); b.setAttribute('aria-expanded', S.panel ? 'true' : 'false'); }
  if (S.panel) drawNotices(); else document.getElementById('panel-root').replaceChildren();
}
function dayLabel(t) {
  const d = new Date(t * 1000), now = new Date(); const y = new Date(now); y.setDate(now.getDate() - 1);
  if (d.toDateString() === now.toDateString()) return 'Today';
  if (d.toDateString() === y.toDateString()) return 'Yesterday';
  return d.toLocaleDateString([], { day: 'numeric', month: 'long' });
}
async function drawNotices() {
  const root = document.getElementById('panel-root');
  let data;
  try { data = await invoke('notices'); } catch (e) { return; }
  if (!S.panel) return;
  const pick = NOTE_TABS[noteTab];
  const items = data.items.filter((n) => !pick || (pick === 'unread' ? !n.read : pick.includes(n.kind)));
  const tabs = [['all', 'All'], ['unread', `Unread${data.unread ? ' ' + data.unread : ''}`], ['files', 'Files'], ['devices', 'Devices']]
    .map(([k, l]) => h('button', { class: 'chip' + (noteTab === k ? ' on' : ''), 'aria-pressed': noteTab === k ? 'true' : 'false', onclick: () => { noteTab = k; drawNotices(); } }, l));
  const open = async (n) => {
    if (!n.read) { try { await invoke('mark_read', { ids: [n.id] }); } catch (e) { /* ignore */ } }
    toggleNotices(false);
    if (n.kind === 'pairing' || n.kind === 'refused') return go({ view: 'devices' });
    if (n.dir) { const f = n.file; return go({ view: 'dir', id: n.dir, folder: '', sel: f ? { t: 'file', id: f } : null }); }
    render();
  };
  const action = (n) => {
    if (n.kind === 'pairing') return h('button', { class: 'btn xs primary', onclick: (e) => { e.stopPropagation(); open(n); } }, 'Show code');
    if (n.kind === 'expiring' && n.file) return h('button', { class: 'btn xs', onclick: async (e) => { e.stopPropagation(); try { await invoke('keep_file', { file: n.file }); await invoke('mark_read', { ids: [n.id] }); toast('Kept. It won’t be removed.'); } catch (x) { fail(x); } drawNotices(); render(); } }, 'Keep file');
    if ((n.kind === 'changed' || n.kind === 'added') && n.file) return h('button', { class: 'btn xs', onclick: (e) => { e.stopPropagation(); open(n); } }, 'Show');
    return null;
  };
  let last = '';
  const rows = [];
  for (const n of items) {
    const day = dayLabel(n.at);
    if (day !== last) { rows.push(h('div', { class: 'nday' }, day)); last = day; }
    const [ic, bg, ink] = NOTE_LOOK[n.kind] || ['bell', '#F1F4F8', '#334155'];
    const ico = h('span', { class: 'nic', 'aria-hidden': 'true' }, icon(ic, 'sm')); ico.style.background = bg; ico.style.color = ink;
    const a = action(n);
    rows.push(h('div', { class: 'nitem' + (n.read ? '' : ' unread') },
      ico,
      h('button', { class: 'nbody', onclick: () => open(n) },
        h('span', { class: 'nt' }, n.title), h('span', { class: 'nd' }, n.detail, ' · ', ago(n.at))),
      a ? h('div', { class: 'nact' }, a) : null,
      n.read ? null : h('span', { class: 'ndot', 'aria-label': 'Unread' })));
  }
  const close = (e) => { if (!panel.contains(e.target) && !(document.getElementById('bell') || {}).contains?.(e.target)) { document.removeEventListener('mousedown', close); toggleNotices(false); } };
  const panel = h('div', { class: 'npanel', role: 'dialog', 'aria-label': 'Notifications' },
    h('div', { class: 'nhead' },
      h('div', { class: 'row' }, h('h2', {}, 'Notifications'),
        h('button', { class: 'linkbtn sm', disabled: !data.unread, onclick: async () => { await invoke('mark_read', { ids: [] }); drawNotices(); render(); } }, 'Mark all as read'),
        h('button', { class: 'iconbtn', 'aria-label': 'Notification settings', title: 'Notification settings', onclick: () => { toggleNotices(false); go({ view: 'settings', tab: 'notifications' }); } }, icon('gear', 'sm')),
        h('button', { class: 'iconbtn', 'aria-label': 'Close', onclick: () => toggleNotices(false) }, icon('x', 'sm'))),
      h('div', { class: 'row wrap' }, tabs)),
    h('div', { class: 'nlist' }, rows.length ? rows : h('div', { class: 'nempty' }, icon('bell'), noteTab === 'unread' ? 'You’re all caught up.' : 'No notifications yet. You’ll see here when your files are delivered, opened or saved, and when devices ask to connect.')),
    data.items.length ? h('div', { class: 'nfoot' }, h('button', { class: 'linkbtn sm', onclick: async () => { if (await confirmModal({ title: 'Clear all notifications?', body: 'They are removed from this list. Your audit history keeps its own record.', ok: 'Clear all' })) { await invoke('clear_notices'); drawNotices(); render(); } } }, 'Clear all')) : null);
  root.replaceChildren(panel);
  document.removeEventListener('mousedown', S.panelClose || (() => {}));
  S.panelClose = close;
  setTimeout(() => document.addEventListener('mousedown', close), 0);
  panel.addEventListener('keydown', (e) => { if (e.key === 'Escape') { toggleNotices(false); const b = document.getElementById('bell'); b && b.focus(); } });
}

// ---------- directories ----------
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
  if (btn) { btn.disabled = true; btn.textContent = 'Sending…'; btn.setAttribute('aria-busy', 'true'); }
  toast('Sending… this can take up to 20 seconds per device if one is offline.');
  try {
    const r = await invoke('sync_now');
    const sent = r.reduce((a, x) => a + x.delivered, 0);
    const failed = r.filter((x) => x.error);
    const why = failed.map((x) => `${x.device}: ${/already sending/i.test(x.error) ? 'already sending in the background' : /offline|timed out|deadline/i.test(x.error) ? 'not reachable (is movv open and unlocked there?)' : x.error}`).join(' · ');
    if (sent) toast(`Delivered ${sent} item(s).` + (failed.length ? ` Still waiting · ${why}` : ''));
    else if (failed.length) fail(`Nothing delivered. ${why}`);
    else toast('Nothing to send.');
  } catch (e) { fail(e); }
  await refreshStatus();
  render();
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
    move ? h('label', { class: 'check' }, move, d.personal
      ? `Remove it from “${where}” afterwards (move instead of copy)`
      : `Remove it from “${where}” afterwards, for every member (move instead of copy)`) : null,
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
      closeModal(); go({ view: 'edit', id, dir: d.id, fresh: true });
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
// ---------- vault views: item list and details ----------
let chip = 'all';
const CHIPS = [['all', 'All'], ['files', 'Files'], ['secrets', 'Secrets'], ['temporary', 'Temporary']];
function chipMatch(f) {
  if (chip === 'secrets') return isSecret(f.name);
  if (chip === 'temporary') return !!f.expires_at;
  return true;
}
function kindLine(d) {
  if (d.is_main) return 'Personal · stays on this computer';
  if (d.personal) return 'Personal · not shared yet';
  const others = d.members.filter((m) => !m.is_me).length;
  const role = d.role === 'owner' ? 'you own it' : d.role === 'editor' ? 'you can edit' : 'view only';
  return `Shared · ${role} · ${others} other device${others === 1 ? '' : 's'}`;
}
function select(sel) { S.route = { ...S.route, sel }; render(); }
function fileRow(f, on, sub) {
  return h('button', { class: 'item' + (on ? ' on' : ''), 'aria-current': on ? 'true' : null, onclick: () => select({ t: 'file', id: f.id, dir: f.dir }) },
    tile(tileKind(f.name)),
    h('span', { class: 'it' }, h('span', { class: 'in' }, f.name), h('span', { class: 'is' }, sub)),
    f.expires_at ? h('span', { class: 'pill warn xs' }, `${daysLeft(f.expires_at)}d left`) : h('span', { class: 'iw' }, ago(f.edited_at || f.added_at)));
}
function listPane({ head, sub, crumbs, rows, empty, foot, counts }) {
  const chips = CHIPS.map(([k, l]) => h('button', { class: 'chip' + (chip === k ? ' on' : ''), 'aria-pressed': chip === k ? 'true' : 'false', onclick: () => { chip = k; render(); } },
    l, counts && counts[k] ? h('span', { class: 'cn' }, String(counts[k])) : null));
  return h('section', { class: 'list', 'aria-label': 'Items' },
    h('div', { class: 'lhead' }, head, sub ? h('div', { class: 'lsub' }, sub) : null, crumbs || null,
      searchBox('Search', render), h('div', { class: 'chips', role: 'group', 'aria-label': 'Show' }, chips)),
    h('div', { class: 'items' }, rows.length ? rows : h('div', { class: 'lempty' }, empty)),
    foot ? h('div', { class: 'lfoot' }, foot) : null);
}

async function viewDir(id, folder, sel) {
  const d = await invoke('dir', { id, folder });
  const canWrite = d.role === 'owner' || d.role === 'editor';
  const q = S.search.trim().toLowerCase();
  const files = d.files.filter((f) => (!q || f.name.toLowerCase().includes(q)) && chipMatch(f));
  const subs = (chip === 'all' || chip === 'files') ? d.subfolders.filter((f) => !q || f.name.toLowerCase().includes(q)) : [];
  const selFile = sel && sel.t === 'file' ? d.files.find((f) => f.id === sel.id) : null;
  const rows = [
    ...subs.map((f) => h('button', { class: 'item', onclick: () => go({ view: 'dir', id: d.id, folder: f.path }) },
      tile('folder'), h('span', { class: 'it' }, h('span', { class: 'in' }, f.name), h('span', { class: 'is' }, `${f.items} item${f.items === 1 ? '' : 's'}`)),
      h('span', { class: 'chev', 'aria-hidden': 'true' }, icon('right', 'sm')))),
    ...files.map((f) => fileRow(f, selFile && selFile.id === f.id, [size(f.size), f.version > 1 ? `v${f.version}` : null, f.added_by].filter(Boolean).join(' · '))),
  ];
  const others = d.members.filter((m) => !m.is_me);
  const head = h('div', { class: 'row' },
    d.personal ? h('span', { class: 'hicon', 'aria-hidden': 'true' }, icon(d.is_main ? 'lock' : 'folder', 'sm')) : dirDot(d.id),
    h('h1', { class: 'ltitle', title: d.name }, d.name),
    others.length ? h('span', { class: 'avs', title: others.map((m) => m.label).join(', ') }, others.slice(0, 4).map((m) => avatar(m.label, 'sm ring'))) : null);
  const parts = d.folder ? d.folder.split('/') : [];
  const crumbs = parts.length ? h('nav', { class: 'lcrumbs', 'aria-label': 'Folder path' },
    h('button', { class: 'iconbtn sm', 'aria-label': 'Up one folder', onclick: () => go({ view: 'dir', id: d.id, folder: parts.slice(0, -1).join('/') }) }, icon('left', 'sm')),
    h('button', { class: 'lc', onclick: () => go({ view: 'dir', id: d.id, folder: '' }) }, d.name),
    parts.map((p, i) => [h('span', { class: 'sep', 'aria-hidden': 'true' }, '/'), i === parts.length - 1 ? h('span', { class: 'lc here', 'aria-current': 'page' }, p)
      : h('button', { class: 'lc', onclick: () => go({ view: 'dir', id: d.id, folder: parts.slice(0, i + 1).join('/') }) }, p)])) : null;
  const counts = { all: d.files.length + d.subfolders.length, secrets: d.files.filter((f) => isSecret(f.name)).length, temporary: d.files.filter((f) => f.expires_at).length };
  const foot = canWrite ? [
    menuButton('Add', 'plus', [{ label: 'Files…', icon: 'file', onclick: () => addFiles(d) }, { label: 'A folder from this computer…', icon: 'folder', onclick: () => addFolder(d) }], true, true),
    menuButton('New', 'edit', [{ label: 'File (.env, JSON, notes…)', icon: 'filetext', onclick: () => newFileModal(d) }, { label: 'Folder', icon: 'folderplus', onclick: () => newFolderModal(d) }], false, true)] : null;
  const empty = q || chip !== 'all' ? 'Nothing here matches.' : canWrite ? 'Empty. Add files or a folder, or write a file here: an .env, JSON, YAML, notes or code.' : 'No files yet.';
  const list = listPane({ head, sub: kindLine(d), crumbs, rows, empty, foot, counts });
  const detail = selFile ? await fileDetail(selFile, d) : d.folder ? folderDetail(d) : dirDetail(d);
  return shell3(list, detail);
}

async function viewAll(temporary) {
  const files = await invoke('all_files', { temporary });
  const q = S.search.trim().toLowerCase();
  const shown = files.filter((f) => (!q || f.name.toLowerCase().includes(q) || f.dir_name.toLowerCase().includes(q)) && chipMatch(f));
  const sel = S.route.sel && S.route.sel.t === 'file' ? files.find((f) => f.id === S.route.sel.id) : null;
  const rows = shown.slice(0, 400).map((f) => fileRow(f, sel && sel.id === f.id, [f.dir_name, f.folder || null, size(f.size)].filter(Boolean).join(' · ')));
  const head = h('div', { class: 'row' }, h('span', { class: 'hicon', 'aria-hidden': 'true' }, icon(temporary ? 'inbox' : 'grid', 'sm')), h('h1', { class: 'ltitle' }, temporary ? 'Received' : 'All items'));
  const counts = { all: files.length, secrets: files.filter((f) => isSecret(f.name)).length, temporary: files.filter((f) => f.expires_at).length };
  const list = listPane({ head, sub: temporary ? `Copies from others are removed after 7 days unless you keep them.` : `${files.length} file${files.length === 1 ? '' : 's'} in all your directories`, rows, counts,
    empty: q || chip !== 'all' ? 'Nothing matches.' : temporary ? 'Nothing received right now.' : 'No files yet. Open My vault to add some.' });
  let detail;
  if (sel) { const d = await invoke('dir', { id: sel.dir, folder: sel.folder }); detail = await fileDetail(d.files.find((x) => x.id === sel.id) || sel, d); }
  else detail = h('section', { class: 'detail' }, h('div', { class: 'dempty' }, emblem('lg'), h('div', { class: 'det' }, 'Select an item'), h('div', { class: 'des' }, temporary ? 'Keep what you want to hold on to. The rest clears by itself.' : 'Search across every directory, or filter by type.')));
  return shell3(list, detail);
}

function card(title, ...kids) { return h('section', { class: 'card', 'aria-label': title }, h('h3', { class: 'ch' }, title), ...kids); }
function kv(k, v) { return h('div', { class: 'kv' }, h('div', { class: 'k' }, k), h('div', { class: 'v' }, v)); }
function check(ok, text, sub) {
  return h('div', { class: 'chk' }, h('span', { class: 'ci ' + (ok ? 'ok' : 'wait'), 'aria-hidden': 'true' }, icon(ok ? 'check' : 'clock', 'sm')),
    h('div', {}, h('div', { class: 'ct' }, text), sub ? h('div', { class: 'cs' }, sub) : null));
}
function detailHead(t, name, sub, actions) {
  return h('div', { class: 'dhead' }, t, h('div', { class: 'dtitle' }, h('h2', { title: name }, name), h('div', { class: 'dsub' }, sub)), h('div', { class: 'dact' }, actions));
}
function memberRows(d, manage) {
  return d.members.map((m) => h('div', { class: 'member' }, avatar(m.is_me ? 'You' : m.label),
    h('div', { class: 'who' }, h('div', { class: 'wn' }, m.is_me ? 'You' : m.label), h('div', { class: 'ws' }, m.is_me ? 'This computer' : m.trusted ? 'Trusted device' : 'Not paired with you · gets files through the owner')),
    h('span', { class: 'role' }, roleName[m.role]),
    manage && !m.is_me ? h('button', { class: 'iconbtn sm', 'aria-label': `Remove ${m.label}`, title: 'Remove', onclick: async () => {
      if (await confirmModal({ title: `Remove ${m.label}?`, body: 'They stop getting updates, and their copies are deleted when their device next syncs.', ok: 'Remove', danger: true })) {
        try { await invoke('unshare', { dir: d.id, device: m.id }); toast('Removed.'); } catch (e) { fail(e); } render();
      }
    } }, icon('x', 'sm')) : null));
}

async function fileDetail(f, d) {
  const fmt = formatOf(f.name);
  const canWrite = d.role === 'owner' || d.role === 'editor';
  const kindT = tileKind(f.name);
  const where = [d.name, f.folder || null].filter(Boolean).join(' / ');
  const more = [];
  if (f.expires_at) more.push({ label: 'Keep (stop it being removed)', icon: 'pin', onclick: async () => { try { await invoke('keep_file', { file: f.id }); toast(`Keeping ${f.name}.`); } catch (e) { fail(e); } render(); } });
  // In a shared directory you can edit, deleting removes it for every member.
  const forAll = canWrite && !d.personal;
  if (canWrite || f.expires_at) more.push({ label: forAll ? 'Delete for everyone' : 'Delete from this computer', icon: 'trash', onclick: async () => {
    const body = forAll
      ? `It will be removed from ${d.name} on every member's device when they next connect, and its key destroyed. Saved copies outside movv are not affected.`
      : 'It will be removed from this computer and its key destroyed. Copies on other devices are not affected.';
    if (await confirmModal({ title: `Delete “${f.name}”?`, body, ok: forAll ? 'Delete for everyone' : 'Delete', danger: true })) {
      try { await invoke('delete_file', { file: f.id }); toast('Deleted.'); S.route = { ...S.route, sel: null }; } catch (e) { fail(e); } render();
    }
  } });
  const actions = [
    fmt ? h('button', { class: 'btn primary', onclick: () => go({ view: 'edit', id: f.id, dir: f.dir }) }, icon(canWrite ? 'edit' : 'eye', 'sm'), canWrite ? 'Edit' : 'Open')
      : h('button', { class: 'btn primary', onclick: () => exportFile(f) }, icon('download', 'sm'), 'Save a copy'),
    h('button', { class: 'btn', onclick: () => shareItemModal(d, { kind: 'file', id: f.id, name: f.name }) }, icon('send', 'sm'), 'Share'),
    fmt ? h('button', { class: 'btn', onclick: () => exportFile(f) }, icon('download', 'sm'), 'Save a copy') : null,
    more.length ? menuButton('', 'more', more, false, false, 'More actions') : null];
  const body = [];
  if (fmt) body.push(await textCard(f, fmt));
  const others = d.members.filter((m) => !m.is_me);
  const delivered = f.mine && f.recipients > 0 ? Math.min(f.delivered, f.recipients) : 0;
  body.push(h('div', { class: 'cards' },
    card('Details', h('div', { class: 'kvs' },
      kv('Size', size(f.size)), kv('Type', fmt ? `${badgeOf(fmt)} text` : (extOf(f.name) || 'file').toUpperCase()),
      kv('Added by', f.added_by), kv('Added', stamp(f.added_at)),
      kv('Version', f.version > 1 ? `${f.version} · ${f.edited_by || ''}` : '1'),
      kv('On this computer', f.expires_at ? h('span', { class: 'warnt' }, `Temporary · ${daysLeft(f.expires_at)} days left`) : h('span', { class: 'okt' }, 'Kept')))),
    card('Protection',
      check(true, 'Encrypted with its own key', 'Never stored unencrypted on this computer'),
      f.signed ? check(true, 'Signature verified', `Signed by ${f.author}, so nobody changed it on the way`) : check(false, 'Not signed yet', 'Signed when it’s next saved'),
      d.personal ? check(true, 'Stays on this computer', 'Personal: never sent to other devices')
        : f.mine ? check(delivered >= f.recipients, f.recipients ? `Delivered to ${delivered} of ${f.recipients} device${f.recipients === 1 ? '' : 's'}` : 'No devices to deliver to yet', delivered >= f.recipients ? 'Every device you share with has this version' : 'The rest get it when they’re online')
          : check(true, `Received from ${f.author}`, 'You’ll keep this version until a newer one arrives')),
    !d.personal ? card(`Shared with ${others.length} device${others.length === 1 ? '' : 's'}`, memberRows(d, false)) : null,
    activityCard(f)));
  return h('section', { class: 'detail', 'aria-label': `Details of ${f.name}` },
    detailHead(tile(kindT, 'xl'), f.name, [where, f.version > 1 ? `version ${f.version}` : null, f.edited_by && f.edited_at ? `edited by ${f.edited_by} ${ago(f.edited_at)}` : null].filter(Boolean).join(' · '), actions),
    h('div', { class: 'dbody' }, body));
}

function activityCard(f) {
  const box = h('div', { class: 'acts' }, h('div', { class: 'hint' }, 'Loading…'));
  invoke('file_activity', { file: f.id }).then((list) => {
    box.replaceChildren(...(list.length ? list.map((e) => h('div', { class: 'act' }, eventIcon(e.event), h('span', { class: 'at' }, e.details), h('span', { class: 'aw' }, ago(e.time))))
      : [h('div', { class: 'hint' }, 'Nothing yet.')]));
  }).catch(() => box.replaceChildren(h('div', { class: 'hint' }, 'Couldn’t load activity.')));
  return card('Recent activity', box);
}
function eventIcon(ev) {
  const m = { file_received: 'download', receipt: 'eye', delivered: 'send', file_edited: 'edit', file_updated: 'edit', file_added: 'plus', file_created: 'plus', file_exported: 'download', file_kept: 'pin', file_copied: 'copy', file_moved: 'copy' };
  return h('span', { class: 'aic', 'aria-hidden': 'true' }, icon(m[ev] || 'clock', 'xs'));
}

// .env files as a list of variables (like a password manager's fields); other text as a short preview.
async function textCard(f, fmt) {
  let t;
  try { t = await invoke('read_text', { file: f.id }); } catch (e) { return card('Contents', h('div', { class: 'hint' }, cap(e))); }
  if (fmt === 'env') {
    const vars = [];
    t.content.split('\n').forEach((line) => {
      const m = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.]*)\s*=\s*(.*)$/.exec(line);
      if (m && !line.trim().startsWith('#')) vars.push({ k: m[1], v: m[2].replace(/^(['"])(.*)\1$/, '$2') });
    });
    let all = false;
    const shown = new Set();
    const rows = h('div', { class: 'vars' });
    const paint = () => rows.replaceChildren(...vars.map((x, i) => {
      const vis = all || shown.has(i);
      return h('div', { class: 'var' },
        h('div', { class: 'vk', title: x.k }, x.k),
        h('div', { class: 'vv' + (vis ? '' : ' masked') }, vis ? (x.v || '(empty)') : '•'.repeat(Math.min(Math.max(x.v.length, 8), 22))),
        h('button', { class: 'iconbtn sm', 'aria-label': `${vis ? 'Hide' : 'Show'} ${x.k}`, title: vis ? 'Hide' : 'Show', onclick: () => { if (shown.has(i)) shown.delete(i); else shown.add(i); paint(); } }, icon(vis ? 'eyeoff' : 'eye', 'sm')),
        h('button', { class: 'iconbtn sm', 'aria-label': `Copy ${x.k}`, title: 'Copy value', onclick: async () => { try { await invoke('copy_secret', { text: x.v }); toast(`${x.k} copied. It’s cleared from the clipboard in 30 seconds.`); } catch (e) { fail(e); } } }, icon('copy', 'sm')));
    }));
    paint();
    const problem = validate('env', t.content);
    const allBtn = h('button', { class: 'btn xs', onclick: () => { all = !all; shown.clear(); allBtn.replaceChildren(icon(all ? 'eyeoff' : 'eye', 'xs'), all ? 'Hide all' : 'Show all'); paint(); } }, icon('eye', 'xs'), 'Show all');
    return h('section', { class: 'card wide', 'aria-label': 'Variables' },
      h('div', { class: 'row' }, h('h3', { class: 'ch' }, `${vars.length} variable${vars.length === 1 ? '' : 's'}`),
        h('span', { class: 'pill ' + (problem ? 'bad' : 'ok') + ' xs' }, problem ? 'Check format' : 'Valid .env'),
        h('span', { class: 'grow' }), allBtn,
        h('button', { class: 'btn xs', onclick: async () => { try { await invoke('copy_secret', { text: t.content }); toast('File copied. It’s cleared from the clipboard in 30 seconds.'); } catch (e) { fail(e); } } }, icon('copy', 'xs'), 'Copy file')),
      vars.length ? rows : h('div', { class: 'hint' }, 'No variables yet. Edit the file to add KEY=value lines.'),
      h('div', { class: 'hint row' }, icon('clock', 'xs'), 'Copied values are cleared from the clipboard after 30 seconds.'));
  }
  const lines = t.content.split('\n');
  const masked = ['ini', 'toml', 'yaml'].includes(fmt);
  const pre = h('pre', { class: 'preview' }, lines.slice(0, 14).map((l) => (masked ? maskLine(fmt, l) : l)).join('\n') + (lines.length > 14 ? '\n…' : ''));
  return h('section', { class: 'card wide', 'aria-label': 'Preview' },
    h('div', { class: 'row' }, h('h3', { class: 'ch' }, 'Preview'), masked ? h('span', { class: 'hint' }, 'Values hidden') : null, h('span', { class: 'grow' }),
      h('span', { class: 'hint' }, `${lines.length} lines`)), pre);
}

function dirDetail(d) {
  const canShare = d.is_owner || d.can_share;
  const others = d.members.filter((m) => !m.is_me);
  const t = d.personal ? h('span', { class: 'tile xl dirtile', 'aria-hidden': 'true' }, icon(d.is_main ? 'lock' : 'folder')) : (() => { const x = h('span', { class: 'tile xl dirtile', 'aria-hidden': 'true' }, icon('users')); x.style.background = dotColor(d.id); x.style.color = '#12161C'; return x; })();
  const body = [];
  if (d.is_main) body.push(h('div', { class: 'note-card' }, icon('lock'), h('div', {}, h('b', {}, 'Only on this computer. '), 'My vault is never shared. To share something in it, select a file and choose Share, or open a folder and choose Share folder. A separate encrypted copy is sent; this one stays here.')));
  else if (d.personal) body.push(h('div', { class: 'note-card' }, icon('lock'), h('div', {}, h('b', {}, 'Personal until you share it. '), 'Nothing here leaves this computer until you add trusted devices with Share.')));
  else if (d.role === 'viewer') body.push(h('div', { class: 'note-card' }, icon('eye'), h('div', {}, h('b', {}, 'View only. '), 'Files here come from the owner and editors. Received files are temporary until you keep them.')));
  body.push(h('div', { class: 'cards' },
    !d.personal ? card(`Members · ${d.members.length}`, memberRows(d, d.is_owner), d.is_owner ? h('button', { class: 'btn', onclick: () => shareModal(d) }, icon('plus', 'sm'), 'Add a device') : null) : null,
    card('About', h('div', { class: 'kvs' }, kv('Items', `${d.files.length} file${d.files.length === 1 ? '' : 's'}, ${d.subfolders.length} folder${d.subfolders.length === 1 ? '' : 's'}`),
      kv('Your role', roleName[d.role] || '—'), kv('Stored', 'Encrypted on this computer'), kv('Syncs with', d.personal ? 'Nobody' : `${others.length} device${others.length === 1 ? '' : 's'}`))),
    h('section', { class: 'card tipcard', 'aria-label': 'Tip' }, h('div', { class: 'dempty sm' }, emblem(), h('div', { class: 'des' }, 'Select an item to see who has it, its signature and its history.')))));
  return h('section', { class: 'detail', 'aria-label': `About ${d.name}` },
    detailHead(t, d.name, kindLine(d), [canShare ? h('button', { class: 'btn primary', onclick: () => shareModal(d) }, icon('users', 'sm'), d.personal ? 'Share directory' : 'Add a device') : null,
      d.is_main ? null : menuButton('', 'more', [dirDeleteItem(d)], false, false, 'More actions')]),
    h('div', { class: 'dbody' }, body));
}
function dirDeleteItem(d) {
  const leaving = !d.personal && d.role !== 'owner';
  const n = d.files.length + d.subfolders.length;
  const others = d.members.filter((m) => !m.is_me).length;
  return { label: leaving ? 'Leave directory' : 'Delete directory', icon: 'trash', onclick: async () => {
    const ok = await confirmModal(leaving
      ? { title: `Leave “${d.name}”?`, body: 'Your copies of its files are removed from this computer and their keys destroyed. The owner is told, and you stop getting updates. They can add you again later.', ok: 'Leave directory', danger: true }
      : !d.personal && others
        ? { title: `Delete “${d.name}” for everyone?`, body: `It’s removed from this computer now, and each of the ${others} other device${others === 1 ? '' : 's'} removes its copy when it next connects. This can’t be undone. Copies someone saved outside movv aren’t affected.`, ok: 'Delete for everyone', danger: true }
        : { title: `Delete “${d.name}”?`, body: `It and everything in it are removed from this computer and their keys destroyed. This can’t be undone.`, ok: 'Delete directory', danger: true });
    if (!ok) return;
    try { await invoke('delete_dir', { dir: d.id }); toast(leaving ? `Left ${d.name}.` : `Deleted ${d.name}.`); S.route = { view: 'dir', id: mainDirId() }; } catch (e) { fail(e); }
    render();
  } };
}
function folderDetail(d) {
  const n = d.files.length + d.subfolders.length;
  const canWrite = d.role === 'owner' || d.role === 'editor';
  return h('section', { class: 'detail', 'aria-label': `About ${folderName(d.folder)}` },
    detailHead(tile('folder', 'xl'), folderName(d.folder), `Folder in ${d.name} · ${n} item${n === 1 ? '' : 's'}`,
      [h('button', { class: 'btn primary', onclick: () => shareItemModal(d, { kind: 'folder', path: d.folder, name: folderName(d.folder) }) }, icon('send', 'sm'), 'Share folder'),
        canWrite ? menuButton('', 'more', [{ label: 'Delete folder', icon: 'trash', onclick: async () => {
          const name = folderName(d.folder);
          const everyone = !d.personal ? ` from ${d.name} on every member's device when they next connect` : ' from this computer';
          const ok = await confirmModal({ title: `Delete “${name}”?`, body: n ? `The folder and its ${n} item${n === 1 ? '' : 's'} are removed${everyone}, and their keys destroyed.` : `The empty folder is removed${everyone}.`, ok: 'Delete folder', danger: true });
          if (!ok) return;
          try { await invoke('delete_folder', { dir: d.id, folder: d.folder }); toast(`Deleted ${name}.`); S.route = { view: 'dir', id: d.id, folder: d.folder.split('/').slice(0, -1).join('/') }; } catch (e) { fail(e); }
          render();
        } }], false, false, 'More actions') : null]),
    h('div', { class: 'dbody' }, h('div', { class: 'dempty' }, emblem('lg'), h('div', { class: 'det' }, 'Select an item'), h('div', { class: 'des' }, 'Or share the whole folder: a separate encrypted copy goes to the devices you choose.'))));
}

// Directory › folder › folder, as buttons. The last part is plain text when `last` is true.
function dirCrumbs(id, name, folder, last) {
  const out = [h('button', { onclick: () => go({ view: 'dir', id, folder: '' }) }, name)];
  const parts = folder ? folder.split('/') : [];
  let acc = '';
  parts.forEach((p, i) => {
    acc = joinPath(acc, p); const path = acc;
    out.push(h('span', { class: 'sep' }, icon('right', 'sm')));
    out.push(i === parts.length - 1 && last ? h('span', { class: 'here', 'aria-current': 'page', title: p }, p) : h('button', { onclick: () => go({ view: 'dir', id, folder: path }) }, p));
  });
  return out;
}

// ---------- editor ----------
async function viewEdit(id) {
  const f = await invoke('read_text', { file: id });
  const fmt = formatOf(f.name) || 'txt';
  const ed = { id, dir: f.dir, folder: f.folder, base: f.version, original: f.content, hidden: fmt === 'env' && f.content.trim().length > 0 && !S.route.fresh };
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
  const [list, dirs] = [await invoke('devices'), SIDE.dirs];
  const st = S.status;
  clearInterval(pairTick); pairTick = null;
  const q = S.search.trim().toLowerCase();
  // Which directories each device is in, from the directory views we already have.
  const shares = {};
  await Promise.all(dirs.filter((d) => !d.personal).map(async (d) => {
    try { const v = await invoke('dir', { id: d.id, folder: '' }); v.members.forEach((m) => { if (!m.is_me) (shares[m.id] = shares[m.id] || []).push(d.name); }); } catch (e) { /* skip */ }
  }));
  const cards = list.filter((d) => !q || d.name.toLowerCase().includes(q)).map((d) => h('section', { class: 'card dev', 'aria-label': d.name },
    h('div', { class: 'row' }, avatar(d.name, 'lg'),
      h('div', { class: 'grow' }, h('div', { class: 'dn' }, d.name), h('div', { class: 'ds mono', title: d.id }, shortId(d.id))),
      menuButton('', 'more', [{ label: 'Copy device ID', icon: 'copy', onclick: async () => { try { await navigator.clipboard.writeText(d.id); toast('Device ID copied.'); } catch (e) { fail(e); } } },
        { label: 'Remove this device', icon: 'trash', onclick: async () => {
          if (await confirmModal({ title: `Remove ${d.name}?`, body: 'It will be refused from now on, and would need a new 6-digit code to connect again. Directory memberships stay until you change them.', ok: 'Remove device', danger: true })) {
            try { await invoke('untrust', { device: d.id }); toast('Device removed.'); } catch (e) { fail(e); } render();
          }
        } }], false, false, `Options for ${d.name}`)),
    h('div', { class: 'devline' }, icon('shield', 'xs'), `Trusted since ${date(d.trusted_since)}`),
    h('div', { class: 'devline' }, icon('users', 'xs'), (shares[d.id] || []).length ? `Shares ${shares[d.id].join(', ')}` : 'No shared directories yet'),
    d.queued ? h('div', { class: 'devline warnt' }, icon('send', 'xs'), `${d.queued} item${d.queued === 1 ? '' : 's'} waiting until it’s online`) : h('div', { class: 'devline okt' }, icon('check', 'xs'), 'Up to date')));
  let side;
  if (S.incoming) {
    const r = S.incoming;
    side = h('section', { class: 'card request', 'aria-label': 'Connection request' },
      h('div', { class: 'kicker' }, 'New connection request'),
      h('div', { class: 'row' }, avatar(r.name, 'lg'), h('div', {}, h('div', { class: 'dn' }, r.name), h('div', { class: 'ds mono', title: r.device_id }, shortId(r.device_id)))),
      h('p', {}, 'Expecting this? Read them this code. If not, stop pairing.'),
      h('div', { class: 'bigcode', 'aria-label': `Pairing code ${r.code}` }, r.code.replace(' ', '').split('').map((c, i) => [i === 3 ? h('span', { class: 'gap' }) : null, h('span', { class: 'digit' }, c)])),
      h('div', { class: 'hint row' }, icon('clock', 'xs'), `${r.tries} tries · valid ${r.minutes} minutes`),
      h('button', { class: 'btn', onclick: async () => { await invoke('close_pairing'); S.incoming = null; toast('Pairing stopped.'); render(); } }, 'Stop pairing'));
  } else {
    const timer = h('span', {});
    let remaining = st.pairing_left;
    if (remaining) {
      timer.textContent = mmss(remaining);
      pairTick = setInterval(() => { remaining -= 1; if (remaining <= 0) { clearInterval(pairTick); render(); } else timer.textContent = mmss(remaining); }, 1000);
    }
    side = h('section', { class: 'card', 'aria-label': 'Let a device connect' },
      h('h2', { class: 'ch' }, 'Let a device connect'),
      h('p', { class: 'hint' }, 'Send them your device ID, then open pairing. When their request arrives, a 6-digit code appears here to read to them.'),
      h('div', { class: 'myid' }, h('span', { class: 'mono' }, st.device_id),
        h('button', { class: 'iconbtn sm', 'aria-label': 'Copy your device ID', onclick: async () => { try { await navigator.clipboard.writeText(st.device_id); toast('Device ID copied.'); } catch (e) { fail('Copy failed. Select the ID and copy it.'); } } }, icon('copy', 'sm'))),
      remaining
        ? h('div', { class: 'row' }, h('span', { class: 'pill alert' }, 'Pairing open · ', timer, ' left'), h('button', { class: 'btn', onclick: async () => { await invoke('close_pairing'); render(); } }, 'Stop'))
        : h('button', { class: 'btn primary', onclick: async () => { try { await invoke('open_pairing'); toast('Pairing is open for 5 minutes.'); } catch (e) { fail(e); } render(); } }, 'Open pairing for 5 minutes'));
  }
  const idInput = h('input', { class: 'input mono', id: 'peer-id', placeholder: 'Paste their device ID', spellcheck: 'false', autocomplete: 'off' });
  const cerr = h('div', { class: 'error' });
  const connect = h('form', { class: 'card', 'aria-label': 'Connect to a device', onsubmit: async (e) => {
    e.preventDefault(); cerr.textContent = '';
    const id = idInput.value.trim();
    if (!/^[0-9a-f]{64}$/i.test(id)) { cerr.textContent = 'A device ID is 64 letters and numbers.'; return; }
    if (id === st.device_id) { cerr.textContent = "That's this computer's ID."; return; }
    waitingModal('Asking that device to pair. They need to have pairing open in movv.');
    try { await invoke('pair_start', { deviceId: id }); } catch (x) { closeModal(); cerr.textContent = String(x); }
  } },
    h('h2', { class: 'ch' }, 'Connect to a device'),
    h('p', { class: 'hint' }, 'Ask them to open pairing first. They’ll see a code to read to you.'),
    h('label', { class: 'lbl', for: 'peer-id' }, 'Their device ID'), idInput, cerr,
    h('button', { class: 'btn primary', type: 'submit' }, icon('send', 'sm'), 'Send request'));
  const body = h('div', { class: 'devpage' },
    h('section', { class: 'grow', 'aria-label': 'Trusted devices' },
      h('div', { class: 'phead' }, h('div', { class: 'grow' }, h('h1', { class: 'title' }, 'Trusted devices'), h('div', { class: 'sub' }, 'Each was approved once with a 6-digit code. Every other device is refused.')),
        list.length > 3 ? searchBox('Search devices', render, 'dev-search') : null),
      cards.length ? h('div', { class: 'devgrid' }, cards) : h('div', { class: 'empty' }, icon('shield'), q ? 'No devices match.' : 'No trusted devices yet. Pair with a family member or colleague to start sharing.')),
    h('aside', { class: 'devside', 'aria-label': 'Pairing' }, side, connect));
  return shell(h('span', { class: 'here' }, 'Trusted devices'), [], body);
}

// ---------- settings ----------
async function viewSettings() {
  const tab = S.route.tab || 'general';
  const [cfg, prefs] = [await invoke('get_settings'), await invoke('get_notice_prefs')];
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
  const savePrefs = async (patch) => {
    try { await invoke('set_notice_prefs', { prefs: { ...prefs, ...patch } }); toast('Saved.'); } catch (e) { fail(e); }
    render();
  };
  const toggle = (id, on, label, hint, onchange, locked) => h('div', { class: 'setting' },
    h('div', { class: 'grow' }, h('label', { class: 'lbl', for: id }, label), h('div', { class: 'hint' }, hint)),
    locked ? h('span', { class: 'hint' }, 'Always on') : null,
    h('input', { type: 'checkbox', class: 'switch', id, role: 'switch', checked: on, disabled: !!locked, onchange: (e) => onchange && onchange(e.target.checked) }));
  const tabs = [['general', 'General'], ['notifications', 'Notifications'], ['security', 'Security'], ['device', 'This device']];
  let body;
  if (tab === 'notifications') {
    body = h('div', { class: 'scols' },
      h('section', { class: 'card settings', 'aria-label': 'Tell me when' }, h('h2', { class: 'ch' }, 'Tell me when'),
        toggle('np-del', prefs.delivered, 'My files are delivered', 'When every device you share with has the file.', (v) => savePrefs({ delivered: v })),
        toggle('np-open', prefs.opened, 'Someone opens my file', 'Only for files you added, and only if their device sends receipts.', (v) => savePrefs({ opened: v })),
        toggle('np-save', prefs.saved, 'Someone saves a decrypted copy', 'The copy is outside their vault, so you may want to know.', (v) => savePrefs({ saved: v })),
        toggle('np-chg', prefs.changed, 'A shared file is added or changes', 'A new file from someone else, or a new version of a text file.', (v) => savePrefs({ changed: v })),
        toggle('np-exp', prefs.expiring, 'A received file is about to be removed', 'Two days before a temporary copy is cleared.', (v) => savePrefs({ expiring: v })),
        toggle('np-pair', true, 'A device asks to connect', 'Pairing requests and devices that were refused.', null, true)),
      h('div', { class: 'stack' },
        h('section', { class: 'card settings', 'aria-label': 'How' }, h('h2', { class: 'ch' }, 'How'),
          toggle('np-desk', prefs.desktop, 'Desktop alerts', 'Show a system notification, also while movv runs in the menu bar or tray.', (v) => savePrefs({ desktop: v })),
          toggle('np-hide', prefs.hide_names, 'Hide file names in alerts', 'Alerts say “A file of yours was opened”, so names never show on your lock screen.', (v) => savePrefs({ hide_names: v }))),
        h('section', { class: 'card settings', 'aria-label': 'Your privacy' }, h('h2', { class: 'ch' }, 'Your privacy'),
          toggle('np-rcpt', prefs.send_receipts, 'Send receipts when I open or save files', 'The person who added a file sees that you opened it or saved a copy. Turn this off and they won’t, and you won’t see theirs either.', (v) => savePrefs({ send_receipts: v })),
          h('div', { class: 'infoline' }, icon('lock', 'sm'), h('span', {}, 'Receipts are signed and encrypted, and go only to the file’s author through the same trusted connection as your files. No server sees them.')))));
  } else if (tab === 'security') {
    const lockSel = h('select', { class: 'input auto', id: 'set-lock', onchange: (e) => save({ lockMinutes: Number(e.target.value) }) },
      [[5, '5 minutes'], [15, '15 minutes'], [30, '30 minutes'], [60, '1 hour'], [240, '4 hours'], [0, 'Never']].map(([v, l]) => h('option', { value: String(v), selected: cfg.lock_minutes === v }, l)));
    body = h('section', { class: 'card settings narrow', 'aria-label': 'Security' }, h('h2', { class: 'ch' }, 'Security'),
      h('div', { class: 'setting' }, h('div', { class: 'grow' }, h('label', { class: 'lbl', for: 'set-lock' }, 'Lock the vault after inactivity'),
        h('div', { class: 'hint' }, 'While locked, nothing can be read and movv can’t receive files. To receive while you’re away, choose a longer time.')), lockSel),
      h('div', { class: 'setting' }, h('div', { class: 'grow' }, h('div', { class: 'lbl' }, 'Recovery phrase'),
        h('div', { class: 'hint' }, st.has_recovery ? 'Set up. If you forget your password, choose “Forgot your password?” on the unlock screen and enter your 12 words.' : 'Not set up. If you forget your password, your files can’t be recovered.')),
        h('button', { class: 'btn' + (st.has_recovery ? '' : ' primary'), onclick: recoveryStartModal }, st.has_recovery ? 'Make a new phrase' : 'Set up')),
      st.touchid_supported ? h('div', { class: 'setting' }, h('div', { class: 'grow' }, h('div', { class: 'lbl' }, 'Unlock with Touch ID'),
        h('div', { class: 'hint' }, st.touchid
          ? 'On for this Mac. Your password still works. If fingerprints change, Touch ID stops working until you turn it on again.'
          : 'Off. When on, a key kept in this Mac’s keychain behind Touch ID can unlock the vault. It never leaves this Mac. Needs a signed copy of movv.')),
        h('button', { class: 'btn', onclick: st.touchid
          ? async () => { try { await invoke('set_touchid', { on: false }); await refreshStatus(); toast('Touch ID unlock is off.'); render(); } catch (e) { fail(e); } }
          : touchIdModal }, st.touchid ? 'Turn off' : 'Turn on')) : null);
  } else if (tab === 'device') {
    body = h('section', { class: 'card settings narrow', 'aria-label': 'This device' }, h('h2', { class: 'ch' }, 'This device'),
      h('div', { class: 'setting' }, h('div', { class: 'grow' }, h('div', { class: 'lbl' }, 'Name'), h('div', { class: 'hint' }, st.device_name || ''))),
      h('div', { class: 'setting' }, h('div', { class: 'grow' }, h('div', { class: 'lbl' }, 'Device ID'), h('div', { class: 'mono idfull' }, st.device_id || '')),
        h('button', { class: 'iconbtn', 'aria-label': 'Copy device ID', onclick: async () => { try { await navigator.clipboard.writeText(st.device_id); toast('Device ID copied.'); } catch (e) { fail('Copy failed.'); } } }, icon('copy', 'sm'))),
      h('div', { class: 'setting' }, h('div', { class: 'grow' }, h('div', { class: 'lbl' }, 'movv version'), h('div', { class: 'hint' }, cfg.version))));
  } else {
    body = h('section', { class: 'card settings narrow', 'aria-label': 'Running in the background' }, h('h2', { class: 'ch' }, 'Running in the background'),
      toggle('set-bg', cfg.keep_running, 'Keep movv running when the window is closed', 'movv stays in the menu bar (Mac) or system tray (Windows, Linux) so files keep arriving. Use Quit in its menu to stop it.', (v) => save({ keepRunning: v })),
      toggle('set-login', cfg.start_at_login, 'Start movv when I log in', 'It starts in the menu bar or tray. You still unlock it with your password.', (v) => save({ startAtLogin: v })));
  }
  const page = h('div', { class: 'spage' },
    h('div', {}, h('h1', { class: 'title' }, 'Settings'), h('div', { class: 'sub' }, 'For this computer only.')),
    h('nav', { class: 'tabs', 'aria-label': 'Settings sections' }, tabs.map(([k, l]) => h('button', { class: 'tab' + (tab === k ? ' on' : ''), 'aria-current': tab === k ? 'page' : null, onclick: () => go({ view: 'settings', tab: k }, true) }, l))),
    body);
  return shell(h('span', { class: 'here' }, 'Settings'), [], page);
}

// ---------- activity (audit) ----------
const EVENT_GROUPS = {
  connections: ['pair_request', 'pair_request_refused', 'pair_failed', 'device_trusted', 'device_removed', 'connection_refused'],
  files: ['file_added', 'file_created', 'file_edited', 'file_updated', 'file_received', 'file_exported', 'file_kept', 'file_deleted', 'file_copied', 'file_moved', 'folder_copied', 'folder_moved', 'temporary_file_cleared', 'delivered', 'delivery_refused', 'transfer_rejected', 'receipt'],
  sharing: ['folder_created', 'folder_deleted', 'directory_created', 'directory_shared', 'directory_joined', 'directory_updated', 'directory_deleted', 'directory_left', 'member_added', 'member_removed', 'member_left', 'removed_from_directory'],
  vault: ['vault_created', 'recovery_phrase_created', 'recovery_phrase_replaced', 'recovery_phrase_exported', 'vault_recovered', 'receipts_setting'],
};
function eventPill(ev) {
  const label = ev.replace(/_/g, ' ').replace(/^./, (c) => c.toUpperCase());
  let cls = 'gray';
  if (['pair_failed', 'connection_refused', 'transfer_rejected', 'delivery_refused', 'pair_request_refused'].includes(ev)) cls = 'bad';
  else if (['pair_request', 'vault_recovered', 'recovery_phrase_replaced'].includes(ev)) cls = 'alert';
  else if (['device_trusted', 'vault_created', 'delivered', 'file_kept', 'recovery_phrase_created', 'receipt'].includes(ev)) cls = 'ok';
  else if (EVENT_GROUPS.sharing.includes(ev) || ev === 'device_removed') cls = 'perm';
  else if (EVENT_GROUPS.files.includes(ev)) cls = 'info';
  return h('span', { class: 'pill ' + cls }, label);
}
let auditFilter = 'all';
async function viewAudit() {
  const a = await invoke('audit');
  const q = S.search.trim().toLowerCase();
  const rows = a.entries.filter((e) => (auditFilter === 'all' || (EVENT_GROUPS[auditFilter] || []).includes(e.event)) && (!q || e.details.toLowerCase().includes(q) || e.event.includes(q)));
  const sel = h('select', { class: 'input auto', id: 'audit-type', 'aria-label': 'Event type', onchange: (e) => { auditFilter = e.target.value; render(); } },
    [['all', 'All events'], ['connections', 'Connections and pairing'], ['files', 'Files'], ['sharing', 'Sharing'], ['vault', 'Vault and recovery']].map(([v, l]) => h('option', { value: v, selected: auditFilter === v }, l)));
  const body = h('div', { class: 'spage wide' },
    h('div', { class: 'phead' }, h('div', { class: 'grow' }, h('h1', { class: 'title' }, 'Activity'), h('div', { class: 'sub' }, 'Every connection, share and change. Each entry is encrypted, signed by this computer and chained to the one before.')),
      h('span', { class: 'pill ' + (a.verified ? 'ok' : 'bad') }, icon(a.verified ? 'shield' : 'alert', 'xs'), a.verified ? `Verified · ${a.entries.length} entries` : 'Verification failed')),
    !a.verified ? h('div', { class: 'banner alert', role: 'alert' }, icon('alert'), 'The audit log failed verification: ', a.error || '', '. Someone may have changed or deleted entries.') : null,
    h('div', { class: 'row filters' }, searchBox('Search file, device or event', render, 'audit-search'), sel),
    rows.length ? h('div', { class: 'tablebox' }, h('table', { class: 't fixed' },
      h('colgroup', {}, h('col', { class: 'c-time' }), h('col', { class: 'c-ev' }), h('col', {}), h('col', { class: 'c-seq' })),
      h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Time'), h('th', { scope: 'col' }, 'Event'), h('th', { scope: 'col' }, 'Details'), h('th', { scope: 'col' }, '#'))),
      h('tbody', {}, rows.map((e) => h('tr', {}, h('td', { class: 'mono muted' }, stamp(e.time)), h('td', {}, eventPill(e.event)), h('td', { class: 'wrap' }, e.details), h('td', { class: 'muted' }, String(e.seq)))))))
      : h('div', { class: 'empty' }, 'No entries match.'));
  return shell(h('span', { class: 'here' }, 'Activity'), [h('button', { class: 'btn', onclick: () => render() }, icon('sync', 'sm'), 'Refresh')], body);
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
    if (S.panel) drawNotices();
    if (!document.querySelector('.overlay')) render();
  }, 300);
}
T.event.listen('movv-notice', () => softRefresh());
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
T.event.listen('vault-locked', () => { S.dirty = false; S.editor = null; closeModal(); if (S.panel) toggleNotices(false); renderUnlock('Locked from the menu bar.'); });
['mousemove', 'keydown', 'mousedown', 'wheel'].forEach((ev) => document.addEventListener(ev, bump, { passive: true }));
bump();

window.addEventListener('beforeunload', (e) => { if (S.dirty) { e.preventDefault(); e.returnValue = ''; } });
boot();
