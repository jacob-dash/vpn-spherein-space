// VPN page: polls /api/state and draws it. No framework, no external requests.
const $ = (id) => document.getElementById(id);
const EXITS = {
  warp: { name: 'Cloudflare WARP', short: 'WARP', note: 'Fast · hides you from your network' },
  tor: { name: 'Tor', short: 'Tor', note: 'Anonymous · slower · entered through WARP' },
  direct: { name: 'Direct', short: 'Direct', note: 'Your own connection, no tunnel' },
};
const STATE_WORD = { good: 'Good', fair: 'Fair', degraded: 'Problem', down: 'Down' };
const SHAPE = { good: 'up', fair: 'degraded', degraded: 'degraded', down: 'down' };
const ICONS = {
  test: '<path d="M20 12a8 8 0 1 1-2.34-5.66M20 4v4h-4"/>',
  copy: '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V6a2 2 0 0 1 2-2h9"/>',
  qr: '<rect x="4" y="4" width="6" height="6" rx="1"/><rect x="14" y="4" width="6" height="6" rx="1"/><rect x="4" y="14" width="6" height="6" rx="1"/><path d="M14 14h2v2h-2zM18 18h2v2h-2zM14 18h2M18 14h2"/>',
  newnym: '<path d="M16 3h5v5M21 3l-7 7M8 21H3v-5M3 21l7-7"/>',
};
let last = null;
let busy = false;
let pendingExit = null;
// The connection links are fetched on their own (/api/links), only when they changed: the
// 4-second status poll never carries them.
let links = {};
let linksId = null;
async function loadLinks() {
  const r = await fetch('/api/links', { cache: 'no-store' });
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  const j = await r.json();
  links = Object.fromEntries(j.profiles.map((p) => [p.name, p.link]));
  linksId = j.linksId;
}
async function linkFor(p) {
  if (!links[p.name] || (last && last.linksId !== linksId)) await loadLinks();
  return links[p.name];
}

function el(tag, attrs = {}, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v == null || v === false) continue;
    if (k === 'text') n.textContent = v;
    else if (k === 'style') for (const [p, val] of Object.entries(v)) n.style.setProperty(p, val);
    else if (k.startsWith('on')) n.addEventListener(k.slice(2), v);
    else n.setAttribute(k, v === true ? '' : v);
  }
  n.append(...kids.flat().filter((k) => k != null && k !== false));
  return n;
}
function icon(name) {
  const s = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  s.setAttribute('viewBox', '0 0 24 24'); s.setAttribute('fill', 'none'); s.setAttribute('stroke', 'currentColor');
  s.setAttribute('stroke-width', '2'); s.setAttribute('stroke-linecap', 'round'); s.setAttribute('stroke-linejoin', 'round');
  s.innerHTML = ICONS[name];
  return s;
}
const iconBtn = (name, title, onclick, extra = {}) =>
  el('button', { type: 'button', class: `icon-btn ${extra.spin ? 'spin' : ''}`, title, 'aria-label': title, disabled: extra.disabled,
    onclick: (e) => { e.stopPropagation(); onclick(); } }, icon(name));
const shape = (cls) => el('i', { class: `shape ${cls || ''}` });
const ago = (iso) => {
  if (!iso) return 'never';
  const s = Math.max(0, (Date.now() - new Date(iso)) / 1000);
  return s < 60 ? 'just now' : s < 3600 ? `${Math.round(s / 60)} min ago` : s < 86400 ? `${Math.round(s / 3600)} h ago` : `${Math.round(s / 86400)} d ago`;
};
const bytes = (n) => {
  if (n == null) return '–';
  const u = ['B', 'KB', 'MB', 'GB', 'TB']; let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return `${n.toFixed(i && n < 100 ? 1 : 0)} ${u[i]}`;
};
const place = (r) => {
  if (!r?.country) return '–';
  if (r.country === 'T1') return 'Tor network';
  try { return new Intl.DisplayNames(['en'], { type: 'region' }).of(r.country) || r.country; } catch { return r.country; }
};

function toast(msg) {
  const t = $('toast'); t.textContent = msg; t.classList.add('show');
  clearTimeout(toast.t); toast.t = setTimeout(() => t.classList.remove('show'), 2400);
}
async function post(path, body = {}) {
  const r = await fetch(path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || `HTTP ${r.status}`);
  return j;
}
async function act(fn, ok) {
  busy = true;
  try { await fn(); if (ok) toast(ok); } catch (e) { toast(`Failed: ${e.message}`); }
  busy = false;
  refresh();
}
const test = (exit) => act(() => post('/api/test', { exit }), exit === 'all' ? 'Testing everything…' : 'Test started');

// ---------------------------------------------------------------- summary ----
function stat(label, value, small, attrs = {}) {
  return el('div', { class: 'stat', ...attrs }, el('span', { text: label }), el('b', {}, value), el('small', { text: small }));
}
function summary(s, exit) {
  const r = s.results[exit];
  const rem = s.results.remote;
  const t = s.traffic;
  const devices = t.remoteProfiles?.length || 0;
  $('summary').replaceChildren(
    stat('Default exit', [el('i', { class: 'swatch' }), EXITS[exit].name], 'Pick another under Exits', { style: { '--c': `var(--${exit})` } }),
    stat('You appear as', r?.ok ? el('code', { text: r.ip }) : '–', r?.ok ? `${place(r)}${r.mbps != null ? ` · ${r.mbps} Mbps` : ''}` : r ? r.error : 'Not tested yet'),
    stat('Remote access', [shape(rem ? (rem.ok ? 'up' : 'down') : ''), rem ? (rem.ok ? 'Working' : 'Failing') : 'Untested'],
      rem?.ok ? `vpn.spherein.space · ${rem.latencyMs} ms` : rem ? rem.error : 'Checks run every 30 min'),
    stat('Traffic', t.error ? '–' : `↓ ${bytes(t.down)}`, t.error ? t.error : `↑ ${bytes(t.up)} · ${devices ? `${devices} device profile${devices > 1 ? 's' : ''} active` : 'no devices active'}`),
  );
}

// ------------------------------------------------------------------ exits ----
function exitRow(id, s, selected) {
  const r = s.results[id];
  const m = EXITS[id];
  const grade = r ? (r.ok ? r.grade : 'down') : null;
  const verified = r?.ok && (id === 'warp' ? r.warp === 'on' : id === 'tor' ? r.isTor : null);
  const meta = r?.ok
    ? [place(r), el('code', { text: r.ip }), verified ? el('span', { class: 'verified', text: id === 'warp' ? '✓ WARP verified' : '✓ Tor verified' }) : null]
      .filter(Boolean).flatMap((x, i) => (i ? [' · ', x] : [x]))
    : [m.note];
  const choose = () => {
    if (selected) return;
    pendingExit = id;
    render(last);
    act(() => post('/api/exit', { exit: id }), `${m.name} is now the default`).finally(() => { pendingExit = null; });
  };
  return el('div', {
    class: `exit ${selected ? 'selected' : ''}`, role: 'radio', 'aria-checked': String(selected), tabindex: '0',
    style: { '--c': `var(--${id})` }, onclick: choose,
    onkeydown: (e) => { if (e.key === ' ' || e.key === 'Enter') { e.preventDefault(); choose(); } },
    title: selected ? 'Default exit' : `Make ${m.name} the default exit`,
  },
  el('span', { class: 'radio' }),
  el('div', { class: 'exit-main' },
    el('div', { class: 'exit-name' }, m.name,
      el('span', { class: 'state' }, shape(SHAPE[grade]), r ? STATE_WORD[grade] : s.testing ? 'Testing…' : 'Untested')),
    el('div', { class: 'exit-meta' }, ...meta)),
  el('div', { class: 'exit-side exit-nums' },
    el('div', {}, el('b', { text: r?.mbps ?? '–' }), el('span', { text: 'Mbps' })),
    el('div', {}, el('b', { text: r?.latencyMs ?? '–' }), el('span', { text: 'ms' })),
    el('div', { class: 'exit-actions' },
      iconBtn('test', `Test ${m.short}`, () => test(id), { disabled: s.testing, spin: s.testing }),
      id === 'tor' ? iconBtn('newnym', 'New Tor identity', () => act(() => post('/api/tor/newnym'), 'Tor switched to new circuits')) : null)),
  r && !r.ok ? el('div', { class: 'error', text: r.error }) : null);
}

// --------------------------------------------------------------- profiles ----
function profileRow(p) {
  return el('div', { class: 'profile', style: { '--c': p.name === 'auto' ? 'var(--accent)' : `var(--${p.name})` } },
    el('i', { class: 'swatch' }),
    el('div', {}, el('div', { class: 'name', text: p.label }), el('div', { class: 'note', text: p.note })),
    el('div', { class: 'actions' },
      iconBtn('copy', `Copy ${p.label} link`, () => withLink(p, (link) => copy(link, `${p.label} link copied`))),
      iconBtn('qr', `Show ${p.label} QR code`, () => withLink(p, (link) => showQr(p, link)))));
}
async function withLink(p, fn) {
  try { fn(await linkFor(p)); } catch (e) { toast(`Failed: ${e.message}`); }
}
async function copy(text, msg) {
  try { await navigator.clipboard.writeText(text); toast(msg); } catch { prompt('Copy this link:', text); }
}
function showQr(p, link) {
  $('qr-title').textContent = p.label;
  const box = $('qr'); box.replaceChildren();
  if (typeof qrcode === 'function') {
    const q = qrcode(0, 'M'); q.addData(link); q.make();
    box.innerHTML = q.createSvgTag({ cellSize: 4, margin: 0, scalable: true });
  } else box.textContent = 'QR library failed to load.';
  $('qr-dialog').showModal();
}

// ---------------------------------------------------------------- details ----
const facts = (target, rows) => $(target).replaceChildren(...rows.flatMap(([k, v]) => [el('dt', { text: k }), el('dd', {}, v)]));
function details(s) {
  const proc = (p) => (p.running ? `Running${p.restarts ? `, ${p.restarts} restarts` : ''}` : 'Stopped, restarting');
  facts('local', [['Default exit', el('code', { text: s.local.http })], ['WARP only', el('code', { text: s.local.warp })], ['Tor only', el('code', { text: s.local.tor })]]);
  facts('engine', [['sing-box', proc(s.processes['sing-box'])], ['Tor', `${proc(s.processes.tor)} · ${s.health.torBootstrap}%`],
    ['WARP device', `registered ${ago(s.warpDevice.registered)}`], ['Last test', ago(s.results.warp?.started)]]);
  const t = s.traffic;
  facts('traffic', t.error ? [['Error', t.error]] : [['Downloaded', bytes(t.down)], ['Uploaded', bytes(t.up)],
    ['Connections', `${t.open} open`], ['By exit', `WARP ${t.byExit.warp} · Tor ${t.byExit.tor} · Direct ${t.byExit.direct}`]]);
  const ok = s.processes['sing-box'].running && s.processes.tor.running;
  $('details-sub').textContent = `${ok ? 'Engine running' : 'Engine restarting'} · local proxy ${s.local.http} · updated ${new Date(s.time).toLocaleTimeString()}`;
}

// ----------------------------------------------------------------- render ----
function render(s) {
  if (!s) return;
  last = s;
  const exit = pendingExit || s.exit;
  const h = s.health;
  const overall = !h.singbox || !h.tor ? 'down' : h.ok ? 'up' : 'degraded';
  const word = { up: null, degraded: h.torBootstrap < 100 ? `Tor starting ${h.torBootstrap}%` : 'Something needs attention', down: 'Engine restarting' }[overall];
  $('exits-sub').textContent = s.testing ? 'Testing…' : word || 'Choose where your traffic comes out';
  $('exits-sub').style.color = word && !s.testing ? `var(--${overall})` : '';
  $('test-all').disabled = s.testing;
  $('test-all').classList.toggle('spin', s.testing);
  document.title = overall === 'up' ? 'VPN' : `VPN · ${word}`;
  summary(s, exit);
  $('exits').replaceChildren(...['warp', 'tor', 'direct'].map((id) => exitRow(id, s, id === exit)));
  const key = s.profiles.map((p) => p.name).join('|');
  if ($('profiles').dataset.key !== key) {
    $('profiles').dataset.key = key;
    $('profiles').replaceChildren(...s.profiles.map(profileRow));
  }
  // New links (rotated here or in another tab): drop the old ones; the next copy fetches them.
  if (linksId && s.linksId !== linksId) { links = {}; linksId = null; }
  // Fetched ahead (once per change), so a copy runs straight from the click: Safari only lets a
  // page write the clipboard while the click is still current.
  if (!linksId && !loadLinks.busy) {
    loadLinks.busy = true;
    loadLinks().catch(() => {}).finally(() => { loadLinks.busy = false; });
  }
  details(s);
}

async function refresh() {
  if (busy || document.hidden) return;
  try {
    const r = await fetch('/api/state', { cache: 'no-store' });
    if (r.status === 401) { location.href = 'https://auth.spherein.space/login?rd=' + encodeURIComponent(location.href); return; }
    render(await r.json());
  } catch {
    $('exits-sub').textContent = 'Can’t reach the VPN service';
    $('exits-sub').style.color = 'var(--down)';
  }
}

$('test-all').append(icon('test'));
$('test-all').addEventListener('click', () => test('all'));
$('rotate').addEventListener('click', () => {
  if (confirm('Make new links for every profile? Devices using the old links stop working until you import the new ones.')) {
    act(() => post('/api/rotate'), 'New links made. Import them on your devices.');
  }
});
refresh();
setInterval(refresh, 4000);
// No polling while the tab is hidden; catch up at once when it shows again.
document.addEventListener('visibilitychange', () => { if (!document.hidden) refresh(); });
