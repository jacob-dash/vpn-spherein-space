// VPN page: polls /api/state and draws it. No framework, no external requests.
const $ = (id) => document.getElementById(id);
const EXITS = {
  warp: { name: 'Cloudflare WARP', short: 'WARP', note: 'Fast · hides you from your network' },
  tor: { name: 'Tor', short: 'Tor', note: 'Anonymous · slower · entered through WARP' },
  direct: { name: 'Direct', short: 'Direct', note: 'Your own connection, no tunnel' },
  remote: { name: 'Remote path', short: 'Remote', note: 'The whole way a phone goes' },
};
const STATE_WORD = { good: 'Good', fair: 'Fair', degraded: 'Problem', down: 'Down' };
const SHAPE = { good: 'up', fair: 'degraded', degraded: 'degraded', down: 'down' };
const ICONS = {
  test: '<path d="M20 12a8 8 0 1 1-2.34-5.66M20 4v4h-4"/>',
  copy: '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V6a2 2 0 0 1 2-2h9"/>',
  qr: '<rect x="4" y="4" width="6" height="6" rx="1"/><rect x="14" y="4" width="6" height="6" rx="1"/><rect x="4" y="14" width="6" height="6" rx="1"/><path d="M14 14h2v2h-2zM18 18h2v2h-2zM14 18h2M18 14h2"/>',
  newnym: '<path d="M16 3h5v5M21 3l-7 7M8 21H3v-5M3 21l7-7"/>',
  sub: '<path d="M5 11a8 8 0 0 1 8 8M5 5a14 14 0 0 1 14 14"/><circle cx="6" cy="18" r="1.5"/>',
  shield: '<path d="M12 3l7 3v5c0 4.6-2.9 8.2-7 10-4.1-1.8-7-5.4-7-10V6z"/>',
  edit: '<path d="M4 20h4L19 9l-4-4L4 16z"/>',
  renew: '<path d="M4 12a8 8 0 0 1 14-5.3M20 12a8 8 0 0 1-14 5.3M18 3v4h-4M6 21v-4h4"/>',
  power: '<path d="M12 3v9M6.3 7.3a8 8 0 1 0 11.4 0"/>',
  remove: '<path d="M5 7h14M10 7V5h4v2M7 7l1 13h8l1-13"/>',
};
let last = null;
let busy = false;
let pendingExit = null;
// The connection links, subscription addresses and bridge lines are fetched on their own
// (/api/links), only when they changed: the 4-second status poll never carries them.
let links = {};
let bridges = [];
let allow = [];
let linksId = null;
async function loadLinks() {
  const r = await fetch('/api/links', { cache: 'no-store' });
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  const j = await r.json();
  links = Object.fromEntries(j.devices.map((d) => [d.id, d]));
  bridges = j.bridges || [];
  allow = j.allow || [];
  linksId = j.linksId;
  fillTor();
  fillAllow();
}
async function linkFor(d) {
  if (!links[d.id] || (last && last.linksId !== linksId)) await loadLinks();
  if (!links[d.id]) throw new Error('device not found');
  return links[d.id];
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
const SVG = 'http://www.w3.org/2000/svg';
function svg(tag, attrs = {}) {
  const n = document.createElementNS(SVG, tag);
  // style through the CSSOM: the page's CSP refuses style attributes.
  for (const [k, v] of Object.entries(attrs)) {
    if (v == null) continue;
    if (k === 'style') for (const [p, val] of Object.entries(v)) n.style.setProperty(p, val);
    else n.setAttribute(k, v);
  }
  return n;
}
function icon(name) {
  const s = svg('svg', { viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', 'stroke-width': '2', 'stroke-linecap': 'round', 'stroke-linejoin': 'round' });
  s.innerHTML = ICONS[name];
  return s;
}
const iconBtn = (name, title, onclick, extra = {}) =>
  el('button', { type: 'button', class: `icon-btn ${extra.spin ? 'spin' : ''} ${extra.cls || ''}`, title, 'aria-label': extra.label || title, disabled: extra.disabled,
    role: extra.on == null ? null : 'switch', 'aria-checked': extra.on == null ? null : String(extra.on),
    onclick: (e) => { e.stopPropagation(); onclick(); } }, icon(name));
const shape = (cls) => el('i', { class: `shape ${cls || ''}` });
const ago = (t) => {
  if (!t) return 'never';
  const s = Math.max(0, (Date.now() - new Date(t)) / 1000);
  return s < 60 ? 'just now' : s < 3600 ? `${Math.round(s / 60)} min ago` : s < 86400 ? `${Math.round(s / 3600)} h ago` : `${Math.round(s / 86400)} d ago`;
};
const until = (t) => {
  const s = (new Date(t) - Date.now()) / 1000;
  return s < 3600 ? `${Math.max(1, Math.round(s / 60))} min` : s < 86400 ? `${Math.round(s / 3600)} h` : `${Math.round(s / 86400)} d`;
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
  let done = false;
  try { await fn(); done = true; if (ok) toast(ok); } catch (e) { toast(`Failed: ${e.message}`); }
  busy = false;
  refresh();
  return done;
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
  const active = s.devices.filter((d) => d.open > 0).length;
  $('summary').replaceChildren(
    stat('Default exit', [el('i', { class: 'swatch' }), EXITS[exit].name], 'Pick another under Exits', { style: { '--c': `var(--${exit})` } }),
    stat('You appear as', r?.ok ? el('code', { text: r.ip }) : '–', r?.ok ? `${place(r)}${r.mbps != null ? ` · ${r.mbps} Mbps` : ''}` : r ? r.error : 'Not tested yet'),
    stat('Remote access', [shape(rem ? (rem.ok ? 'up' : 'down') : ''), rem ? (rem.ok ? 'Working' : 'Failing') : 'Untested'],
      rem?.ok ? `vpn.spherein.space · ${rem.latencyMs} ms` : rem ? rem.error : 'Checks run every 30 min'),
    stat('Traffic', t.error ? '–' : `↓ ${bytes(t.down)}`, t.error ? t.error : `↑ ${bytes(t.up)} · ${active ? `${active} device${active > 1 ? 's' : ''} connected` : 'no devices connected'}`),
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

// ---------------------------------------------------------------- devices ----
const profileColor = (p) => (p === 'auto' ? 'var(--accent)' : `var(--${p})`);
function deviceRow(d) {
  const use = d.open > 0 ? `connected (${d.open})` : `seen ${ago(d.lastSeen)}`;
  const traffic = d.up || d.down ? ` · ↓ ${bytes(d.down)} ↑ ${bytes(d.up)}` : '';
  return el('div', { class: 'profile', style: { '--c': profileColor(d.profile) } },
    el('i', { class: 'swatch' }),
    el('div', { class: 'device-main' },
      el('div', { class: 'name' }, d.name, d.open > 0 ? shape('up') : null),
      el('div', { class: 'note', text: `${d.label} · ${use}${traffic}` })),
    el('div', { class: 'actions' },
      d.adblock == null ? null : iconBtn('shield', d.adblock ? 'Ads and trackers are blocked. Click to let them through.' : 'Block ads and trackers',
        () => act(() => post('/api/devices', { action: 'adblock', id: d.id, on: !d.adblock }), d.adblock ? `Ads are let through on ${d.name}` : `Ads and trackers are blocked on ${d.name}`),
        { on: d.adblock, label: `Block ads and trackers on ${d.name}` }),
      iconBtn('sub', `Copy ${d.name} subscription address`, () => withLink(d, (l) => copy(l.sub, 'Subscription address copied'))),
      iconBtn('copy', `Copy ${d.name} link`, () => withLink(d, (l) => copy(l.link, `${d.name} link copied`))),
      iconBtn('qr', `Show ${d.name} QR code`, () => withLink(d, (l) => showQr(d, l))),
      iconBtn('edit', `Rename ${d.name}`, () => {
        const name = prompt('Device name', d.name);
        if (name && name.trim() && name !== d.name) act(() => post('/api/devices', { action: 'rename', id: d.id, name }), 'Renamed');
      }),
      iconBtn('renew', `New link for ${d.name}`, () => {
        if (confirm(`Make a new link for ${d.name}? Its old link and subscription address stop working at once.`)) {
          act(() => post('/api/devices', { action: 'renew', id: d.id }), `New link for ${d.name}. Import it on that device.`);
        }
      }),
      iconBtn('remove', `Remove ${d.name}`, () => {
        if (confirm(`Remove ${d.name}? Its link stops working at once.`)) act(() => post('/api/devices', { action: 'remove', id: d.id }), `${d.name} removed`);
      }, { cls: 'danger' })));
}
async function withLink(d, fn) {
  try { fn(await linkFor(d)); } catch (e) { toast(`Failed: ${e.message}`); }
}
async function copy(text, msg) {
  try { await navigator.clipboard.writeText(text); toast(msg); } catch { prompt('Copy this:', text); }
}
function showQr(d, l, which = 'link') {
  $('qr-title').textContent = d.name;
  const box = $('qr'); box.replaceChildren();
  const text = which === 'link' ? l.link : l.sub;
  if (typeof qrcode === 'function') {
    const q = qrcode(0, 'M'); q.addData(text); q.make();
    box.innerHTML = q.createSvgTag({ cellSize: 4, margin: 0, scalable: true });
  } else box.textContent = 'QR library failed to load.';
  $('qr-note').textContent = which === 'link' ? 'In your VPN app, choose “Add from QR code”.' : 'Scan as a subscription: the app keeps the link up to date by itself.';
  $('qr-switch').textContent = which === 'link' ? 'Show the subscription address instead' : 'Show the link instead';
  $('qr-switch').onclick = () => showQr(d, l, which === 'link' ? 'sub' : 'link');
  if (!$('qr-dialog').open) $('qr-dialog').showModal();
}
function devices(s) {
  const key = JSON.stringify(s.devices.map((d) => [d.id, d.name, d.profile, d.adblock, d.open, d.lastSeen && Math.floor(d.lastSeen / 60000), d.up, d.down]));
  if ($('profiles').dataset.key !== key) {
    $('profiles').dataset.key = key;
    $('profiles').replaceChildren(...(s.devices.length ? s.devices.map(deviceRow) : [el('p', { class: 'hint', text: 'No devices yet. Add one below.' })]));
  }
  $('devices-sub').textContent = `${s.devices.length} of ${s.maxDevices} · one link per device`;
  const sel = $('new-profile');
  if (!sel.options.length) sel.replaceChildren(...s.profiles.map((p) => el('option', { value: p.name, text: p.label })));
  $('add-device').querySelector('button').disabled = s.devices.length >= s.maxDevices;
}

// ---------------------------------------------------------------- history ----
// Small multiples, one chart per exit and one measure at a time (never two scales in one chart).
let history = null;
let historyAt = 0;
let measure = 'mbps';
let wasTesting = false;
async function loadHistory() {
  const r = await fetch('/api/history', { cache: 'no-store' });
  if (!r.ok) return;
  history = await r.json();
  historyAt = Date.now();
  drawHistory();
}
const tip = el('div', { class: 'chart-tip', role: 'status' });
document.body.append(tip);
function chart(id, rows) {
  const W = 320; const H = 96; const P = { l: 34, r: 8, t: 8, b: 18 };
  const now = Date.now(); const from = now - 7 * 864e5;
  const k = measure === 'mbps' ? 3 : 2;
  const vals = rows.filter((x) => x[1] && x[k] != null).map((x) => x[k]);
  const max = Math.max(1, ...vals) * 1.1;
  const x = (t) => P.l + ((t - from) / (now - from)) * (W - P.l - P.r);
  const y = (v) => H - P.b - (v / max) * (H - P.t - P.b);
  const s = svg('svg', { viewBox: `0 0 ${W} ${H}`, class: 'chart', role: 'img', 'aria-label': `${EXITS[id].name} ${measure === 'mbps' ? 'speed' : 'response time'}, last 7 days` });
  for (const v of [0, max / 2]) {
    s.append(svg('line', { x1: P.l, x2: W - P.r, y1: y(v), y2: y(v), class: 'grid' }));
    const t = svg('text', { x: P.l - 4, y: y(v) + 3, class: 'axis', 'text-anchor': 'end' }); t.textContent = Math.round(v); s.append(t);
  }
  for (let d = 0; d <= 7; d += 7) {
    const t = svg('text', { x: x(from + d * 864e5), y: H - 4, class: 'axis', 'text-anchor': d ? 'end' : 'start' });
    t.textContent = d ? 'now' : '7 d ago'; s.append(t);
  }
  // Line through passing tests; a gap where a test failed.
  let dpath = ''; let pen = false;
  for (const r of rows) {
    if (r[1] && r[k] != null) { dpath += `${pen ? 'L' : 'M'}${x(r[0]).toFixed(1)},${y(r[k]).toFixed(1)}`; pen = true; } else pen = false;
  }
  s.append(svg('path', { d: dpath, class: 'line', style: { stroke: `var(--${id})` } }));
  // Failed tests: a square on the baseline in the reserved "down" color, with a label in the tooltip.
  for (const r of rows.filter((q) => !q[1])) s.append(svg('rect', { x: x(r[0]) - 3, y: H - P.b - 3, width: 6, height: 6, rx: 1, class: 'fail' }));
  const cross = svg('line', { y1: P.t, y2: H - P.b, class: 'cross', visibility: 'hidden' });
  const dot = svg('circle', { r: 4, class: 'dot', style: { fill: `var(--${id})` }, visibility: 'hidden' });
  s.append(cross, dot);
  const hit = svg('rect', { x: P.l, y: 0, width: W - P.l - P.r, height: H, fill: 'transparent' });
  s.append(hit);
  const hide = () => { tip.classList.remove('show'); cross.setAttribute('visibility', 'hidden'); dot.setAttribute('visibility', 'hidden'); };
  hit.addEventListener('pointerleave', hide);
  hit.addEventListener('pointermove', (e) => {
    if (!rows.length) return;
    const b = s.getBoundingClientRect();
    const t = from + ((e.clientX - b.left) / b.width * W - P.l) / (W - P.l - P.r) * (now - from);
    const r = rows.reduce((a, q) => (Math.abs(q[0] - t) < Math.abs(a[0] - t) ? q : a));
    cross.setAttribute('x1', x(r[0])); cross.setAttribute('x2', x(r[0])); cross.setAttribute('visibility', 'visible');
    if (r[1] && r[k] != null) { dot.setAttribute('cx', x(r[0])); dot.setAttribute('cy', y(r[k])); dot.setAttribute('visibility', 'visible'); } else dot.setAttribute('visibility', 'hidden');
    tip.textContent = `${new Date(r[0]).toLocaleString([], { weekday: 'short', hour: '2-digit', minute: '2-digit' })} · ${r[1] ? `${r[3] ?? '–'} Mbps · ${r[2] ?? '–'} ms` : 'failed'}`;
    tip.style.left = `${e.clientX}px`; tip.style.top = `${b.top + window.scrollY - 6}px`;
    tip.classList.add('show');
  });
  return s;
}
function drawHistory() {
  if (!history) return;
  const ids = ['warp', 'tor', 'direct', 'remote'];
  if (measure === 'table') {
    const rows = ids.flatMap((id) => (history[id] || []).map((r) => [id, ...r])).sort((a, b) => b[1] - a[1]).slice(0, 60);
    $('history').replaceChildren(el('div', { class: 'table-wrap' }, el('table', { class: 'hist-table' },
      el('thead', {}, el('tr', {}, ...['When', 'Exit', 'Result', 'Mbps', 'ms'].map((h) => el('th', { text: h })))),
      el('tbody', {}, ...rows.map(([id, t, ok, ms, mbps]) => el('tr', {},
        el('td', { text: new Date(t).toLocaleString([], { weekday: 'short', hour: '2-digit', minute: '2-digit' }) }),
        el('td', { text: EXITS[id].short }), el('td', {}, shape(ok ? 'up' : 'down'), ok ? ' Passed' : ' Failed'),
        el('td', { text: ok && mbps != null ? mbps : '–' }), el('td', { text: ok && ms != null ? ms : '–' })))))));
    return;
  }
  $('history').replaceChildren(...ids.filter((id) => measure === 'ms' || id !== 'remote').map((id) => {
    const rows = history[id] || [];
    const failed = rows.filter((r) => !r[1]).length;
    return el('div', { class: 'hist' },
      el('div', { class: 'hist-head' }, el('i', { class: 'swatch', style: { '--c': `var(--${id})` } }), el('b', { text: EXITS[id].name }),
        el('span', { class: 'sub', text: rows.length ? `${rows.length} tests${failed ? ` · ${failed} failed` : ''}` : 'No tests yet' })),
      chart(id, rows));
  }));
}
for (const b of document.querySelectorAll('.seg button')) {
  b.addEventListener('click', () => {
    measure = b.dataset.m;
    for (const o of document.querySelectorAll('.seg button')) o.classList.toggle('on', o === b);
    drawHistory();
  });
}

// ---------------------------------------------------------------- proxies ----
// Fetched on their own while the panel is open (and once, for its summary line). The page never gets a
// proxy's name or password back.
let px = null;
let pxOpen = false;
let pxNone = false;
async function loadProxies(own) {
  const r = await fetch('/api/proxies', { cache: 'no-store' });
  if (r.status === 404) { pxNone = true; $('proxies-panel').hidden = true; return; }   // an older server
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  const j = await r.json();
  if (pxActs) return;
  px = j;
  drawProxies(own);
}
// What the page itself changed is drawn at once, by the last of several quick changes; a redraw in between
// would undo what was just clicked.
let pxActs = 0;
async function pxAct(body, ok) {
  pxActs++;
  const done = await act(() => post('/api/proxies', body), ok);
  pxActs--;
  if (!pxActs) { pxDrawn = ''; await loadProxies(true).catch(() => {}); }
  return done;
}
function proxyRow(p) {
  const t = p.test;
  const state = !p.on ? '' : !t ? '' : t.ok ? 'up' : 'down';
  const what = !p.on ? 'Switched off' : !t ? 'Not tested yet' : t.ok ? `${place(t)} · ${t.ip} · ${t.ms} ms` : `${t.error || 'Failed'} · last worked ${ago(t.lastOk)}`;
  return el('div', { class: `profile ${p.on ? '' : 'off'}`, style: { '--c': p.on ? 'var(--accent)' : 'var(--none)' } },
    el('i', { class: 'swatch' }),
    el('div', { class: 'device-main' },
      el('div', { class: 'name' }, p.label, shape(state)),
      el('div', { class: 'note', text: `${p.kind === 'http' ? 'HTTP' : 'SOCKS5'} ${p.address}${p.applied ? '' : ' · not in use yet'}` }),
      el('div', { class: 'note', text: what })),
    el('div', { class: 'actions' },
      iconBtn('power', p.on ? 'Switch off' : 'Switch on', () => pxAct({ action: 'switch', id: p.id, on: !p.on }), { on: p.on, label: `Use ${p.label}` }),
      iconBtn('test', `Test ${p.label}`, () => pxAct({ action: 'test', id: p.id }, 'Test started'), { disabled: px.testing, spin: px.testing }),
      iconBtn('edit', `Rename ${p.label}`, () => {
        const label = prompt('Label', p.label);
        if (label && label.trim() && label !== p.label) pxAct({ action: 'label', id: p.id, label }, 'Renamed');
      }),
      iconBtn('remove', `Remove ${p.label}`, () => { if (confirm(`Remove ${p.label}?`)) pxAct({ action: 'remove', id: p.id }); }, { cls: 'danger' })));
}
function poolBox(p) {
  const save = (name, proxies) => pxAct({ action: 'pool', id: p.id, name, proxies });
  // From the boxes as they are now, not as they were drawn: several may be ticked in a row.
  const checks = px.list.map((x) => el('input', { type: 'checkbox', checked: p.proxies.includes(x.id), value: x.id, 'data-k': `${p.id}/${x.id}` }));
  const chosen = () => checks.filter((c) => c.checked).map((c) => c.value);
  for (const c of checks) c.addEventListener('change', () => save(p.name, chosen()));
  return el('div', { class: 'px-box' },
    el('div', { class: 'top' }, el('b', { text: p.name }),
      iconBtn('edit', `Rename ${p.name}`, () => { const name = prompt('Pool name', p.name); if (name && name.trim() && name !== p.name) save(name, chosen()); }),
      iconBtn('remove', `Remove ${p.name}`, () => { if (confirm(`Remove the pool ${p.name}?`)) pxAct({ action: 'remove-pool', id: p.id }); }, { cls: 'danger' })),
    px.list.length ? el('div', { class: 'checks' }, ...px.list.map((x, i) => el('label', {}, checks[i], x.label))) : el('p', { class: 'hint', text: 'No proxies yet' }));
}
function taskBox(t) {
  const pool = t.exit.startsWith('pool:');
  const save = (more) => { Object.assign(t, more); pxAct({ action: 'task', task: t.name, exit: t.exit, rotate: t.rotate, minutes: t.minutes }, 'Saved'); };
  const pick = (label, value, options, onpick) => {
    const s = el('select', { 'aria-label': `${label} for ${t.name}`, 'data-k': `${t.name}/${label}` }, ...options.map(([v, text]) => el('option', { value: v, text })));
    s.value = value;
    s.addEventListener('change', () => onpick(s.value));
    return s;
  };
  const min = el('input', { type: 'number', min: '1', max: '1440', value: t.minutes, 'aria-label': 'Minutes', 'data-k': `${t.name}/minutes` });
  min.addEventListener('change', () => save({ minutes: Number(min.value) }));
  const now = !t.now ? 'Nothing used yet' : t.now === 'refused' ? 'No proxy works: refused' : EXITS[t.now] && !pool ? `Leaves by ${EXITS[t.now].short}` : `On ${t.now}, which last worked ${ago(t.lastOk)}`;
  return el('div', { class: 'px-box' },
    el('div', { class: 'top' }, el('b', { text: t.name }), pool ? shape(t.now === 'refused' || !t.now ? 'down' : 'up') : null),
    el('div', { class: 'row' },
      pick('Exit', t.exit, [['warp', 'WARP'], ['tor', 'Tor'], ...px.pools.map((p) => [`pool:${p.id}`, `Pool: ${p.name}`])], (exit) => save({ exit })),
      pool ? pick('Rotation', t.rotate, [['fixed', 'Stay on one'], ['job', 'New one per job'], ['minutes', 'New one every']], (rotate) => save({ rotate })) : null,
      pool && t.rotate === 'minutes' ? el('label', { class: 'hint' }, min, ' minutes') : null),
    el('p', { class: 'hint', text: now }));
}
let pxDrawn = '';
function drawProxies(own) {
  const on = px.list.filter((p) => p.on);
  const failing = on.filter((p) => p.test && !p.test.ok).length;
  $('proxies-sub').textContent = px.list.length ? [`${on.length} in use`, failing ? `${failing} failing` : null, px.pending ? 'changes to apply' : null].filter(Boolean).join(' · ') : 'None';
  // Not while something in it has the focus: a redraw would take it away.
  const key = JSON.stringify([px, Math.floor(Date.now() / 60000)]);
  const focus = document.activeElement?.closest('.px-box') ? document.activeElement.dataset.k : null;
  if (key === pxDrawn || (focus && !own)) return;
  pxDrawn = key;
  $('px-pending').hidden = !px.pending;
  $('px-test').disabled = px.testing || !on.length;
  $('px-test').classList.toggle('spin', px.testing);
  $('px-list').replaceChildren(...(px.list.length ? px.list.map(proxyRow) : [el('p', { class: 'hint', text: 'No proxies yet' })]));
  $('px-pools').replaceChildren(...px.pools.map(poolBox));
  $('px-tasks').replaceChildren(...px.tasks.map(taskBox));
  if (focus) document.querySelector(`[data-k="${CSS.escape(focus)}"]`)?.focus();
}
$('px-test').append(icon('test'));
$('px-test').addEventListener('click', () => pxAct({ action: 'test' }, 'Testing every proxy…'));
$('px-apply').addEventListener('click', () => { pxAct({ action: 'apply' }, 'Applied. Devices connect again by themselves.'); });
$('px-add').addEventListener('submit', (e) => {
  e.preventDefault();
  pxAct({ action: 'add', text: $('px-text').value, kind: $('px-kind').value, label: $('px-label').value }, 'Added; testing').then((ok) => { if (ok) { $('px-text').value = ''; $('px-label').value = ''; } });
});
$('px-pool-add').addEventListener('submit', (e) => {
  e.preventDefault();
  pxAct({ action: 'pool', name: $('px-pool-name').value, proxies: [] }).then((ok) => { if (ok) $('px-pool-name').value = ''; });
});
$('proxies-panel').addEventListener('toggle', () => { pxOpen = $('proxies-panel').open; if (pxOpen) loadProxies().catch(() => {}); });

// --------------------------------------------------------------- settings ----
let torFilled = false;
function fillTor() {
  if (torFilled || !last || !linksId) return;   // bridge lines come with the links
  $('tor-countries').value = (last.settings.torCountries || []).join(', ');
  $('tor-bridges').value = bridges.join('\n');
  torFilled = true;
}
let allowFilled = false;
function fillAllow() {
  // Until the saved list is shown, Save would replace it with an empty one.
  $('ads-save').disabled = !linksId;
  if (allowFilled || !linksId) return;
  $('ads-allow').value = allow.join('\n');
  allowFilled = true;
}
function adblock(b) {
  $('ads-note').textContent = b.entries
    ? `${b.blocked.toLocaleString()} blocked · ${b.entries.toLocaleString()} names, updated ${ago(b.fetched)}${b.failed ? ' (last update failed)' : ''}`
    : b.failed ? 'The list could not be fetched yet; it is tried again by itself' : 'Fetching the list…';
}
function settings(s) {
  $('ads-form').hidden = !s.blocklist;   // an older server behind this page knows nothing of it
  if (s.blocklist) adblock(s.blocklist);
  const st = s.settings;
  if (document.activeElement !== $('path-rotation') && !$('path-form').dataset.dirty) $('path-rotation').value = st.pathRotation;
  const parts = [`Tunnel address moved ${ago(st.pathMovedAt)}`];
  if (st.oldPathUntil) parts.push(`old one works ${until(st.oldPathUntil)} more`);
  parts.push(st.torCountries.length ? `Tor exits in ${st.torCountries.join(', ').toUpperCase()}` : 'Tor exits anywhere');
  if (st.bridges) parts.push(`${st.bridges} bridge${st.bridges > 1 ? 's' : ''}`);
  $('settings-sub').textContent = parts.join(' · ');
  fillTor();
}
$('path-rotation').addEventListener('change', () => { $('path-form').dataset.dirty = '1'; });
$('path-form').addEventListener('submit', (e) => {
  e.preventDefault();
  act(() => post('/api/settings', { pathRotation: $('path-rotation').value }), 'Saved').then(() => { delete $('path-form').dataset.dirty; });
});
$('move-path').addEventListener('click', () => {
  if (confirm('Move the tunnel address now? Devices with an imported link stop working in a day; subscriptions follow by themselves.')) {
    act(() => post('/api/rotate', { scope: 'path' }), 'Tunnel address moved. The old one works for a day.');
  }
});
$('ads-form').addEventListener('submit', (e) => {
  e.preventDefault();
  const list = $('ads-allow').value.split(/[\s,]+/).filter(Boolean);
  act(() => post('/api/blocklist', { allow: list }), 'Exceptions saved').then((ok) => {
    if (ok) { allowFilled = false; links = {}; linksId = null; $('ads-save').disabled = true; }
  });
});
$('tor-form').addEventListener('submit', (e) => {
  e.preventDefault();
  const countries = $('tor-countries').value.split(/[\s,]+/).filter(Boolean);
  const lines = $('tor-bridges').value.split('\n').map((l) => l.trim()).filter(Boolean);
  act(() => post('/api/tor', { countries, bridges: lines }), 'Tor settings applied').then((ok) => {
    if (ok) { torFilled = false; links = {}; linksId = null; }
  });
});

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
  const word = { up: null, degraded: h.reason || 'Something needs attention', down: h.reason || 'Engine restarting' }[overall];
  $('exits-sub').textContent = s.testing ? 'Testing…' : word || 'Choose where your traffic comes out';
  $('exits-sub').style.color = word && !s.testing ? `var(--${overall})` : '';
  $('test-all').disabled = s.testing;
  $('test-all').classList.toggle('spin', s.testing);
  document.title = overall === 'up' ? 'VPN' : `VPN · ${word}`;
  summary(s, exit);
  $('exits').replaceChildren(...['warp', 'tor', 'direct'].map((id) => exitRow(id, s, id === exit)));
  devices(s);
  // New links (changed here or in another tab): drop the old ones; the next copy fetches them.
  if (linksId && s.linksId !== linksId) { links = {}; linksId = null; }
  // Fetched ahead (once per change), so a copy runs straight from the click: Safari only lets a
  // page write the clipboard while the click is still current.
  if (!linksId && !loadLinks.busy) {
    loadLinks.busy = true;
    loadLinks().catch(() => {}).finally(() => { loadLinks.busy = false; });
  }
  settings(s);
  details(s);
  if ((pxOpen || !px) && !pxNone && !busy) loadProxies().catch(() => {});
  // History: when a test run ends, and every 10 minutes.
  if ((wasTesting && !s.testing) || Date.now() - historyAt > 6e5) loadHistory().catch(() => {});
  wasTesting = s.testing;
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
  if (confirm('Replace every link, every subscription address and the tunnel address? Use this if a link leaked. Every device stops working until you set it up again.')) {
    act(() => post('/api/rotate', { scope: 'all' }), 'Everything replaced. Set your devices up again.');
  }
});
$('add-device').addEventListener('submit', (e) => {
  e.preventDefault();
  const name = $('new-name').value.trim();
  if (!name) { $('new-name').focus(); return; }
  act(() => post('/api/devices', { action: 'add', name, profile: $('new-profile').value }), `${name} added. Copy its subscription address or link.`)
    .then((ok) => { if (ok) $('new-name').value = ''; });
});
refresh();
setInterval(refresh, 4000);
// No polling while the tab is hidden; catch up at once when it shows again.
document.addEventListener('visibilitychange', () => { if (!document.hidden) refresh(); });
