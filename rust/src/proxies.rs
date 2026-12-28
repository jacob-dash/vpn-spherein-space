// Bought proxies, pools of them, and which exit each task (config::TASKS) uses.
//
//   task --login on 2084--> sing-box: selector "task-<name>" --+-- warp | tor
//                                                              +-- p-<id>, one outbound per proxy, reached through WARP
//                                                              `-- refused
//
// Only the list of proxies is part of sing-box's settings. It is edited in state.json ("proxies") and put
// into use with one button, which copies it to "proxiesApplied" and restarts sing-box. Everything else is
// a move of the task's selector while sing-box runs: pools ("pools"), what a task uses ("taskUse"),
// rotation, and leaving out a proxy that stopped working.
//
// A task on a pool starts on "refused" and goes back to it when no proxy works. It never falls back to
// WARP, Tor or the home address. Nor does an older exe that is put back: while a task is on anything but
// its exit in config::TASKS its password is under "poolTasks" instead of "tasks", so an exe that knows only
// that exit refuses it. The proxies are dialled through WARP, so their seller does not see the home address, the home network does not see them, and a private address leads nowhere.
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Map, Value};

use crate::config::{Task, HOST, TASKS};
use crate::devices::clean_name;
use crate::util::{b64url, hex, rand_bytes, spawn_thread};

type State = Map<String, Value>;

pub const MAX_PROXIES: usize = 64;
const MAX_POOLS: usize = 16;
/// The name a task asks, through its own login, for its next proxy. ".invalid" never exists outside.
pub const CONTROL_HOST: &str = "proxy.task.invalid";
pub const REFUSED: &str = "refused";

#[derive(Clone, Debug, PartialEq)]
pub struct Proxy {
    pub id: String,
    pub label: String,
    pub kind: String,   // "socks5" or "http"
    pub host: String,
    pub port: u16,
    pub user: String,
    pub pass: String,
    pub on: bool,
}

impl Proxy {
    fn from(v: &Value) -> Option<Proxy> {
        let s = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_string);
        Some(Proxy { id: s("id")?, label: s("label")?, kind: s("kind")?, host: s("host")?, port: v.get("port")?.as_u64()?.try_into().ok()?,
            user: s("user")?, pass: s("pass")?, on: v.get("on").and_then(Value::as_bool).unwrap_or(true) })
    }
    fn json(&self) -> Value {
        json!({ "id": self.id, "label": self.label, "kind": self.kind, "host": self.host, "port": self.port, "user": self.user, "pass": self.pass, "on": self.on })
    }
    pub fn tag(&self) -> String { format!("p-{}", self.id) }
    /// Is this the same outbound to sing-box? (The label and the switch are the panel's business.)
    fn same_outbound(&self, o: &Proxy) -> bool {
        (&self.id, &self.kind, &self.host, self.port, &self.user, &self.pass) == (&o.id, &o.kind, &o.host, o.port, &o.user, &o.pass)
    }
    /// The sing-box outbound, dialled through `detour`.
    pub fn outbound(&self, detour: &str) -> Value {
        let mut o = json!({ "type": if self.kind == "http" { "http" } else { "socks" }, "tag": self.tag(), "server": self.host, "server_port": self.port,
            "username": self.user, "password": self.pass, "detour": detour });
        if self.kind != "http" { o["version"] = "5".into(); }
        o
    }
}

fn read(s: &State, key: &str) -> Vec<Proxy> {
    s.get(key).and_then(Value::as_array).map(|a| a.iter().filter_map(Proxy::from).collect()).unwrap_or_default()
}
/// The list as edited, and as sing-box has it.
pub fn list(s: &State) -> Vec<Proxy> { read(s, "proxies") }
pub fn applied(s: &State) -> Vec<Proxy> { read(s, "proxiesApplied") }

fn put(s: &mut State, key: &str, l: &[Proxy]) { s.insert(key.into(), l.iter().map(Proxy::json).collect()); }

/// Are there edits sing-box does not have yet?
pub fn pending(s: &State) -> bool {
    let (a, b) = (list(s), applied(s));
    a.len() != b.len() || a.iter().any(|x| !b.iter().any(|y| x.same_outbound(y)))
}
pub fn apply(s: &mut State) {
    let l = list(s);
    put(s, "proxiesApplied", &l);
}

// -------------------------------------------------------------- input ----
/// Only an address on the internet: no private or special ranges, no names that mean something at home.
/// (A public name that points at a private address is dialled through WARP, where that leads nowhere.)
fn public_host(h: &str) -> Option<String> {
    let bare = h.trim_start_matches('[').trim_end_matches(']');
    match bare.parse::<IpAddr>() {
        Ok(IpAddr::V4(a)) => {
            let o = a.octets();
            let no = a.is_private() || a.is_loopback() || a.is_link_local() || a.is_documentation() || o[0] == 0 || o[0] >= 224
                || (o[0] == 100 && o[1] & 0xc0 == 64) || (o[0] == 198 && o[1] & 0xfe == 18) || (o[0] == 192 && o[1] == 0 && o[2] == 0);
            (!no).then(|| a.to_string())
        }
        Ok(IpAddr::V6(a)) => {
            let g = a.segments();
            // Global unicast, without documentation, Teredo and 6to4, which can carry an IPv4 address.
            let ok = g[0] & 0xe000 == 0x2000 && !(g[0] == 0x2001 && (g[1] == 0xdb8 || g[1] == 0)) && g[0] != 0x2002;
            ok.then(|| a.to_string())
        }
        Err(_) => {
            let d = crate::blocklist::clean_domain(bare)?;
            let last = d.rsplit('.').next().unwrap_or("");
            let home = ["local", "localhost", "lan", "home", "internal", "intranet", "arpa", "test", "invalid", "onion"].contains(&last);
            // All-digit endings are odd spellings of addresses (127.1), not names.
            let digits = last.bytes().all(|b| b.is_ascii_digit()) || last.starts_with("0x");
            let ours = HOST.split_once('.').map(|(_, base)| d == base || d.ends_with(&format!(".{base}"))).unwrap_or(false);
            (!home && !digits && !ours).then_some(d)
        }
    }
}

/// %40 and the like in the login of an address.
fn unescape(t: &str) -> String {
    let b = t.as_bytes();
    let (mut o, mut i) = (Vec::new(), 0);
    while i < b.len() {
        let two = (b[i] == b'%').then(|| b.get(i + 1..i + 3)).flatten().and_then(|h| std::str::from_utf8(h).ok()).filter(|h| h.bytes().all(|c| c.is_ascii_hexdigit()));
        match two.and_then(|h| u8::from_str_radix(h, 16).ok()) { Some(c) => { o.push(c); i += 3; } None => { o.push(b[i]); i += 1; } }
    }
    String::from_utf8(o).unwrap_or_else(|_| t.to_string())
}

/// One pasted line: [socks5://|http://]user:pass@host:port, host:port:user:pass or host:port@user:pass.
fn parse_line(line: &str, kind: &str) -> Result<Proxy, &'static str> {
    const SHAPE: &str = "Each line must be host:port:name:password or name:password@host:port";
    let (kind, rest) = match line.split_once("://") {
        Some((k, r)) => (match k.to_ascii_lowercase().as_str() { "socks5" | "socks5h" | "socks" => "socks5", "http" => "http", _ => return Err("Only SOCKS5 and HTTP proxies") }, r),
        None => (kind, line),
    };
    if kind != "socks5" && kind != "http" { return Err("Only SOCKS5 and HTTP proxies"); }
    let url = line.contains("://");
    let rest = if url { rest.trim().trim_end_matches('/') } else { rest.trim() };
    // host:port, with an IPv6 address in brackets; what follows is left over.
    let host_port = |t: &str| -> Option<(String, u16, String)> {
        let (h, r) = if t.starts_with('[') { let i = t.find(']')?; (t[..=i].to_string(), t[i + 1..].strip_prefix(':')?) } else { let (h, r) = t.split_once(':')?; (h.to_string(), r) };
        let (p, left) = r.split_once(':').unwrap_or((r, ""));
        Some((h, p.parse().ok().filter(|p| *p != 0)?, left.to_string()))
    };
    let login = |t: &str| t.split_once(':').map(|(u, p)| (u.to_string(), p.to_string()));
    // A password may hold an "@" or ":", so every form is tried, and the one whose host is one counts.
    let alone = |t: &str| host_port(t).filter(|x| x.2.is_empty());
    let forms = [
        host_port(rest).and_then(|(h, p, left)| Some((h, p, login(&left)?))),
        rest.rsplit_once('@').and_then(|(a, b)| { let (h, p, _) = alone(b)?; Some((h, p, login(a)?)) }),
        rest.split_once('@').and_then(|(a, b)| { let (h, p, _) = alone(a)?; Some((h, p, login(b)?)) }),
    ];
    if forms.iter().all(Option::is_none) { return Err(SHAPE); }
    let (host, port, (user, pass)) = forms.into_iter().flatten().find_map(|(h, p, l)| public_host(&h).map(|h| (h, p, l))).ok_or("A proxy must have a public address")?;
    let (user, pass) = if url { (unescape(&user), unescape(&pass)) } else { (user, pass) };
    let fine = |t: &str| !t.is_empty() && t.len() <= 255 && !t.chars().any(char::is_control);
    if !fine(&user) || !fine(&pass) { return Err("A proxy needs a name and a password"); }
    Ok(Proxy { id: hex(&rand_bytes(5)), label: String::new(), kind: kind.into(), host, port, user, pass, on: true })
}

/// Adds one proxy per line, all or none. Returns the new ids.
pub fn add(s: &mut State, text: &str, kind: &str, label: &str) -> Result<Vec<String>, &'static str> {
    let mut l = list(s);
    let had = l.len();
    for line in text.lines().map(str::trim).filter(|x| !x.is_empty()) {
        let mut p = parse_line(line, kind)?;
        if l.iter().any(|x| (&x.kind, &x.host, x.port, &x.user, &x.pass) == (&p.kind, &p.host, p.port, &p.user, &p.pass)) { continue; }
        if l.len() >= MAX_PROXIES { return Err("Too many proxies"); }
        let n = l.len() + 1;
        p.label = match clean_name(label) { Some(t) => format!("{t} {n}"), None => format!("Proxy {n}") };
        l.push(p);
    }
    if l.len() == had { return Err("No new proxy in that text"); }
    put(s, "proxies", &l);
    Ok(l[had..].iter().map(|p| p.id.clone()).collect())
}

pub fn edit(s: &mut State, id: &str, f: impl FnOnce(&mut Proxy)) -> Result<(), &'static str> {
    let mut l = list(s);
    f(l.iter_mut().find(|p| p.id == id).ok_or("Unknown proxy")?);
    put(s, "proxies", &l);
    Ok(())
}

pub fn remove(s: &mut State, id: &str) -> Result<(), &'static str> {
    let mut l = list(s);
    let n = l.len();
    l.retain(|p| p.id != id);
    if l.len() == n { return Err("Unknown proxy"); }
    put(s, "proxies", &l);
    let mut all = pools(s);
    for p in &mut all { p.proxies.retain(|x| x != id); }
    put_pools(s, &all);
    Ok(())
}

// -------------------------------------------------------------- pools ----
#[derive(Clone, Debug, PartialEq)]
pub struct Pool { pub id: String, pub name: String, pub proxies: Vec<String> }

pub fn pools(s: &State) -> Vec<Pool> {
    s.get("pools").and_then(Value::as_array).into_iter().flatten().filter_map(|v| Some(Pool {
        id: v.get("id")?.as_str()?.into(), name: v.get("name")?.as_str()?.into(),
        proxies: v.get("proxies")?.as_array()?.iter().filter_map(Value::as_str).map(str::to_string).collect(),
    })).collect()
}
fn put_pools(s: &mut State, l: &[Pool]) {
    s.insert("pools".into(), l.iter().map(|p| json!({ "id": p.id, "name": p.name, "proxies": p.proxies })).collect());
}

/// A new pool (no id) or a new name and set of proxies for one.
pub fn set_pool(s: &mut State, id: Option<&str>, name: &str, proxies: &[String]) -> Result<String, &'static str> {
    let name = clean_name(name).ok_or("Give the pool a name")?;
    let known = list(s);
    let mut chosen: Vec<String> = Vec::new();
    for p in proxies {
        if !known.iter().any(|k| &k.id == p) { return Err("Unknown proxy"); }
        if !chosen.contains(p) { chosen.push(p.clone()); }
    }
    let mut l = pools(s);
    let id = match id {
        Some(id) => {
            let p = l.iter_mut().find(|p| p.id == id).ok_or("Unknown pool")?;
            (p.name, p.proxies) = (name, chosen);
            id.to_string()
        }
        None => {
            if l.len() >= MAX_POOLS { return Err("Too many pools"); }
            l.push(Pool { id: hex(&rand_bytes(5)), name, proxies: chosen });
            l[l.len() - 1].id.clone()
        }
    };
    put_pools(s, &l);
    Ok(id)
}

pub fn remove_pool(s: &mut State, id: &str) -> Result<(), &'static str> {
    if TASKS.iter().any(|t| task_use(s, t).exit == Exit::Pool(id.into())) { return Err("A task uses this pool"); }
    let mut l = pools(s);
    let n = l.len();
    l.retain(|p| p.id != id);
    if l.len() == n { return Err("Unknown pool"); }
    put_pools(s, &l);
    Ok(())
}

// -------------------------------------------------------------- tasks ----
#[derive(Clone, Debug, PartialEq)]
pub enum Exit { Fixed(String), Pool(String) }
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Rotate { Never, Job, Minutes(u64) }
#[derive(Clone, Debug, PartialEq)]
pub struct Use { pub exit: Exit, pub rotate: Rotate }

/// What a task uses: as set on the page, else the exit in config::TASKS.
pub fn task_use(s: &State, t: &Task) -> Use {
    let v = s.get("taskUse").and_then(|u| u.get(t.name));
    let get = |k: &str| v.and_then(|v| v.get(k)).and_then(Value::as_str);
    let exit = match get("exit") {
        Some(e) => match e.strip_prefix("pool:") { Some(p) => Exit::Pool(p.into()), None => Exit::Fixed(if e == "tor" { "tor" } else { "warp" }.into()) },
        None => Exit::Fixed(t.exit.into()),
    };
    let rotate = match get("rotate") {
        Some("job") => Rotate::Job,
        Some("minutes") => Rotate::Minutes(v.and_then(|v| v.get("minutes")).and_then(Value::as_u64).unwrap_or(30).clamp(1, 1440)),
        _ => Rotate::Never,
    };
    Use { exit, rotate }
}

/// Where a task's password is kept: see the top of this file.
fn password_key(s: &State, t: &Task) -> &'static str { if task_use(s, t).exit == Exit::Fixed(t.exit.into()) { "tasks" } else { "poolTasks" } }
pub fn password(s: &State, t: &Task) -> Option<String> {
    s.get(password_key(s, t)).and_then(|x| x.get(t.name)).and_then(Value::as_str).filter(|p| !p.is_empty()).map(str::to_string)
}
pub fn set_password(s: &mut State, t: &Task, pass: String) {
    let key = password_key(s, t);
    for k in ["tasks", "poolTasks"] {
        if !matches!(s.get(k), Some(Value::Object(_))) { s.insert(k.into(), json!({})); }
        if let Some(Value::Object(m)) = s.get_mut(k) { if k == key { m.insert(t.name.into(), pass.clone().into()); } else { m.remove(t.name); } }
    }
}

pub fn set_task(s: &mut State, name: &str, exit: &str, rotate: &str, minutes: u64) -> Result<(), &'static str> {
    let t = TASKS.iter().find(|t| t.name == name).ok_or("Unknown task")?;
    let pass = password(s, t);
    match exit.strip_prefix("pool:") {
        Some(p) if pools(s).iter().any(|x| x.id == p) => {}
        None if exit == "warp" || exit == "tor" => {}
        _ => return Err("Unknown exit"),
    }
    if !["fixed", "job", "minutes"].contains(&rotate) { return Err("Unknown rotation"); }
    if rotate == "minutes" && !(1..=1440).contains(&minutes) { return Err("Rotate every 1 to 1440 minutes"); }
    if !matches!(s.get("taskUse"), Some(Value::Object(_))) { s.insert("taskUse".into(), json!({})); }
    s["taskUse"][name] = json!({ "exit": exit, "rotate": rotate, "minutes": minutes });
    if let Some(p) = pass { set_password(s, t, p); }
    Ok(())
}

pub fn selector(t: &Task) -> String { format!("task-{}", t.name) }

/// The outbounds for sing-box: every proxy in use, and each task's selector. One on a pool starts refused
/// until the panel has picked a proxy; there is nothing for it to fall back to.
pub fn outbounds(s: &State) -> Vec<Value> {
    let l = applied(s);
    let mut o: Vec<Value> = l.iter().map(|p| p.outbound("warp")).collect();
    o.push(json!({ "type": "block", "tag": REFUSED }));
    for t in TASKS.iter() {
        let mut to = vec![REFUSED.to_string(), "warp".into(), "tor".into()];
        to.extend(l.iter().map(Proxy::tag));
        let start = match task_use(s, t).exit { Exit::Fixed(e) => e, Exit::Pool(_) => REFUSED.into() };
        o.push(json!({ "type": "selector", "tag": selector(t), "outbounds": to, "default": start, "interrupt_exist_connections": false }));
    }
    o
}

// ------------------------------------------------------------- choosing ----
/// Test results per proxy id: ok, ip, country, ms, at, lastOk, error. Never the login.
pub type Health = Map<String, Value>;

fn works(h: &Health, id: &str) -> bool { h.get(id).and_then(|v| v.get("ok")).and_then(Value::as_bool).unwrap_or(false) }

/// The proxies of a pool a task may leave by now, in the pool's order: switched on, passed their last test,
/// and in sing-box exactly as they are on the page.
fn usable(s: &State, h: &Health, pool: &str) -> Vec<String> {
    let (l, a) = (list(s), applied(s));
    pools(s).into_iter().find(|p| p.id == pool).map(|p| p.proxies).unwrap_or_default().into_iter()
        .filter(|id| works(h, id) && l.iter().any(|x| &x.id == id && x.on && a.iter().any(|y| x.same_outbound(y))))
        .map(|id| format!("p-{id}")).collect()
}

/// The next usable one after `cur` in the pool's whole order, so a proxy that dropped out keeps its turn.
fn next_after(order: &[String], usable: &[String], cur: &str) -> Option<String> {
    let at = order.iter().position(|x| x == cur).map(|i| i + 1).unwrap_or(0);
    (0..order.len()).map(|i| &order[(at + i) % order.len()]).find(|x| usable.contains(x)).cloned()
}

/// Where each task's selector stands, since when, and the last proxy it was on.
#[derive(Default)]
pub struct Slot {
    pub on: String,
    pub since: u64,
    last: String,
    /// The outbounds the open connections were last held to, and how often.
    held: (Vec<String>, u8),
}
pub type Slots = HashMap<&'static str, Slot>;

/// Puts a task's selector where it belongs: called every few seconds, when a setting changed, and with
/// `next` when the task starts a job. Connections open on a way the task may no longer use are closed,
/// however long ago it left that way; after an ordinary rotation they finish where they are. Returns the outbound now in use.
pub fn steer(api: crate::Api, s: &State, h: &Health, slots: &mut Slots, t: &Task, now_ms: u64, next: bool) -> Result<String, String> {
    let sel = selector(t);
    let now = api("GET", &format!("/proxies/{sel}"), None)?.and_then(|v| v.get("now").and_then(Value::as_str).map(str::to_string)).ok_or("no answer about the task's selector")?;
    let slot = slots.entry(t.name).or_default();
    if slot.on != now { (slot.on, slot.since) = (now.clone(), now_ms); }
    let u = task_use(s, t);
    let (want, may) = match &u.exit {
        Exit::Fixed(e) => (e.clone(), vec![e.clone()]),
        Exit::Pool(p) => {
            let order: Vec<String> = pools(s).into_iter().find(|x| &x.id == p).map(|x| x.proxies.iter().map(|i| format!("p-{i}")).collect()).unwrap_or_default();
            let ok = usable(s, h, p);
            let good = ok.contains(&now);
            let due = match u.rotate { Rotate::Never => false, Rotate::Job => next, Rotate::Minutes(m) => now_ms.saturating_sub(slot.since) >= m * 60_000 };
            let from = if now.starts_with("p-") { &now } else { &slot.last };
            let want = if good && !due { now.clone() }
                else if now == REFUSED && !next && ok.contains(&slot.last) { slot.last.clone() }   // sing-box restarted: back to where it was
                else { next_after(&order, &ok, from).unwrap_or_else(|| REFUSED.into()) };
            (want, ok)
        }
    };
    if want.starts_with("p-") { slot.last = want.clone(); }
    if want != now {
        api("PUT", &format!("/proxies/{sel}"), Some(json!({ "name": want })))?;
        (slot.on, slot.since) = (want.clone(), now_ms);
    } else if u.rotate != Rotate::Never && matches!(u.rotate, Rotate::Minutes(m) if now_ms.saturating_sub(slot.since) >= m * 60_000) {
        slot.since = now_ms;   // a pool of one: its turn starts again
    }
    // Twice, for a connection that was being opened during the first; and again until it has worked.
    if slot.held.0 != may { slot.held = (may, 0); }
    if slot.held.1 < 2 && close_others(api, &sel, &slot.held.0) { slot.held.1 += 1; }
    Ok(want)
}

/// Moves a task to the exit just saved for it. sing-box's file says it already, so when the running one does
/// not take the move (tried twice), `restart` has it start from the file: the task never stays on its old exit.
pub fn settle(mut steer: impl FnMut() -> bool, restart: impl FnOnce()) { if !steer() && !steer() { restart(); } }

/// Ends the connections that left through this selector by an outbound that is not in `keep`. False when
/// some may be left.
fn close_others(api: crate::Api, sel: &str, keep: &[String]) -> bool {
    let Ok(Some(c)) = api("GET", "/connections", None) else { return false };
    let mut all = true;
    for x in c.get("connections").and_then(Value::as_array).into_iter().flatten() {
        let chain: Vec<&str> = x.get("chains").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).collect();
        let Some(id) = x.get("id").and_then(Value::as_str).filter(|i| !i.is_empty() && i.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')) else { continue };
        if chain.contains(&sel) && !chain.first().is_some_and(|c| keep.iter().any(|k| k == c)) { all &= api("DELETE", &format!("/connections/{id}"), None).is_ok(); }
    }
    all
}

/// Asks sing-box to send one small request through a proxy.
pub fn answers(api: crate::Api, tag: &str) -> bool {
    api("GET", &format!("/proxies/{tag}/delay?timeout=3000&url=https%3A%2F%2F1.1.1.1%2Fcdn-cgi%2Ftrace"), None).is_ok()
}

/// Notes a test result: `r` as probe::test_proxies gives it.
pub fn note(h: &mut Health, id: &str, r: &Value, now_ms: u64) {
    let ok = r.get("ok").and_then(Value::as_bool).unwrap_or(false);
    let last = if ok { Value::from(now_ms) } else { h.get(id).and_then(|v| v.get("lastOk")).cloned().unwrap_or(Value::Null) };
    let mut n = json!({ "ok": ok, "at": now_ms, "lastOk": last });
    for k in ["ip", "country", "ms", "error"] { if let Some(v) = r.get(k) { n[k] = v.clone(); } }
    h.insert(id.into(), n);
}

// ----------------------------------------------------------------- page ----
/// What the page shows: no names or passwords, only that there are some.
pub fn view(s: &State, h: &Health, slots: &Slots) -> Value {
    let (l, a) = (list(s), applied(s));
    let label = |tag: &str| l.iter().chain(a.iter()).find(|p| p.tag() == tag).map(|p| p.label.clone());
    json!({
        "pending": pending(s),
        "max": MAX_PROXIES,
        "list": l.iter().map(|p| json!({ "id": p.id, "label": p.label, "kind": p.kind, "address": format!("{}:{}", p.host, p.port), "on": p.on,
            "applied": a.iter().any(|x| p.same_outbound(x)), "test": h.get(&p.id) })).collect::<Vec<_>>(),
        "pools": pools(s).iter().map(|p| json!({ "id": p.id, "name": p.name, "proxies": p.proxies })).collect::<Vec<_>>(),
        "tasks": TASKS.iter().map(|t| {
            let u = task_use(s, t);
            let slot = slots.get(t.name);
            let on = slot.map(|x| x.on.as_str()).unwrap_or("");
            let (rotate, minutes) = match u.rotate { Rotate::Never => ("fixed", 30), Rotate::Job => ("job", 30), Rotate::Minutes(m) => ("minutes", m) };
            json!({ "name": t.name, "exit": match &u.exit { Exit::Fixed(e) => e.clone(), Exit::Pool(p) => format!("pool:{p}") }, "rotate": rotate, "minutes": minutes,
                "now": if on.starts_with("p-") { label(on) } else { (!on.is_empty()).then(|| on.to_string()) }, "since": slot.map(|x| x.since),
                "lastOk": on.strip_prefix("p-").and_then(|id| h.get(id)).and_then(|v| v.get("lastOk")) })
        }).collect::<Vec<_>>(),
    })
}

// -------------------------------------------------------------- control ----
/// Where sing-box sends a task that asks for CONTROL_HOST: a SOCKS server on a loopback port that Windows
/// picks. sing-box signs in there with the task's name, so a task can only ask about itself. The answer is
/// a small HTTP one: GET /next (a job starts) or GET /now.
pub struct Control { pub port: u16, pub secret: String }

/// (status, body) for a task's question; `next`: a job starts.
pub type Answer = Arc<dyn Fn(&'static Task, bool) -> (u16, Value) + Send + Sync>;

impl Control {
    pub fn start(answer: Answer, not: &[u16]) -> std::io::Result<Control> {
        let (l, _, port) = crate::blocklist::free_port(not)?;
        let secret = b64url(&rand_bytes(24));
        let known = secret.clone();
        let busy = Arc::new(AtomicU64::new(0));
        let ok = spawn_thread("task-control", 64 * 1024, move || {
            for c in l.incoming() {
                let Ok(c) = c else { continue };
                if busy.load(Ordering::Relaxed) >= 16 { continue; }
                busy.fetch_add(1, Ordering::Relaxed);
                let (done, secret, answer) = (busy.clone(), known.clone(), answer.clone());
                if !spawn_thread("task-ask", 128 * 1024, move || { let _ = serve(c, &secret, &answer); done.fetch_sub(1, Ordering::Relaxed); }) { busy.fetch_sub(1, Ordering::Relaxed); }
            }
        });
        if ok { Ok(Control { port, secret }) } else { Err(std::io::Error::other("no thread")) }
    }
}

fn serve(mut c: TcpStream, secret: &str, answer: &Answer) -> std::io::Result<()> {
    let no = || std::io::Error::other("refused");
    c.set_read_timeout(Some(Duration::from_secs(5)))?;
    c.set_write_timeout(Some(Duration::from_secs(5)))?;
    let some = |c: &mut TcpStream| -> std::io::Result<Vec<u8>> { let mut n = [0u8; 1]; c.read_exact(&mut n)?; let mut b = vec![0u8; n[0] as usize]; c.read_exact(&mut b)?; Ok(b) };
    let mut b = [0u8; 4];
    c.read_exact(&mut b[..1])?;
    if b[0] != 5 || !some(&mut c)?.contains(&2) { return Err(no()); }
    c.write_all(&[5, 2])?;
    c.read_exact(&mut b[..1])?;
    let (user, pass) = (some(&mut c)?, some(&mut c)?);
    let who = TASKS.iter().find(|t| t.name.as_bytes() == user);
    let Some(t) = who.filter(|_| crate::auth::same_secret(&String::from_utf8_lossy(&pass), secret)) else { c.write_all(&[1, 1])?; return Err(no()) };
    c.write_all(&[1, 0])?;
    c.read_exact(&mut b)?;
    match b[3] { 1 => { c.read_exact(&mut [0u8; 4])?; } 4 => { c.read_exact(&mut [0u8; 16])?; } _ => { some(&mut c)?; } }
    c.read_exact(&mut b[..2])?;
    c.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])?;
    let mut req = Vec::new();
    let mut chunk = [0u8; 1024];
    while crate::find(&req, b"\r\n\r\n").is_none() {
        let n = c.read(&mut chunk)?;
        if n == 0 || req.len() > 8192 { return Err(no()); }
        req.extend_from_slice(&chunk[..n]);
    }
    let (status, body) = if req.starts_with(b"GET /next ") { answer(t, true) } else if req.starts_with(b"GET /now ") { answer(t, false) } else { (404, json!({ "error": "GET /next or /now" })) };
    let body = body.to_string();
    c.write_all(format!("HTTP/1.1 {status} {}\r\ncontent-type: application/json\r\ncache-control: no-store\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        match status { 200 => "OK", 404 => "Not Found", _ => "Service Unavailable" }, body.len()).as_bytes())
}

/// What a task is told: the kind of exit, the proxy's label, or that there is none.
pub fn told(s: &State, on: &str) -> (u16, Value) {
    match on.strip_prefix("p-") {
        Some(id) => (200, json!({ "exit": "pool", "proxy": applied(s).iter().find(|p| p.id == id).map(|p| p.label.clone()) })),
        None if on == REFUSED => (503, json!({ "error": "no proxy in the pool works" })),
        None => (200, json!({ "exit": on })),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    const T: &Task = &TASKS[0];

    fn with(n: usize) -> (State, Health, Vec<String>, String) {
        let mut s = State::new();
        let text: String = (1..=n).map(|i| format!("8.8.8.{i}:1080:me:secret{i}\n")).collect();
        let ids = add(&mut s, &text, "socks5", "").unwrap();
        apply(&mut s);
        let pool = set_pool(&mut s, None, "All", &ids).unwrap();
        let mut h = Health::new();
        for i in &ids { note(&mut h, i, &json!({ "ok": true, "ip": "9.9.9.9" }), 5); }
        (s, h, ids, pool)
    }

    #[test]
    fn lines_are_read_in_the_forms_sellers_use() {
        for (line, kind, host) in [("8.8.8.8:1080:me:pa:ss", "socks5", "8.8.8.8"), ("me:pa:ss@8.8.8.8:1080", "socks5", "8.8.8.8"), ("http://me:pa:ss@Gate.Seller.com:1080/", "http", "gate.seller.com"),
            ("8.8.8.8:1080@me:pa:ss", "socks5", "8.8.8.8"), ("socks5h://me:pa:ss@[2606:4700::1]:1080", "socks5", "2606:4700::1"), ("[2606:4700::1]:1080:me:pa:ss", "socks5", "2606:4700::1"), ("http://me:p%61:s%73@8.8.8.8:1080", "http", "8.8.8.8")] {
            let p = parse_line(line, "socks5").unwrap_or_else(|e| panic!("{line}: {e}"));
            assert_eq!((p.kind.as_str(), p.host.as_str(), p.port, p.user.as_str(), p.pass.as_str()), (kind, host, 1080, "me", "pa:ss"), "{line}");
        }
        // Passwords with the separators in them.
        for (line, pass) in [("8.8.8.8:1080:me:p@ss/", "p@ss/"), ("me:p@ss@8.8.8.8:1080", "p@ss"), ("8.8.8.8:1080@me:1234", "1234"), ("me:1234@8.8.8.8:1080", "1234"), ("8.8.8.8:1080:me:50%41", "50%41")] {
            let p = parse_line(line, "socks5").unwrap_or_else(|e| panic!("{line}: {e}"));
            assert_eq!((p.host.as_str(), p.port, p.user.as_str(), p.pass.as_str()), ("8.8.8.8", 1080, "me", pass), "{line}");
        }
        assert!(parse_line("10.0.0.1:1080:me:x", "socks5").unwrap_err().contains("public"));
        for bad in ["8.8.8.8", "8.8.8.8:1080", "8.8.8.8:0:a:b", "8.8.8.8:99999:a:b", "8.8.8.8:80:a:", ":@8.8.8.8:80", "https://a:b@8.8.8.8:80", "ss://a:b@8.8.8.8:80"] { assert!(parse_line(bad, "socks5").is_err(), "{bad}"); }
    }

    #[test]
    fn only_public_addresses_are_taken() {
        for h in ["127.0.0.1", "10.0.0.1", "192.168.1.1", "172.16.0.1", "169.254.1.1", "100.64.0.1", "0.0.0.0", "224.0.0.1", "255.255.255.255", "198.18.0.1", "[::1]", "[::]", "[fd00::1]", "[fe80::1]",
            "[::ffff:8.8.8.8]", "[2002:7f00:1::]", "[2001:db8::1]", "localhost", "nas.local", "router.lan", "printer", "127.1", "0x7f.1", "vpn.spherein.space", "x.internal", "a.onion"] {
            assert!(public_host(h).is_none(), "{h}");
        }
        for h in ["8.8.8.8", "[2606:4700::1]", "gate.seller.com"] { assert!(public_host(h).is_some(), "{h}"); }
    }

    #[test]
    fn adding_is_all_or_nothing_and_nothing_shows_a_password() {
        let mut s = State::new();
        assert!(add(&mut s, "8.8.8.8:1:a:hunter2\nnonsense", "socks5", "").is_err());
        assert!(list(&s).is_empty());
        assert_eq!(add(&mut s, "8.8.8.8:1:nameA:hunter2\n8.8.8.8:1:nameA:hunter2\n8.8.8.9:1:nameA:hunter2", "socks5", "Shop").unwrap().len(), 2);
        assert!(add(&mut s, "8.8.8.8:1:nameA:hunter2", "socks5", "").is_err());
        let v = view(&s, &Health::new(), &Slots::new()).to_string();
        assert!(v.contains("Shop 1") && !v.contains("hunter2") && !v.contains("nameA"));
        assert!(pending(&s));
        apply(&mut s);
        assert!(!pending(&s));
        let id = list(&s)[0].id.clone();
        edit(&mut s, &id, |p| { p.on = false; p.label = "x".into(); }).unwrap();
        assert!(!pending(&s));   // no restart for a label or the switch
        remove(&mut s, &id).unwrap();
        assert!(pending(&s));
        let many: String = (0..=MAX_PROXIES).map(|i| format!("8.8.4.{i}:1:a:b\n")).collect();
        assert!(add(&mut s, &many, "socks5", "").is_err());
    }

    #[test]
    fn a_task_on_a_pool_starts_refused_and_the_others_on_their_exit() {
        let (mut s, _, _, pool) = with(2);
        let sel = |s: &State| outbounds(s).into_iter().find(|o| o["tag"] == selector(T)).unwrap();
        assert_eq!(sel(&s)["default"], "warp");
        set_password(&mut s, T, "pw".into());
        assert_eq!(s["tasks"][T.name], "pw");
        set_task(&mut s, T.name, &format!("pool:{pool}"), "job", 30).unwrap();
        // An exe that knows no pools looks here, and must not find the login it would send by WARP.
        assert!(s["tasks"].get(T.name).is_none());
        assert_eq!(password(&s, T).unwrap(), "pw");
        assert!(outbounds(&s).iter().filter(|o| o["tag"].as_str().unwrap().starts_with("p-")).all(|o| o["detour"] == "warp"));
        assert_eq!(sel(&s)["default"], REFUSED);
        assert_eq!(sel(&s)["outbounds"].as_array().unwrap().len(), 5);
        assert!(remove_pool(&mut s, &pool).is_err());
        set_task(&mut s, T.name, "tor", "fixed", 30).unwrap();
        assert_eq!(sel(&s)["default"], "tor");
        // Nor on Tor: the older exe has one exit per task, and it is WARP.
        assert!(s["tasks"].get(T.name).is_none());
        assert_eq!(password(&s, T).unwrap(), "pw");
        set_task(&mut s, T.name, T.exit, "fixed", 30).unwrap();
        assert_eq!((password(&s, T).unwrap().as_str(), &s["tasks"][T.name]), ("pw", &json!("pw")));
        assert!(s["poolTasks"].get(T.name).is_none());
        remove_pool(&mut s, &pool).unwrap();
        assert!(set_task(&mut s, T.name, &format!("pool:{pool}"), "job", 30).is_err());
        assert!(set_task(&mut s, T.name, "direct", "fixed", 30).is_err() && set_task(&mut s, "x", "warp", "fixed", 30).is_err());
        // A pool that is gone from a hand-edited file refuses too.
        s["taskUse"][T.name]["exit"] = "pool:gone".into();
        assert_eq!(sel(&s)["default"], REFUSED);
    }

    #[test]
    fn a_move_that_sing_box_does_not_take_ends_in_a_restart() {
        let (mut s, h, _, pool) = with(1);
        set_task(&mut s, T.name, &format!("pool:{pool}"), "fixed", 30).unwrap();
        // How often moving fails; whether it was restarted; where the running one stands without a restart.
        for (fails, restarted, on) in [(0, false, true), (1, false, true), (9, true, false)] {
            let (left, now, again) = (std::cell::Cell::new(fails), Mutex::new("warp".to_string()), std::cell::Cell::new(false));
            let api = |m: &str, p: &str, b: Option<Value>| -> Result<Option<Value>, String> {
                match m {
                    "PUT" if left.get() > 0 => { left.set(left.get() - 1); Err("timeout".into()) }
                    "PUT" => { *now.lock().unwrap() = b.unwrap()["name"].as_str().unwrap().into(); Ok(None) }
                    _ if p == "/connections" => Ok(Some(json!({ "connections": [] }))),
                    _ => Ok(Some(json!({ "now": *now.lock().unwrap() }))),
                }
            };
            let mut slots = Slots::new();
            settle(|| steer(&api, &s, &h, &mut slots, T, 1, false).is_ok(), || again.set(true));
            assert_eq!((again.get(), now.lock().unwrap().starts_with("p-")), (restarted, on), "{fails} failure(s)");
        }
    }

    /// A sing-box with one selector and one open connection per proxy.
    struct Fake { now: Mutex<String>, closed: Mutex<Vec<String>>, ids: Vec<String>, down: std::sync::atomic::AtomicBool }
    impl Fake {
        fn api(&self, m: &str, p: &str, b: Option<Value>) -> Result<Option<Value>, String> {
            match m {
                "PUT" => { *self.now.lock().unwrap() = b.unwrap()["name"].as_str().unwrap().into(); Ok(None) }
                "DELETE" if self.down.load(Ordering::SeqCst) => Err("timeout".into()),
                "DELETE" => { self.closed.lock().unwrap().push(p.rsplit('/').next().unwrap().into()); Ok(None) }
                _ if p == "/connections" => Ok(Some(json!({ "connections": self.ids.iter().map(|i| json!({ "id": i, "chains": [format!("p-{i}"), selector(T)] })).collect::<Vec<_>>() }))),
                _ => Ok(Some(json!({ "now": *self.now.lock().unwrap() }))),
            }
        }
    }

    #[test]
    fn proxies_take_turns_and_a_dead_one_is_left_out() {
        let (mut s, mut h, ids, pool) = with(3);
        let f = Fake { now: Mutex::new(REFUSED.into()), closed: Mutex::default(), ids: ids.clone(), down: Default::default() };
        let tag = |i: usize| format!("p-{}", ids[i]);
        let mut slots = Slots::new();
        let mut go = |s: &State, h: &Health, at: u64, next: bool| steer(&|m, p, b| f.api(m, p, b), s, h, &mut slots, T, at, next).unwrap();
        let closed = || std::mem::take(&mut *f.closed.lock().unwrap());
        set_task(&mut s, T.name, &format!("pool:{pool}"), "job", 30).unwrap();
        assert_eq!([go(&s, &h, 0, false), go(&s, &h, 0, false)], [tag(0), tag(0)]);
        closed();
        // A new one for each job, and only then. Open connections finish.
        assert_eq!([go(&s, &h, 1, false), go(&s, &h, 2, true), go(&s, &h, 3, true), go(&s, &h, 4, true)], [tag(0), tag(1), tag(2), tag(0)]);
        assert!(closed().is_empty());
        // The one in use dies: on to the next, and its connections end.
        note(&mut h, &ids[0], &json!({ "ok": false, "error": "x" }), 9);
        assert_eq!(h[&ids[0]]["lastOk"], 5);
        assert_eq!(go(&s, &h, 5, false), tag(1));
        assert!(closed().contains(&ids[0]));
        assert_eq!([go(&s, &h, 6, true), go(&s, &h, 7, true)], [tag(2), tag(1)]);
        // Switched off, then nothing left: refused, never another exit.
        edit(&mut s, &ids[1], |p| p.on = false).unwrap();
        assert_eq!(go(&s, &h, 8, false), tag(2));
        remove(&mut s, &ids[2]).unwrap();
        assert_eq!(go(&s, &h, 9, false), REFUSED);
        assert_eq!(go(&s, &h, 10, true), REFUSED);
        // Back when it works again.
        note(&mut h, &ids[0], &json!({ "ok": true }), 11);
        assert_eq!(go(&s, &h, 11, false), tag(0));
        // By time.
        edit(&mut s, &ids[1], |p| p.on = true).unwrap();
        set_task(&mut s, T.name, &format!("pool:{pool}"), "minutes", 2).unwrap();
        assert_eq!([go(&s, &h, 12, true), go(&s, &h, 119_000, false), go(&s, &h, 121_000, false), go(&s, &h, 122_000, false), go(&s, &h, 241_000, false)], [tag(0), tag(0), tag(1), tag(1), tag(0)]);
        // A restarted sing-box is on "refused" again.
        *f.now.lock().unwrap() = REFUSED.into();
        assert!(go(&s, &h, 242_000, false).starts_with("p-"));
        // And goes back to the proxy it was on.
        set_task(&mut s, T.name, &format!("pool:{pool}"), "fixed", 2).unwrap();
        let on = go(&s, &h, 242_100, false);
        *f.now.lock().unwrap() = REFUSED.into();
        assert_eq!(go(&s, &h, 242_200, false), on);
        // One that fails while the task is on another still loses what is open through it.
        go(&s, &h, 242_300, false);
        closed();
        let other = ids[..2].iter().find(|i| format!("p-{i}") != on).unwrap();
        note(&mut h, other, &json!({ "ok": false }), 12);
        assert_eq!(go(&s, &h, 242_400, false), on);
        assert!(closed().contains(other));
        // Another exit for the task: what was open through a proxy ends, also when that fails at first.
        go(&s, &h, 242_500, false);
        closed();
        set_task(&mut s, T.name, "warp", "fixed", 30).unwrap();
        f.down.store(true, Ordering::SeqCst);
        for at in 0..5 { assert_eq!(go(&s, &h, 243_000 + at, false), "warp"); }
        assert!(closed().is_empty());
        f.down.store(false, Ordering::SeqCst);
        go(&s, &h, 244_000, false);
        assert_eq!(closed().len(), 3);
    }
}
