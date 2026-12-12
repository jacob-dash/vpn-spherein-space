// vpn.spherein.space: runs sing-box + Tor, serves the control page, and hands the
// secret websocket path to sing-box so phones and PCs can tunnel in through
// Cloudflare. A port of src/server.js (same routes, same checks, same files on disk).
//
//   browser/app -> Cloudflare -> cloudflared -> sphere-auth (8700) -> here (8850)
//                                                  |                   |- <wsPath> websocket -> sing-box VLESS (8851)
//                                                  |                   `- page + /api (needs X-Sphere-Auth)
//                                                  `- enforce: only <wsPath> passes without a portal session
//
// No console and no wrapper: the scheduled task starts this exe directly and it writes
// %LOCALAPPDATA%\sphere-vpn\server.log itself.
#![windows_subsystem = "windows"]

mod auth;
mod config;
mod owners;
mod probe;
mod sphere_auth;
mod sphere_kit;
mod util;

use std::collections::HashMap;
use std::ffi::c_void;
use std::fs;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use base64::Engine;
use serde_json::{json, Map, Value};

use config::{join, Paths, Ports, EXITS, HOST, PROFILES};
use probe::NO_WINDOW;
use util::{iso, now_iso, pretty, spawn_thread, truthy};

#[link(name = "kernel32")]
extern "system" {
    fn TerminateProcess(handle: *mut c_void, code: u32) -> i32;
    fn CreateJobObjectW(attrs: *mut c_void, name: *const u16) -> *mut c_void;
    fn SetInformationJobObject(job: *mut c_void, class: i32, info: *const c_void, len: u32) -> i32;
    fn AssignProcessToJobObject(job: *mut c_void, process: *mut c_void) -> i32;
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
    fn QueryFullProcessImageNameW(process: *mut c_void, flags: u32, name: *mut u16, size: *mut u32) -> i32;
    fn CloseHandle(handle: *mut c_void) -> i32;
}

// ------------------------------------------------------------------- job ----
// sing-box, Tor and the remote-test client live in a kill-on-close job: however the panel
// ends (crash, abort, taskkill without /T), Windows ends them too, so no orphan keeps the ports.
#[repr(C)]
#[derive(Default)]
struct BasicLimit {
    per_process_user_time: i64,
    per_job_user_time: i64,
    limit_flags: u32,
    min_working_set: usize,
    max_working_set: usize,
    active_process_limit: u32,
    affinity: usize,
    priority_class: u32,
    scheduling_class: u32,
}
#[repr(C)]
#[derive(Default)]
struct ExtendedLimit {
    basic: BasicLimit,
    io: [u64; 6],
    process_memory_limit: usize,
    job_memory_limit: usize,
    peak_process_memory: usize,
    peak_job_memory: usize,
}
const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x2000;
const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION: i32 = 9;

fn make_job() -> Option<usize> {
    unsafe {
        let job = CreateJobObjectW(std::ptr::null_mut(), std::ptr::null());
        if job.is_null() { return None; }
        let mut info = ExtendedLimit::default();
        info.basic.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ok = SetInformationJobObject(job, JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
            &info as *const ExtendedLimit as *const c_void, std::mem::size_of::<ExtendedLimit>() as u32);
        if ok == 0 { CloseHandle(job); return None; }
        Some(job as usize)
    }
}

fn into_job(job: Option<usize>, child: &Child) {
    if let Some(j) = job {
        if unsafe { AssignProcessToJobObject(j as *mut c_void, child.as_raw_handle()) } == 0 {
            log!("could not put PID {} in the panel's job: {}", child.id(), std::io::Error::last_os_error());
        }
    }
}

// Ends a process from an earlier run, but only if that PID still runs `exe` (a PID can be reused).
fn end_leftover(pid: u32, exe: &str) {
    const PROCESS_TERMINATE: u32 = 0x0001;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    unsafe {
        let h = OpenProcess(PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() { return; }
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        if QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) != 0 {
            let name = String::from_utf16_lossy(&buf[..len as usize]);
            if name.eq_ignore_ascii_case(exe) {
                log!("ending leftover {exe} (PID {pid}) from an earlier run");
                TerminateProcess(h, 1);
            }
        }
        CloseHandle(h);
    }
}

// children.pids: "<pid>\t<exe>" per running child, so the next start can end exactly those.
fn record_children() {
    let a = app();
    let lines: String = a.procs.iter()
        .filter_map(|p| lock(&p.pid).clone().map(|(pid, exe)| format!("{pid}\t{exe}\n"))).collect();
    let _ = sphere_kit::write_atomic(std::path::Path::new(&a.paths.children()), lines.as_bytes());
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

// ------------------------------------------------------------------ state ----
struct ProcInfo {
    running: bool,
    started_at: SystemTime,
    started: Instant,
    restarts: u64,
    failures: u32,
    last_exit: Option<(Option<i32>, String)>,
    blocked: Option<&'static str>,
    expect_exit: bool,
    killed: bool,
}
struct Proc {
    name: &'static str,
    info: Mutex<ProcInfo>,
    handle: Mutex<Option<usize>>,   // the running child's process handle, for a deliberate kill
    pid: Mutex<Option<(u32, String)>>,   // its PID and exe, for children.pids
}
impl Proc {
    fn new(name: &'static str) -> Proc {
        Proc { name, handle: Mutex::new(None), pid: Mutex::new(None), info: Mutex::new(ProcInfo { running: false, started_at: SystemTime::now(), started: Instant::now(),
            restarts: 0, failures: 0, last_exit: None, blocked: None, expect_exit: false, killed: false }) }
    }
}

#[derive(Default)]
struct Tunnels {
    open: usize,
    pending: usize,
    pending_by_ip: HashMap<String, usize>,
}

struct App {
    ports: Ports,
    paths: Paths,
    state: Mutex<Map<String, Value>>,
    results: Mutex<Map<String, Value>>,
    procs: [Proc; 2],   // sing-box, tor
    tor_progress: AtomicU32,
    testing: AtomicBool,
    tunnels: Mutex<Tunnels>,
    mutate: Mutex<()>,   // one state-changing request at a time
    started: Instant,
    pinned: Vec<(String, String)>,   // file -> sha256, from bin.sha256
    tor_helpers: Vec<String>,
    job: Option<usize>,
}
static APP: OnceLock<App> = OnceLock::new();
fn app() -> &'static App {
    APP.get().expect("app not ready")
}

// ------------------------------------------------------------- integrity ----
// bin.sha256 in the repo pins the exact sing-box, Tor and pluggable-transport builds.
// A binary that doesn't match (swapped, patched, half-copied) is never started.
fn read_manifest(paths: &Paths) -> Vec<(String, String)> {
    let mut pinned = Vec::new();
    match fs::read_to_string(join(&paths.root, "bin.sha256")) {
        Err(e) => log!("INTEGRITY: cannot read bin.sha256: {e}"),
        Ok(text) => {
            for line in text.lines() {
                let line = line.trim_end_matches('\r');
                // ^([0-9a-f]{64})\s+\*?(\S.*)$
                if line.len() < 66 || !line.is_char_boundary(64) { continue; }
                let (hash, rest) = line.split_at(64);
                if !hash.bytes().all(|b| b.is_ascii_hexdigit()) { continue; }
                let name = rest.trim_start();
                if name.len() == rest.len() { continue; }
                let name = name.strip_prefix('*').unwrap_or(name).trim();
                if name.is_empty() { continue; }
                let file = join(&paths.bin, &name.replace('/', "\\"));
                pinned.retain(|(f, _): &(String, String)| f != &file);
                pinned.push((file, hash.to_lowercase()));
            }
        }
    }
    pinned
}

fn sha256_of(f: &mut fs::File) -> std::io::Result<String> {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 { break; }
        ctx.update(&buf[..n]);
    }
    Ok(util::hex(ctx.finish().as_ref()))
}

// The file's bytes are hashed on every start (no size/mtime shortcut: both can be set back),
// through a handle that lets others read but not write, rename or delete the file. The handle
// comes back to the caller, who keeps it until the process has started, so nothing can swap the
// file between the check and the start. Tor's transports are started by Tor later; for those the
// check is the hash alone.
const FILE_SHARE_READ: u32 = 1;

fn verify_binary(paths: &Paths, pinned: &[(String, String)], file: &str) -> Result<fs::File, String> {
    let rel = file.strip_prefix(&format!("{}\\", paths.bin)).unwrap_or(file).to_string();
    let Some((_, want)) = pinned.iter().find(|(f, _)| f == file) else {
        log!("INTEGRITY: {rel} is not listed in bin.sha256; refusing to start it");
        return Err(format!("{rel} is not listed in bin.sha256"));
    };
    let mut f = match fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).open(file) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            log!("INTEGRITY: {rel} is missing; refusing to start it");
            return Err(format!("{rel} is missing"));
        }
        Err(e) => {
            log!("INTEGRITY: cannot open {rel} for checking ({e}); refusing to start it");
            return Err(format!("cannot open {rel}"));
        }
    };
    let got = sha256_of(&mut f).unwrap_or_else(|e| format!("(unreadable: {e})"));
    if &got != want {
        log!("INTEGRITY: {rel} sha256 {got} does not match bin.sha256 ({want}); REFUSING TO START IT. If this was a deliberate upgrade, update bin.sha256 (see README).");
        return Err(format!("{rel} failed its integrity check"));
    }
    Ok(f)
}

// Starts a pinned binary from the bin folder: checked, held while it starts, put in the job.
enum SpawnError {
    Integrity(String),   // missing, unlisted or changed: never started
    Start(String),       // checked, but Windows could not start it
}
impl SpawnError {
    fn text(self) -> String { match self { SpawnError::Integrity(e) | SpawnError::Start(e) => e } }
}

fn spawn_pinned(exe: &str, args: &[String], cwd: &str, piped: bool) -> Result<Child, SpawnError> {
    let a = app();
    let guard = verify_binary(&a.paths, &a.pinned, exe).map_err(SpawnError::Integrity)?;
    let out = || if piped { Stdio::piped() } else { Stdio::null() };
    let child = Command::new(exe).args(args).current_dir(cwd)
        .stdin(Stdio::null()).stdout(out()).stderr(out()).creation_flags(NO_WINDOW).spawn()
        .map_err(|e| SpawnError::Start(e.to_string()))?;
    drop(guard);
    into_job(a.job, &child);
    Ok(child)
}

// ------------------------------------------------------------- processes ----
fn supervise(idx: usize, exe: String, args: Vec<String>, log_file: String) {
    let a = app();
    let p = &a.procs[idx];
    let name = p.name;
    loop {
        // Tor launches the pluggable transports itself, so check them before Tor starts.
        util::cap_foreign_log(&log_file, 2 * util::log_cap(), false);
        let helpers_ok = name != "tor" || a.tor_helpers.iter().all(|f| verify_binary(&a.paths, &a.pinned, f).is_ok());
        let spawned = if helpers_ok { spawn_pinned(&exe, &args, &a.paths.data, true) } else { Err(SpawnError::Integrity(String::new())) };
        if let Err(SpawnError::Integrity(_)) = spawned {
            lock(&p.info).blocked = Some("binary failed its integrity check");
            std::thread::sleep(Duration::from_secs(5 * 60));   // re-checked, so restoring the right file recovers without a restart
            continue;
        }
        lock(&p.info).blocked = None;
        let started = Instant::now();
        let code = match spawned {
            Err(e) => { log!("{name} could not be started: {}", e.text()); None }
            Ok(mut child) => {
                *lock(&p.handle) = Some(child.as_raw_handle() as usize);
                *lock(&p.pid) = Some((child.id(), exe.clone()));
                record_children();
                {
                    let mut i = lock(&p.info);
                    i.running = true; i.started_at = SystemTime::now(); i.started = started; i.killed = false;
                }
                if let Some(mut out) = child.stdout.take() {
                    spawn_thread(&format!("{name}-out"), 64 * 1024, move || {
                        let mut buf = Vec::new();
                        let mut chunk = [0u8; 2048];
                        loop {
                            let n = match out.read(&mut chunk) { Ok(0) | Err(_) => break, Ok(n) => n };
                            buf.extend_from_slice(&chunk[..n]);
                            while let Some(i) = buf.iter().position(|&b| b == b'\n') {
                                let line: Vec<u8> = buf.drain(..=i).collect();
                                if name == "tor" { tor_line(String::from_utf8_lossy(&line).trim()); }
                            }
                            if buf.len() > 65_536 { buf.clear(); }
                        }
                    });
                }
                if let Some(mut err) = child.stderr.take() {
                    spawn_thread(&format!("{name}-err"), 64 * 1024, move || {
                        let mut chunk = [0u8; 4096];
                        loop {
                            let n = match err.read(&mut chunk) { Ok(0) | Err(_) => break, Ok(n) => n };
                            let text: String = String::from_utf8_lossy(&chunk[..n]).trim().chars().take(400).collect();
                            log!("[{name}] {text}");
                        }
                    });
                }
                let status = child.wait();
                *lock(&p.handle) = None;
                *lock(&p.pid) = None;
                record_children();
                status.ok().and_then(|s| s.code())
            }
        };
        let wait = {
            let mut i = lock(&p.info);
            i.running = false;
            i.last_exit = Some((if i.killed { None } else { code }, now_iso()));
            // A deliberate kill (new links) restarts at once and doesn't count as a crash.
            if i.expect_exit {
                i.expect_exit = false;
                None
            } else {
                i.restarts += 1;
                // The backoff only grows while it keeps crashing: a run of a minute or more resets it.
                if started.elapsed() >= Duration::from_secs(60) { i.failures = 0; }
                i.failures += 1;
                Some(60_000u64.min(2000 * 2u64.pow((i.failures - 1).min(5))))
            }
        };
        match wait {
            None => std::thread::sleep(Duration::from_millis(500)),
            Some(ms) => {
                log!("{name} exited ({}); starting it again in {}s", code.map(|c| c.to_string()).unwrap_or_else(|| "null".into()), ms as f64 / 1000.0);
                std::thread::sleep(Duration::from_millis(ms));
            }
        }
    }
}

fn tor_line(line: &str) {
    // /Bootstrapped (\d+)%/
    if let Some(i) = line.find("Bootstrapped ") {
        let rest = &line[i + 13..];
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        if !digits.is_empty() && rest[digits.len()..].starts_with('%') {
            if let Ok(n) = digits.parse::<u32>() { app().tor_progress.store(n, Ordering::Relaxed); }
        }
    }
}

// Ends a supervised child on purpose; the supervisor starts it again at once.
fn kill_expected(p: &Proc) {
    let h = lock(&p.handle);
    if let Some(handle) = *h {
        { let mut i = lock(&p.info); i.expect_exit = true; i.killed = true; }
        unsafe { TerminateProcess(handle as *mut core::ffi::c_void, 1); }
    }
}

// ------------------------------------------------------------- sing-box API ----
const API_TIMEOUT: &str = "The operation was aborted due to timeout";

fn http_local(port: u16, method: &str, path: &str, auth: &str, body: Option<&str>) -> Result<(u16, Vec<u8>), String> {
    let until = Instant::now() + Duration::from_secs(4);
    let left = |until: Instant| until.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()).ok_or_else(|| API_TIMEOUT.to_string());
    let map = |e: std::io::Error| match e.kind() {
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => API_TIMEOUT.to_string(),
        _ => "fetch failed".to_string(),
    };
    let mut s = TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], port)), left(until)?).map_err(map)?;
    let _ = s.set_nodelay(true);
    s.set_write_timeout(Some(left(until)?)).map_err(map)?;
    let mut req = format!("{method} {path} HTTP/1.1\r\nhost: 127.0.0.1:{port}\r\nauthorization: Bearer {auth}\r\ncontent-type: application/json\r\nconnection: close\r\n");
    if let Some(b) = body { req.push_str(&format!("content-length: {}\r\n", b.len())); }
    req.push_str("\r\n");
    if let Some(b) = body { req.push_str(b); }
    s.write_all(req.as_bytes()).map_err(map)?;
    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        s.set_read_timeout(Some(left(until)?)).map_err(map)?;
        match s.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset && !raw.is_empty() => break,
            Err(e) => return Err(map(e)),
        }
        if raw.len() > 16 << 20 { return Err("fetch failed".into()); }
        if response_complete(&raw) { break; }
    }
    let end = find(&raw, b"\r\n\r\n").ok_or("fetch failed")?;
    let head = String::from_utf8_lossy(&raw[..end]).into_owned();
    let status: u16 = head.split(' ').nth(1).and_then(|c| c.parse().ok()).ok_or("fetch failed")?;
    let chunked = head.lines().any(|l| { let l = l.to_ascii_lowercase(); l.starts_with("transfer-encoding:") && l.contains("chunked") });
    let body = &raw[end + 4..];
    Ok((status, if chunked { dechunk(body).ok_or("fetch failed")? } else { body.to_vec() }))
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

// True once a whole response is in `raw` (so there is no wait for the peer to close).
fn response_complete(raw: &[u8]) -> bool {
    let Some(end) = find(raw, b"\r\n\r\n") else { return false };
    let head = String::from_utf8_lossy(&raw[..end]).to_ascii_lowercase();
    let body = &raw[end + 4..];
    if head.starts_with("http/1.1 204") || head.starts_with("http/1.1 304") { return true; }
    for l in head.lines() {
        if let Some(v) = l.strip_prefix("content-length:") {
            return v.trim().parse::<usize>().map(|n| body.len() >= n).unwrap_or(false);
        }
        if l.starts_with("transfer-encoding:") && l.contains("chunked") {
            return dechunk(body).is_some();
        }
    }
    false
}

fn dechunk(mut b: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let nl = find(b, b"\r\n")?;
        let size_text = std::str::from_utf8(&b[..nl]).ok()?;
        let size = usize::from_str_radix(size_text.split(';').next()?.trim(), 16).ok()?;
        b = &b[nl + 2..];
        if size == 0 { return Some(out); }
        if size > b.len() || b.len() < size + 2 { return None; }
        out.extend_from_slice(&b[..size]);
        b = &b[size + 2..];
    }
}

fn api(method: &str, p: &str, body: Option<Value>) -> Result<Option<Value>, String> {
    let a = app();
    // Windows spends about two seconds refusing a loopback connection, and nothing listens
    // while sing-box is down: fail at once, as the Node panel's fetch did.
    if !lock(&a.procs[0].info).running { return Err("fetch failed".into()); }
    let secret = lock(&a.state).get("apiSecret").and_then(Value::as_str).unwrap_or("").to_string();
    let text = body.map(|b| b.to_string());
    let (status, bytes) = http_local(a.ports.api, method, p, &secret, text.as_deref())?;
    if !(200..300).contains(&status) {
        return Err(format!("sing-box API {method} {p}: HTTP {status}"));
    }
    if status == 204 { return Ok(None); }
    serde_json::from_slice(&bytes).map(Some).map_err(|e| e.to_string())
}

fn traffic() -> Value {
    let c = match api("GET", "/connections", None) {
        Ok(c) => c.unwrap_or(Value::Null),
        Err(e) => return json!({ "error": e }),
    };
    let empty = Vec::new();
    let conns = c.get("connections").and_then(Value::as_array).unwrap_or(&empty);
    let mut counts = [0u64; 4];   // warp, tor, direct, other
    let mut remote: Vec<String> = Vec::new();
    for x in conns {
        let leaf = x.get("chains").and_then(|ch| ch.get(0)).and_then(Value::as_str).unwrap_or("");
        counts[EXITS.iter().position(|e| *e == leaf).unwrap_or(3)] += 1;
        let meta = x.get("metadata");
        if meta.and_then(|m| m.get("type")).and_then(Value::as_str).map(|t| t.starts_with("vless")).unwrap_or(false) {
            let user = meta.and_then(|m| m.get("user")).and_then(Value::as_str).filter(|u| !u.is_empty()).unwrap_or("?").to_string();
            if !remote.contains(&user) { remote.push(user); }
        }
    }
    let mut t = Map::new();
    if let Some(v) = c.get("uploadTotal") { t.insert("up".into(), v.clone()); }
    if let Some(v) = c.get("downloadTotal") { t.insert("down".into(), v.clone()); }
    t.insert("open".into(), Value::from(conns.len()));
    t.insert("byExit".into(), json!({ "warp": counts[0], "tor": counts[1], "direct": counts[2], "other": counts[3] }));
    t.insert("remoteProfiles".into(), Value::from(remote));
    Value::Object(t)
}

// Ends the connections that went out through the default-exit selectors on an exit less private
// than `exit`, so switching to Tor doesn't leave open connections on WARP or Direct.
fn close_less_private(exit: &str) {
    let Ok(Some(c)) = api("GET", "/connections", None) else { return };
    let rank = config::privacy_rank(exit);
    let mut closed = 0;
    for x in c.get("connections").and_then(Value::as_array).into_iter().flatten() {
        let chains: Vec<&str> = x.get("chains").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).collect();
        let via_default = chains.iter().any(|c| *c == "exit" || *c == "udp-exit");
        let leaf = chains.first().copied().unwrap_or("");
        let Some(id) = x.get("id").and_then(Value::as_str) else { continue };
        if via_default && EXITS.contains(&leaf) && config::privacy_rank(leaf) < rank
            && !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            if api("DELETE", &format!("/connections/{id}"), None).is_ok() { closed += 1; }
        }
    }
    if closed > 0 { log!("closed {closed} connection(s) still on a less private exit than {exit}"); }
}

// Switches the default exit. The two selectors change in the order exit_plan gives; if one
// change fails, the ones already made are undone. Memory and state.json change only after
// sing-box took the switch and the file is saved.
fn set_exit(exit: &str) -> Result<(), String> {
    let a = app();
    let _one = lock(&a.mutate);
    let saved = lock(&a.state).get("exit").and_then(Value::as_str).unwrap_or("warp").to_string();
    let now = |sel: &str, fallback: &str| api("GET", &format!("/proxies/{sel}"), None).ok().flatten()
        .and_then(|v| v.get("now").and_then(Value::as_str).map(str::to_string)).unwrap_or_else(|| fallback.to_string());
    let old_exit = now("exit", &saved);
    let old_udp = now("udp-exit", config::udp_exit(&saved));
    let plan = config::exit_plan(exit, &old_exit, &old_udp);
    let undo = |done: &[(&str, String, String)]| {
        for (sel, _, old) in done.iter().rev() {
            if let Err(e) = api("PUT", &format!("/proxies/{sel}"), Some(json!({ "name": old }))) { log!("could not put {sel} back to {old}: {e}"); }
        }
    };
    for (i, (sel, new, _)) in plan.iter().enumerate() {
        if let Err(e) = api("PUT", &format!("/proxies/{sel}"), Some(json!({ "name": new }))) {
            undo(&plan[..i]);
            return Err(e);
        }
    }
    let mut st = lock(&a.state).clone();
    st.insert("exit".into(), Value::from(exit));
    if let Err(e) = config::save_state(&a.paths, &st) {
        undo(&plan);
        return Err(format!("cannot save state.json: {e}"));
    }
    *lock(&a.state) = st;
    if config::privacy_rank(exit) > config::privacy_rank(&old_exit) { close_less_private(exit); }
    Ok(())
}

// New UUIDs for every profile and a new websocket path: every device must import its link
// again. The gateway picks the new path up from gateway-open.json. Nothing changes in memory
// until both files are written; a failed sing-box.json write puts state.json back.
fn rotate_links() -> Result<(), String> {
    let a = app();
    let _one = lock(&a.mutate);
    let old = lock(&a.state).clone();
    let mut st = old.clone();
    if !matches!(st.get("users"), Some(Value::Object(_))) { st.insert("users".into(), json!({})); }
    if let Some(Value::Object(users)) = st.get_mut("users") {
        for pr in PROFILES.iter() { users.insert(pr.name.into(), Value::from(util::uuid_v4())); }
    }
    st.insert("wsPath".into(), Value::from(config::new_ws_path()));
    config::save_state(&a.paths, &st).map_err(|e| format!("cannot save state.json: {e}"))?;
    let cfg = pretty(&config::sing_box_config(&st, &a.ports, &a.paths));
    if let Err(e) = sphere_kit::write_atomic(std::path::Path::new(&a.paths.sing_box_json()), cfg.as_bytes()) {
        if let Err(e2) = config::save_state(&a.paths, &old) { log!("ROTATE: could not put state.json back either: {e2}"); }
        return Err(format!("cannot write sing-box.json: {e}"));
    }
    *lock(&a.state) = st;
    kill_expected(&a.procs[0]);   // the supervisor starts it again with the new users
    Ok(())
}

// ------------------------------------------------------------------ tests ----
// A failed test is tried again after these pauses before it counts. /healthz follows the WARP
// result, so one dropped TLS handshake used to mark the VPN down (and alert) for 30 minutes.
const RETRY_AFTER: [Duration; 2] = [Duration::from_secs(5), Duration::from_secs(20)];
// Exits that still failed after their retries are tested again this soon, not in 30 minutes.
const RECHECK: Duration = Duration::from_secs(5 * 60);

fn test_ok(r: &Value) -> bool { r.get("ok").and_then(Value::as_bool).unwrap_or(false) }

fn test_once(e: &str) -> Value {
    let a = app();
    if e == "remote" {
        // The throwaway client is the pinned sing-box too: checked like every other start.
        let state = lock(&a.state).clone();
        let sb = join(&a.paths.bin, "sing-box.exe");
        probe::test_remote(&state, &a.paths, &|args| spawn_pinned(&sb, args, &a.paths.data, false).map_err(SpawnError::text))
    } else {
        probe::test_exit(e, &a.ports)
    }
}

fn run_tests(which: &str) -> Option<Vec<String>> {
    let list: Vec<String> = if which == "all" { ["warp", "tor", "direct", "remote"].map(String::from).to_vec() } else { vec![which.to_string()] };
    run_list(&list)
}

/// Tests these exits; the ones that still failed after their retries come back.
/// None when another run was already under way (nothing was tested).
fn run_list(list: &[String]) -> Option<Vec<String>> {
    let a = app();
    if a.testing.swap(true, Ordering::SeqCst) { return None; }   // a run is already under way
    let mut failed = Vec::new();
    for e in list.iter().map(String::as_str) {
        let tp = a.tor_progress.load(Ordering::Relaxed);
        if e == "tor" && tp < 100 {
            lock(&a.results).insert("tor".into(), json!({ "exit": "tor", "ok": false, "started": now_iso(), "error": format!("Tor is still starting ({tp}%)") }));
            failed.push(e.to_string());
            continue;
        }
        let mut r = test_once(e);
        let mut first_error: Option<String> = None;
        let mut tries = 1;
        for pause in RETRY_AFTER {
            if test_ok(&r) { break; }
            if first_error.is_none() { first_error = r.get("error").and_then(Value::as_str).map(String::from); }
            std::thread::sleep(pause);
            r = test_once(e);
            tries += 1;
        }
        let show = |k: &str, none: &str| match r.get(k) {
            None | Some(Value::Null) => none.to_string(),
            Some(Value::String(s)) => s.clone(),
            Some(v) => v.to_string(),
        };
        // A pass on a retry still names the first failure, so flaky exits stay visible in the log.
        let retried = match (&first_error, tries) {
            (_, 1) => String::new(),
            (Some(err), n) if test_ok(&r) => format!(" (try {n}; first: {err})"),
            (_, n) => format!(" ({n} tries)"),
        };
        if test_ok(&r) {
            log!("test {e}: {} {} Mbps {} ms {}{retried}", show("grade", "undefined"), show("mbps", "-"), show("latencyMs", "-"), show("country", ""));
        } else {
            log!("test {e}: {}{retried}", show("error", "undefined"));
            failed.push(e.to_string());
        }
        lock(&a.results).insert(e.to_string(), r);
    }
    let text = pretty(&Value::Object(lock(&a.results).clone()));
    let _ = sphere_kit::write_atomic(std::path::Path::new(&a.paths.results()), text.as_bytes());
    a.testing.store(false, Ordering::SeqCst);
    Some(failed)
}

// First run once Tor is up (or after two minutes regardless), then every 30 minutes; an exit
// that failed is tested again every 5 minutes until it passes.
fn scheduler() {
    let a = app();
    let every = Duration::from_secs(30 * 60);
    let mut next = a.started + every;
    loop {
        std::thread::sleep(Duration::from_secs(3));
        if a.tor_progress.load(Ordering::Relaxed) >= 100 || a.started.elapsed() > Duration::from_secs(120) { break; }
    }
    let mut failed = run_tests("all").unwrap_or_default();
    loop {
        let now = Instant::now();
        while next <= now { next += every; }
        if !failed.is_empty() && now + RECHECK < next {
            std::thread::sleep(RECHECK);
            if let Some(f) = run_list(&failed) { failed = f; }
            continue;
        }
        std::thread::sleep(next - now);
        next += every;
        // sing-box and Tor keep their logs open: cap them in place while they run.
        for (i, f) in ["sing-box.log", "tor.log"].iter().enumerate() {
            let running = lock(&a.procs[i].info).running;
            util::cap_foreign_log(&join(&a.paths.data, f), 2 * util::log_cap(), running);
        }
        if let Some(f) = run_tests("all") { failed = f; }
    }
}

fn new_tor_identity() -> Result<(), String> {
    let a = app();
    let cookie = fs::read(join(&join(&a.paths.data, "tor-data"), "control_auth_cookie")).map_err(|e| e.to_string())?;
    let mut s = TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], a.ports.tor_control)), Duration::from_secs(5)).map_err(|e| e.to_string())?;
    let timed = |e: std::io::Error| match e.kind() {
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => "Tor control port timed out".to_string(),
        _ => e.to_string(),
    };
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
    s.write_all(format!("AUTHENTICATE {}\r\nSIGNAL NEWNYM\r\n", util::hex(&cookie)).as_bytes()).map_err(timed)?;
    let mut out = String::new();
    let mut chunk = [0u8; 1024];
    loop {
        let n = s.read(&mut chunk).map_err(timed)?;
        if n == 0 { return Err("Tor control port closed the connection".into()); }
        out.push_str(&String::from_utf8_lossy(&chunk[..n]));
        let refused = out.lines().any(|l| { let b = l.as_bytes(); b.len() >= 4 && b[0] == b'5' && b[1].is_ascii_digit() && b[2].is_ascii_digit() && b[3] == b' ' });
        if refused { return Err(out.trim().to_string()); }
        if out.lines().filter(|l| l.starts_with("250 ")).count() >= 2 { return Ok(()); }
        if out.len() > 65_536 { return Err("Tor control port answered too much".into()); }
    }
}

// ------------------------------------------------------------------- http ----
const SECURITY: [(&str, &str); 5] = [
    ("cache-control", "no-store"),
    ("x-content-type-options", "nosniff"),
    ("referrer-policy", "no-referrer"),
    ("x-robots-tag", "noindex, nofollow"),
    ("content-security-policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; manifest-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"),
];
const JSON_TYPE: &str = "application/json; charset=utf-8";
// The page's own files hold nothing secret, so a signed-in browser may keep them, but it
// asks every time (no-cache) and gets a 304 while the file is unchanged.
const STATIC_CACHE: &str = "private, no-cache";

fn static_file(p: &str) -> Option<(&'static str, &'static str)> {
    Some(match p {
        "/" => ("index.html", "text/html; charset=utf-8"),
        "/app.js" => ("app.js", "text/javascript; charset=utf-8"),
        "/style.css" => ("style.css", "text/css; charset=utf-8"),
        "/icon.svg" | "/favicon.svg" => ("icon.svg", "image/svg+xml"),
        "/qrcode.js" => ("vendor\\qrcode.js", "text/javascript; charset=utf-8"),
        _ => return None,
    })
}

struct Resp {
    code: u16,
    ctype: &'static str,
    body: Vec<u8>,
    etag: Option<String>,
}
fn json_resp(code: u16, v: Value) -> Resp {
    Resp { code, ctype: JSON_TYPE, body: v.to_string().into_bytes(), etag: None }
}
fn error(code: u16, msg: &str) -> Resp {
    json_resp(code, json!({ "error": msg }))
}

fn reason(code: u16) -> &'static str {
    match code {
        200 => "OK", 202 => "Accepted", 304 => "Not Modified", 400 => "Bad Request", 401 => "Unauthorized", 403 => "Forbidden",
        404 => "Not Found", 408 => "Request Timeout", 413 => "Content Too Large", 415 => "Unsupported Media Type",
        431 => "Request Header Fields Too Large", 503 => "Service Unavailable", _ => "Internal Server Error",
    }
}

// : the answer to a HEAD request carries no body.
fn write_resp(s: &mut TcpStream, r: &Resp, head: bool) {
    let mut h = format!("HTTP/1.1 {} {}\r\n", r.code, reason(r.code));
    for (k, v) in SECURITY {
        let v = if k == "cache-control" && r.etag.is_some() { STATIC_CACHE } else { v };
        h.push_str(&format!("{k}: {v}\r\n"));
    }
    h.push_str(&format!("content-type: {}\r\n", r.ctype));
    if let Some(e) = &r.etag { h.push_str(&format!("etag: {e}\r\n")); }
    if r.code != 304 { h.push_str(&format!("content-length: {}\r\n", r.body.len())); }
    h.push_str(&format!("date: {}\r\nconnection: close\r\n\r\n", util::http_date()));
    let mut out = h.into_bytes();
    if r.code != 304 && !head { out.extend_from_slice(&r.body); }
    let _ = s.write_all(&out);
}

// Closing with unread request bytes would reset the connection and could lose the answer:
// say we are done, then read what is left for a moment.
fn linger(s: &mut TcpStream) {
    let _ = s.shutdown(Shutdown::Write);
    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
    let mut sink = [0u8; 4096];
    let mut total = 0usize;
    while let Ok(n) = s.read(&mut sink) {
        if n == 0 { break; }
        total += n;
        if total > 1 << 20 { break; }
    }
}

struct Req {
    method: String,
    target: Vec<u8>,
    headers: Vec<(Vec<u8>, Vec<u8>)>,   // as received (name, value without surrounding blanks)
    rest: Vec<u8>,                      // bytes already read past the header block
}
impl Req {
    // Node keeps the first of a repeated Host / Content-Type / Content-Length ...
    fn first(&self, name: &str) -> Option<String> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name.as_bytes())).map(|(_, v)| String::from_utf8_lossy(v).into_owned())
    }
    // ... and joins any other repeated header with ", ".
    fn joined(&self, name: &str) -> Option<String> {
        let all: Vec<String> = self.headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case(name.as_bytes()))
            .map(|(_, v)| String::from_utf8_lossy(v).into_owned()).collect();
        if all.is_empty() { None } else { Some(all.join(", ")) }
    }
    fn is_upgrade(&self) -> bool {
        self.joined("upgrade").is_some()
            && self.joined("connection").map(|c| c.split(',').any(|t| t.trim().eq_ignore_ascii_case("upgrade"))).unwrap_or(false)
    }
}

fn is_token(b: &[u8]) -> bool {
    !b.is_empty() && b.iter().all(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(c))
}

// One read before `deadline`: the per-read timeout alone would let a peer that sends a byte
// every 29 s hold a thread for as long as it likes.
fn read_until(s: &mut TcpStream, buf: &mut [u8], deadline: Instant) -> std::io::Result<usize> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() { return Err(std::io::ErrorKind::TimedOut.into()); }
    s.set_read_timeout(Some(left))?;
    s.read(buf)
}
fn timed_out(e: &std::io::Error) -> bool {
    matches!(e.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock)
}

// Err(0): nothing to answer (the peer went away). Err(code): answer with that status.
fn read_request(s: &mut TcpStream, deadline: Instant) -> Result<Req, u16> {
    let mut buf: Vec<u8> = Vec::with_capacity(2048);
    let mut chunk = [0u8; 4096];
    let end = loop {
        if let Some(i) = find(&buf, b"\r\n\r\n") {
            if i > 16_384 { return Err(431); }
            break i;
        }
        if buf.len() > 16_384 { return Err(431); }
        match read_until(s, &mut chunk, deadline) {
            Ok(0) => return Err(if buf.is_empty() { 0 } else { 400 }),
            Err(e) if timed_out(&e) && !buf.is_empty() => return Err(408),
            Err(_) => return Err(0),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    };
    let rest = buf[end + 4..].to_vec();
    // Lines end in CRLF; a bare CR or LF anywhere in the block is refused.
    let mut all: Vec<&[u8]> = Vec::new();
    let mut block = &buf[..end];
    while let Some(i) = find(block, b"\r\n") {
        all.push(&block[..i]);
        block = &block[i + 2..];
    }
    all.push(block);
    if all.iter().any(|l| l.contains(&b'\r') || l.contains(&b'\n')) { return Err(400); }
    let mut lines = all.into_iter();
    let first = lines.next().ok_or(400u16)?;
    let parts: Vec<&[u8]> = first.split(|&b| b == b' ').collect();
    if parts.len() != 3 || !is_token(parts[0]) || parts[1].is_empty() || !(parts[2] == b"HTTP/1.1" || parts[2] == b"HTTP/1.0") {
        return Err(400);
    }
    if parts[1].iter().any(|&b| b <= 0x20 || b == 0x7f) { return Err(400); }
    let mut headers = Vec::new();
    for l in lines {
        let colon = l.iter().position(|&b| b == b':').ok_or(400u16)?;
        let (name, value) = (&l[..colon], &l[colon + 1..]);
        if !is_token(name) { return Err(400); }
        let value: &[u8] = {
            let a = value.iter().position(|b| *b != b' ' && *b != b'\t').unwrap_or(value.len());
            let z = value.iter().rposition(|b| *b != b' ' && *b != b'\t').map(|i| i + 1).unwrap_or(a);
            &value[a..z]
        };
        if value.iter().any(|&b| (b < 0x20 && b != b'\t') || b == 0x7f) { return Err(400); }
        headers.push((name.to_vec(), value.to_vec()));
    }
    let req = Req { method: String::from_utf8_lossy(parts[0]).into_owned(), target: parts[1].to_vec(), headers, rest };
    // A request that gives both a length and chunked framing, or a length that is not a
    // number, is refused (as Node's parser does).
    if parts[2] == b"HTTP/1.1" && req.first("host").is_none() { return Err(400); }
    let cl = req.first("content-length");
    let te = req.joined("transfer-encoding");
    if cl.is_some() && te.is_some() { return Err(400); }
    if let Some(cl) = &cl { if cl.is_empty() || !cl.bytes().all(|b| b.is_ascii_digit()) { return Err(400); } }
    if let Some(te) = &te { if !te.eq_ignore_ascii_case("chunked") { return Err(400); } }
    Ok(req)
}

const BODY_LIMIT: usize = 10_000;

// Err(400 | 408 | 413): the status to answer with.
fn read_body(s: &mut TcpStream, req: &Req, deadline: Instant) -> Result<Vec<u8>, u16> {
    let mut buf = req.rest.clone();
    let mut chunk = [0u8; 4096];
    let mut more = |buf: &mut Vec<u8>| -> Result<(), u16> {
        match read_until(s, &mut chunk, deadline) {
            Ok(0) => Err(400),
            Err(e) if timed_out(&e) => Err(408),
            Err(_) => Err(400),
            Ok(n) => { buf.extend_from_slice(&chunk[..n]); Ok(()) }
        }
    };
    if req.joined("transfer-encoding").is_some() {
        let mut out = Vec::new();
        let mut pos = 0usize;
        loop {
            let nl = loop {
                if let Some(i) = find(&buf[pos..], b"\r\n") { break pos + i; }
                if buf.len() - pos > 64 { return Err(400); }
                more(&mut buf)?;
            };
            let size_text = String::from_utf8_lossy(&buf[pos..nl]).into_owned();
            let size = usize::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16).map_err(|_| 400u16)?;
            pos = nl + 2;
            if size == 0 { return Ok(out); }
            if size > BODY_LIMIT || out.len() + size > BODY_LIMIT { return Err(413); }
            while buf.len() < pos + size + 2 { more(&mut buf)?; }
            out.extend_from_slice(&buf[pos..pos + size]);
            pos += size + 2;
        }
    }
    let n: usize = match req.first("content-length") {
        None => return Ok(Vec::new()),
        Some(v) => v.parse().map_err(|_| 413u16)?,
    };
    if n > BODY_LIMIT { return Err(413); }
    while buf.len() < n { more(&mut buf)?; }
    buf.truncate(n);
    Ok(buf)
}

// The path of a request target, as `new URL(target, 'http://x').pathname` gives it for the
// targets the gateway passes on (origin form): query and fragment cut, dot segments resolved.
fn path_of(target: &[u8]) -> Option<String> {
    let t = String::from_utf8_lossy(target).replace('\\', "/");
    let lower = t.to_ascii_lowercase();
    let after_authority = |rest: &str| -> Option<String> {
        let i = rest.find(|c| c == '/' || c == '?' || c == '#').unwrap_or(rest.len());
        if i == 0 { return None; }
        Some(rest[i..].to_string())
    };
    let mut path = if let Some(scheme) = ["http://", "https://", "ws://", "wss://", "ftp://"].iter().find(|s| lower.starts_with(**s)) {
        after_authority(&t[scheme.len()..])?
    } else if t.starts_with("//") {
        after_authority(&t[2..])?
    } else if t.starts_with('/') {
        t
    } else {
        format!("/{t}")
    };
    if let Some(i) = path.find(|c| c == '?' || c == '#') { path.truncate(i); }
    if !path.starts_with('/') { path.insert(0, '/'); }
    let segs: Vec<&str> = path[1..].split('/').collect();
    let mut out: Vec<&str> = Vec::new();
    for (i, seg) in segs.iter().enumerate() {
        let last = i == segs.len() - 1;
        let l = seg.to_ascii_lowercase();
        if matches!(l.as_str(), ".." | ".%2e" | "%2e." | "%2e%2e") {
            out.pop();
            if last { out.push(""); }
        } else if matches!(l.as_str(), "." | "%2e") {
            if last { out.push(""); }
        } else {
            out.push(seg);
        }
    }
    Some(format!("/{}", out.join("/")))
}

fn health() -> Value {
    let a = app();
    let sb = lock(&a.procs[0].info).running;
    let tor = lock(&a.procs[1].info).running;
    let tp = a.tor_progress.load(Ordering::Relaxed);
    let res = lock(&a.results);
    let w = res.get("warp");
    let tested = truthy(w);
    let warp = tested && truthy(w.and_then(|w| w.get("ok"))) && w.and_then(|w| w.get("warp")).and_then(Value::as_str) == Some("on");
    let remote = res.get("remote");
    json!({
        "ok": sb && tor && tp >= 100 && (if tested { warp } else { true }),
        "singbox": sb, "tor": tor, "torBootstrap": tp,
        "warp": if tested { Value::Bool(warp) } else { Value::Null },
        "remote": if truthy(remote) { Value::Bool(truthy(remote.and_then(|r| r.get("ok")))) } else { Value::Null },
    })
}

fn profile_list(state: &Map<String, Value>, with_links: bool) -> Vec<Value> {
    PROFILES.iter().map(|p| {
        let mut o = json!({ "name": p.name, "label": p.label, "note": p.note });
        if with_links { o["link"] = Value::from(config::vless_link(state, p)); }
        o
    }).collect()
}

// The status. It never carries the connection links: those come from /api/links, which only a
// security-key session gets, and only when the page needs them (`linksId` says when they changed).
fn snapshot() -> Value {
    let a = app();
    let state = lock(&a.state).clone();
    let mut exit = state.get("exit").cloned().unwrap_or(Value::Null);
    if let Ok(Some(v)) = api("GET", "/proxies/exit", None) {
        if truthy(v.get("now")) { exit = v["now"].clone(); }
    }
    let mut processes = Map::new();
    for p in a.procs.iter() {
        let i = lock(&p.info);
        processes.insert(p.name.into(), json!({
            "running": i.running,
            "since": if i.running { Value::from(iso(i.started_at)) } else { Value::Null },
            "restarts": i.restarts,
            "lastExit": match &i.last_exit { None => Value::Null, Some((code, at)) => json!({ "code": code, "at": at }) },
            "blocked": i.blocked,
        }));
    }
    let warp = state.get("warp");
    let mut device = Map::new();
    for k in ["registered", "endpoint"] {
        if let Some(v) = warp.and_then(|w| w.get(k)) { device.insert(k.into(), v.clone()); }
    }
    let time = now_iso();
    let health = health();
    let testing = a.testing.load(Ordering::SeqCst);
    let results = Value::Object(lock(&a.results).clone());
    json!({
        "time": time,
        "exit": exit,
        "health": health,
        "processes": processes,
        "testing": testing,
        "results": results,
        "traffic": traffic(),
        "profiles": profile_list(&state, false),
        "linksId": config::links_id(&state),
        "local": { "http": format!("127.0.0.1:{}", a.ports.local), "socks": format!("127.0.0.1:{}", a.ports.local),
            "warp": format!("127.0.0.1:{}", a.ports.warp), "tor": format!("127.0.0.1:{}", a.ports.tor) },
        "torOverWarp": state.get("torOverWarp").cloned().unwrap_or(Value::Null),
        "warpDevice": device,
    })
}

fn links() -> Value {
    let state = lock(&app().state).clone();
    json!({ "profiles": profile_list(&state, true), "linksId": config::links_id(&state) })
}

const NEED_KEY: &str = "Sign in with your security key.";
const FAILED: &str = "The request failed; the details are in server.log.";

fn route(s: &mut TcpStream, req: &Req, deadline: Instant) -> Resp {
    let Some(p) = path_of(&req.target) else { return error(400, "Bad request") };
    if p == "/healthz" { return json_resp(200, health()); }
    let Some(who) = auth::signed_in(req.first("host").as_deref(), req.joined("x-sphere-auth").as_deref(), util::now_secs_f64()) else {
        return error(401, "Sign in at https://auth.spherein.space first.");
    };
    match signed_in_route(s, req, &p, &who, deadline) {
        Ok(r) => r,
        // The details stay in the log: they name files, ports and parser internals.
        Err(e) => { log!("request failed {} {p}: {e}", req.method); error(500, FAILED) }
    }
}

fn signed_in_route(s: &mut TcpStream, req: &Req, p: &str, who: &Map<String, Value>, deadline: Instant) -> Result<Resp, String> {
    let a = app();
    let login = who.get("login").map(|l| l.as_str().map(str::to_string).unwrap_or_else(|| l.to_string())).unwrap_or_else(|| "undefined".into());
    let strong = auth::strong(who);
    if req.method == "GET" {
        // The status may be read by any owner session (the API gateway's `api` keys use it).
        if p == "/api/state" { return Ok(json_resp(200, snapshot())); }
        if !strong { return Ok(error(403, NEED_KEY)); }
        if p == "/api/links" { return Ok(json_resp(200, links())); }
        if let Some((file, ctype)) = static_file(p) {
            let path = join(&join(&a.paths.root, "public"), file);
            let meta = fs::metadata(&path).map_err(|e| e.to_string())?;
            let etag = format!("\"{:x}-{:x}\"", meta.len(), meta.modified().map(util::unix_ms).unwrap_or(0));
            let same = req.joined("if-none-match")
                .map(|v| v.split(',').any(|t| { let t = t.trim(); t == "*" || t.strip_prefix("W/").unwrap_or(t) == etag }))
                .unwrap_or(false);
            if same { return Ok(Resp { code: 304, ctype, body: Vec::new(), etag: Some(etag) }); }
            let body = fs::read(&path).map_err(|e| e.to_string())?;
            return Ok(Resp { code: 200, ctype, body, etag: Some(etag) });
        }
    }
    if req.method != "POST" { return Ok(error(404, "Not found")); }
    if !strong { return Ok(error(403, NEED_KEY)); }
    // Cross-site form posts can't set this; the page always does.
    if req.first("content-type").as_deref() != Some("application/json") { return Ok(error(415, "JSON only")); }
    if let Some(origin) = req.joined("origin") {
        if !origin.is_empty() && origin != format!("https://{HOST}") { return Ok(error(403, "Bad origin")); }
    }
    if req.joined("expect").map(|e| e.eq_ignore_ascii_case("100-continue")).unwrap_or(false) {
        let _ = s.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
    }
    let raw = match read_body(s, req, deadline) {
        Ok(b) => b,
        Err(code) => return Ok(error(code, match code { 413 => "Too large", 408 => "Request timeout", _ => "Bad request" })),
    };
    let body = if raw.is_empty() { Map::new() } else {
        match serde_json::from_slice::<Value>(&raw) {
            Ok(Value::Object(m)) => m,
            _ => return Ok(error(400, "Bad request")),
        }
    };
    let wanted = body.get("exit");
    match p {
        "/api/exit" => {
            let Some(exit) = wanted.and_then(Value::as_str).filter(|e| EXITS.contains(e)) else { return Ok(error(400, "Unknown exit")) };
            set_exit(exit)?;
            log!("{login} set the default exit to {exit}");
            Ok(json_resp(200, json!({ "ok": true })))
        }
        "/api/test" => {
            let which = if truthy(wanted) { wanted.and_then(Value::as_str).unwrap_or("") } else { "all" };
            if which != "all" && which != "remote" && !EXITS.contains(&which) { return Ok(error(400, "Unknown exit")); }
            let which = which.to_string();
            if !spawn_thread("tests", 256 * 1024, move || { run_tests(&which); }) { return Err("could not start the test thread".into()); }
            Ok(json_resp(202, json!({ "ok": true })))
        }
        "/api/tor/newnym" => {
            if !lock(&a.procs[1].info).running || a.tor_progress.load(Ordering::Relaxed) < 100 {
                return Ok(error(503, "Tor is not running yet"));
            }
            new_tor_identity()?;
            log!("{login} asked Tor for new circuits");
            Ok(json_resp(200, json!({ "ok": true })))
        }
        "/api/rotate" => {
            rotate_links()?;
            log!("{login} rotated the connection links");
            Ok(json_resp(200, json!({ "ok": true })))
        }
        _ => Ok(error(404, "Not found")),
    }
}

// The tunnel: the secret path only, piped untouched to sing-box's VLESS inbound.
// A tunnel is "proven" once sing-box answers 101 Switching Protocols and then sends something
// more: that only happens after a VLESS request with a valid UUID (sing-box writes the VLESS
// response header with the first bytes from the destination). Any other answer is passed on
// but never proves anything. Only proven tunnels count against MAX_TUNNELS. Until then a tunnel
// is pending: at most MAX_PENDING_PER_IP per visitor address (X-Forwarded-For, set by the
// gateway from CF-Connecting-IP) and MAX_PENDING overall, and it is dropped if it hasn't proven
// itself within PROVE_MS. A proven tunnel is closed after IDLE with no bytes either way, or
// when the other side stops reading for STALL.
const MAX_TUNNELS: usize = 64;
const MAX_PENDING: usize = 128;
const MAX_PENDING_PER_IP: usize = 16;
const PROVE_MS: u64 = 10_000;
const IDLE: Duration = Duration::from_secs(30 * 60);
const TICK: Duration = Duration::from_secs(60);
const STALL: Duration = Duration::from_secs(5 * 60);

#[derive(Debug, PartialEq)]
enum Proof {
    Waiting,   // keep watching
    Proven,    // 101, then more bytes
    Refused,   // any other answer, or no header end within 16 KiB: never counted
}

fn proof(seen: &[u8]) -> Proof {
    let Some(end) = find(seen, b"\r\n\r\n") else {
        return if seen.len() > 16_384 { Proof::Refused } else { Proof::Waiting };
    };
    let line = &seen[..find(seen, b"\r\n").unwrap_or(end)];
    let mut parts = line.split(|&b| b == b' ');
    let version_ok = parts.next().map(|v| v.starts_with(b"HTTP/1.")).unwrap_or(false);
    if !(version_ok && parts.next() == Some(&b"101"[..])) { return Proof::Refused; }
    if seen.len() > end + 4 { Proof::Proven } else { Proof::Waiting }
}

fn raw_status(s: &mut TcpStream, line: &str) {
    let _ = s.write_all(format!("HTTP/1.1 {line}\r\nconnection: close\r\n\r\n").as_bytes());
    linger(s);
}

fn now_ms() -> u64 { util::unix_ms(SystemTime::now()) }

fn tunnel(mut client: TcpStream, req: Req) {
    let a = app();
    let Some(p) = path_of(&req.target) else { return raw_status(&mut client, "400 Bad Request") };
    let ws_path = lock(&a.state).get("wsPath").and_then(Value::as_str).unwrap_or("").to_string();
    if ws_path.is_empty() || !auth::same_secret(&p, &ws_path) { return raw_status(&mut client, "404 Not Found"); }
    let forwarded = req.joined("x-forwarded-for").unwrap_or_default();
    let mut ip = forwarded.split(',').next().unwrap_or("").trim().to_string();
    if ip.is_empty() { ip = client.peer_addr().map(|x| x.ip().to_string()).unwrap_or_else(|_| "?".into()); }
    let refused = {
        let mut t = lock(&a.tunnels);
        if t.open >= MAX_TUNNELS { Some(format!("{} already open", t.open)) }
        else if t.pending >= MAX_PENDING { Some(format!("{} handshakes pending", t.pending)) }
        else if t.pending_by_ip.get(&ip).copied().unwrap_or(0) >= MAX_PENDING_PER_IP { Some("too many handshakes pending from one address".to_string()) }
        else {
            t.pending += 1;
            *t.pending_by_ip.entry(ip.clone()).or_insert(0) += 1;
            None
        }
    };
    if let Some(why) = refused {
        log!("tunnel refused: {why}");
        return raw_status(&mut client, "503 Service Unavailable");
    }
    // pending -> proven -> released; each step happens at most once.
    let mut proven = false;
    let unpend = |t: &mut Tunnels| {
        t.pending = t.pending.saturating_sub(1);
        let n = t.pending_by_ip.get(&ip).copied().unwrap_or(1).saturating_sub(1);
        if n > 0 { t.pending_by_ip.insert(ip.clone(), n); } else { t.pending_by_ip.remove(&ip); }
    };
    let deadline = Instant::now() + Duration::from_millis(PROVE_MS);
    let last = Arc::new(AtomicU64::new(now_ms()));
    let idle = |l: &AtomicU64| now_ms().saturating_sub(l.load(Ordering::Relaxed)) >= IDLE.as_millis() as u64;

    'pipe: {
        let Ok(mut up) = TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], a.ports.vless))) else { break 'pipe };
        let _ = up.set_nodelay(true);
        let _ = client.set_nodelay(true);
        let _ = client.set_write_timeout(Some(STALL));
        let _ = up.set_write_timeout(Some(STALL));
        let mut head = Vec::with_capacity(1024);
        head.extend_from_slice(req.method.as_bytes());
        head.push(b' ');
        head.extend_from_slice(&req.target);
        head.extend_from_slice(b" HTTP/1.1\r\n");
        for (k, v) in &req.headers {
            head.extend_from_slice(k);
            head.extend_from_slice(b": ");
            head.extend_from_slice(v);
            head.extend_from_slice(b"\r\n");
        }
        head.extend_from_slice(b"\r\n");
        head.extend_from_slice(&req.rest);
        if up.write_all(&head).is_err() { break 'pipe; }
        drop(head);
        let (Ok(mut client_r), Ok(mut up_w)) = (client.try_clone(), up.try_clone()) else { break 'pipe };
        let (Ok(client_x), Ok(up_x)) = (client.try_clone(), up.try_clone()) else { break 'pipe };
        // device -> sing-box
        let _ = client_r.set_read_timeout(Some(TICK));
        let last_f = last.clone();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let fed = spawn_thread("tunnel-up", 64 * 1024, move || {
            let mut buf = vec![0u8; 16 * 1024];
            loop {
                match client_r.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        last_f.store(now_ms(), Ordering::Relaxed);
                        if up_w.write_all(&buf[..n]).is_err() { break }
                    }
                    Err(e) if timed_out(&e) => if idle(&last_f) { break },
                    Err(_) => break,
                }
            }
            let _ = up_w.shutdown(Shutdown::Both);
            let _ = client_r.shutdown(Shutdown::Both);
            let _ = done_tx.send(());
        });
        if !fed { break 'pipe; }
        // sing-box -> device. Watch what sing-box sends: the 101 answer's headers, then
        // (proof) anything after them.
        let mut buf = vec![0u8; 16 * 1024];
        let mut seen: Option<Vec<u8>> = Some(Vec::new());
        loop {
            let wait = if proven { TICK } else {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() { break; }
                left.min(TICK)
            };
            let _ = up.set_read_timeout(Some(wait));
            let n = match up.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if timed_out(&e) => { if proven && idle(&last) { break; } continue; }
                Err(_) => break,
            };
            last.store(now_ms(), Ordering::Relaxed);
            if client.write_all(&buf[..n]).is_err() { break; }
            if let Some(sn) = seen.as_mut() {
                sn.extend_from_slice(&buf[..n]);
                match proof(sn) {
                    Proof::Waiting => {}
                    // Passed on, never counted; the PROVE_MS deadline still ends it.
                    Proof::Refused => seen = None,
                    Proof::Proven => {
                        seen = None;
                        let mut t = lock(&a.tunnels);
                        unpend(&mut t);
                        t.open += 1;
                        proven = true;
                    }
                }
            }
        }
        let _ = up_x.shutdown(Shutdown::Both);
        let _ = client_x.shutdown(Shutdown::Both);
        let _ = done_rx.recv_timeout(Duration::from_secs(5));
    }
    let _ = client.shutdown(Shutdown::Both);
    let mut t = lock(&a.tunnels);
    if proven { t.open = t.open.saturating_sub(1); } else { unpend(&mut t); }
}

const MAX_CONNS: usize = 512;   // far more than the page and 192 tunnels need
const REQUEST_DEADLINE: Duration = Duration::from_secs(30);
static CONNS: AtomicUsize = AtomicUsize::new(0);

// One counted connection; released however the thread ends (or if it never starts).
struct ConnSlot;
impl Drop for ConnSlot {
    fn drop(&mut self) { CONNS.fetch_sub(1, Ordering::Relaxed); }
}

fn handle_conn(mut s: TcpStream) {
    let _ = s.set_nodelay(true);
    let _ = s.set_write_timeout(Some(Duration::from_secs(30)));
    // Headers and body must arrive within REQUEST_DEADLINE in all.
    let deadline = Instant::now() + REQUEST_DEADLINE;
    let req = match read_request(&mut s, deadline) {
        Ok(r) => r,
        Err(0) => return,
        Err(code) => {
            let _ = s.write_all(format!("HTTP/1.1 {code} {}\r\nconnection: close\r\n\r\n", reason(code)).as_bytes());
            return linger(&mut s);
        }
    };
    if req.method == "CONNECT" { return; }
    if req.is_upgrade() { return tunnel(s, req); }
    let resp = route(&mut s, &req, deadline);
    write_resp(&mut s, &resp, req.method == "HEAD");
    linger(&mut s);
}

// ------------------------------------------------------------------ WARP ----
// Anonymous Cloudflare WARP registration: no account, no login. The same call the
// WARP app makes on first launch: send a fresh X25519 public key, get back the WireGuard
// peer, our tunnel addresses and the 3-byte "reserved" client id. The private key never
// leaves this PC. The key pair comes from the pinned sing-box, the HTTPS call from curl.exe.
// The account token in the answer is not kept: nothing here uses it.
fn register(paths: &Paths, pinned: &[(String, String)]) -> Result<Value, String> {
    let sb = join(&paths.bin, "sing-box.exe");
    let guard = verify_binary(paths, pinned, &sb)?;
    let mut cmd = Command::new(&sb);
    cmd.args(["generate", "wg-keypair"]);
    let k = probe::run_cmd(cmd, Duration::from_secs(15));
    drop(guard);
    let grab = |name: &str| k.out.lines().find_map(|l| l.trim().strip_prefix(name).map(|v| v.trim().to_string()));
    let (Some(private), Some(public)) = (grab("PrivateKey:"), grab("PublicKey:")) else { return Err(format!("could not make a WireGuard key pair: {}", k.err)) };
    let body = json!({ "key": public, "install_id": "", "fcm_token": "", "tos": now_iso(), "model": "PC", "serial_number": "", "locale": "en_US" }).to_string();
    let r = probe::curl(&["-X", "POST", "-H", "user-agent: okhttp/3.12.1", "-H", "cf-client-version: a-6.30-2158",
        "-H", "content-type: application/json; charset=UTF-8", "--data-binary", &body, "-w", "\n%{http_code}",
        "https://api.cloudflareclient.com/v0a2158/reg"], 20);
    if !r.ok { return Err(r.err); }
    let (text, status) = r.out.rsplit_once('\n').unwrap_or(("", r.out.as_str()));
    if !status.trim().starts_with('2') { return Err(format!("WARP registration answered HTTP {}", status.trim())); }
    let j: Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let c = j.get("config").filter(|c| truthy(Some(c))).or_else(|| j.get("result").and_then(|r| r.get("config"))).cloned().unwrap_or(Value::Null);
    let peer = c.get("peers").and_then(|p| p.get(0)).cloned().unwrap_or(Value::Null);
    if !truthy(peer.get("public_key")) { return Err("WARP registration returned no peer".into()); }
    let client_id = c.get("client_id").and_then(Value::as_str).unwrap_or("");
    let id_bytes = base64::engine::general_purpose::STANDARD.decode(client_id)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(client_id)).unwrap_or_default();
    let reserved: Vec<u8> = id_bytes.into_iter().take(3).collect();
    let mut w = Map::new();
    if let Some(v) = j.get("id") { w.insert("id".into(), v.clone()); }
    w.insert("private_key".into(), Value::from(private));
    w.insert("peer_public_key".into(), peer["public_key"].clone());
    let endpoint = peer.get("endpoint").and_then(|e| e.get("host")).filter(|h| truthy(Some(h))).cloned()
        .unwrap_or_else(|| Value::from("engage.cloudflareclient.com:2408"));
    w.insert("endpoint".into(), endpoint);
    for k in ["v4", "v6"] {
        if let Some(v) = c.get("interface").and_then(|i| i.get("addresses")).and_then(|x| x.get(k)) { w.insert(k.into(), v.clone()); }
    }
    w.insert("reserved".into(), Value::from(reserved));
    w.insert("registered".into(), Value::from(now_iso()));
    Ok(Value::Object(w))
}

// ------------------------------------------------------------------- main ----
// Ends the sing-box and Tor that an earlier run of this copy recorded in children.pids. With the
// job object that only happens if the job could not be made; a test copy has its own data
// folder, so it never touches the live panel's processes.
fn end_leftovers(paths: &Paths) {
    let Ok(text) = fs::read_to_string(paths.children()) else { return };
    for line in text.lines() {
        let Some((pid, exe)) = line.split_once('\t') else { continue };
        let Ok(pid) = pid.trim().parse::<u32>() else { continue };
        if exe.starts_with(&format!("{}\\", paths.bin)) { end_leftover(pid, exe.trim()); }
    }
    let _ = fs::remove_file(paths.children());
}

// remote-test.json holds a UUID and the secret path; a run that died mid-test left it behind.
fn remove_remote_test_leftovers(paths: &Paths) {
    let _ = fs::remove_file(paths.remote_test());
    if let Ok(dir) = fs::read_dir(&paths.data) {
        for e in dir.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if n.starts_with("remote-test.json.") && n.ends_with(".tmp") { let _ = fs::remove_file(e.path()); }
        }
    }
}

fn main() {
    let (ports, test) = match Ports::load() {
        Ok(x) => x,
        Err(e) => { util::init_log(join(&Paths::live_data(), "server.log")); log!("test copy refused: {e}"); std::process::exit(2); }
    };
    let paths = match Paths::load(test) {
        Ok(p) => p,
        Err(e) => { util::init_log(join(&Paths::live_data(), "server.log")); log!("test copy refused: {e}"); std::process::exit(2); }
    };
    let _ = fs::create_dir_all(join(&paths.data, "tor-data"));
    util::init_log(join(&paths.data, "server.log"));

    // Bind first: if another copy already serves the port, leave its sing-box and Tor alone.
    let listener = match TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], ports.ui))) {
        Ok(l) => l,
        Err(e) => { log!("cannot listen on 127.0.0.1:{}: {e}; exiting", ports.ui); std::process::exit(1); }
    };
    // Leftovers from a run that died without cleaning up would hold the ports.
    end_leftovers(&paths);
    remove_remote_test_leftovers(&paths);

    let pinned = read_manifest(&paths);
    // A state.json that can't be read is never replaced: that would hand out new links, a new
    // path and a new WARP key, and lock every device out. Stop instead and say why; the task
    // tries again every minute, so a file held for a moment recovers on its own.
    let mut state = match config::load_state(&paths) {
        Ok(s) => s,
        Err(e) => {
            log!("STATE: {e}. Not starting, so the keys, links and path in it are kept. Fix or restore the file (or move it away to start fresh), then the task starts the panel again.");
            std::process::exit(1);
        }
    };
    if !truthy(state.get("warp")) {
        log!("registering an anonymous WARP device");
        match register(&paths, &pinned) {
            Ok(w) => { state.insert("warp".into(), w); }
            Err(e) => { log!("WARP registration failed: {e}; exiting"); std::process::exit(1); }
        }
    }
    let written = config::save_state(&paths, &state)
        .and_then(|_| sphere_kit::write_atomic(std::path::Path::new(&paths.sing_box_json()), pretty(&config::sing_box_config(&state, &ports, &paths)).as_bytes()))
        .and_then(|_| sphere_kit::write_atomic(std::path::Path::new(&paths.torrc()), config::torrc(&state, &ports, &paths).as_bytes()));
    if let Err(e) = written { log!("cannot write the settings in {}: {e}; exiting", paths.data); std::process::exit(1); }
    let results = match fs::read_to_string(paths.results()).ok().and_then(|t| serde_json::from_str::<Value>(&t).ok()) {
        Some(Value::Object(m)) => m,
        _ => Map::new(),
    };

    let job = make_job();
    if job.is_none() { log!("could not make a kill-on-close job: {}; children.pids still covers leftovers", std::io::Error::last_os_error()); }
    let helpers_dir = format!("{}\\tor\\pluggable_transports", paths.bin);
    let tor_helpers: Vec<String> = pinned.iter().map(|(f, _)| f.clone()).filter(|f| f.starts_with(&helpers_dir)).collect();
    let device: String = state.get("warp").and_then(|w| w.get("id")).and_then(Value::as_str).unwrap_or("").chars().take(8).collect();
    let (sb_exe, tor_exe) = (join(&paths.bin, "sing-box.exe"), format!("{}\\tor\\tor.exe", paths.bin));
    let (sb_args, tor_args) = (vec!["run".to_string(), "-c".to_string(), paths.sing_box_json()], vec!["-f".to_string(), paths.torrc()]);
    let (sb_log, tor_log) = (join(&paths.data, "sing-box.log"), join(&paths.data, "tor.log"));
    let ui = ports.ui;
    let _ = APP.set(App {
        ports, paths, state: Mutex::new(state), results: Mutex::new(results),
        procs: [Proc::new("sing-box"), Proc::new("tor")],
        tor_progress: AtomicU32::new(0), testing: AtomicBool::new(false), tunnels: Mutex::new(Tunnels::default()), mutate: Mutex::new(()),
        started: Instant::now(), pinned, tor_helpers, job,
    });
    let started = spawn_thread("supervise-sing-box", 256 * 1024, move || supervise(0, sb_exe, sb_args, sb_log))
        && spawn_thread("supervise-tor", 256 * 1024, move || supervise(1, tor_exe, tor_args, tor_log))
        && spawn_thread("scheduler", 256 * 1024, scheduler);
    if !started { log!("could not start the supervisor threads; exiting"); std::process::exit(1); }
    log!("sphere-vpn on http://127.0.0.1:{ui} (WARP device {device}\u{2026}){}", if test { " [test copy]" } else { "" });

    for conn in listener.incoming() {
        let Ok(mut s) = conn else { continue };
        if CONNS.fetch_add(1, Ordering::Relaxed) >= MAX_CONNS {
            CONNS.fetch_sub(1, Ordering::Relaxed);
            // Say so instead of dropping it silently; a small write to a new socket never blocks.
            let _ = s.set_write_timeout(Some(Duration::from_secs(1)));
            let _ = s.write_all(b"HTTP/1.1 503 Service Unavailable\r\nconnection: close\r\ncontent-length: 0\r\n\r\n");
            let _ = s.shutdown(Shutdown::Write);
            continue;
        }
        let slot = ConnSlot;
        spawn_thread("conn", 256 * 1024, move || { let _slot = slot; handle_conn(s); });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tunnel_is_proven_only_by_101_and_more() {
        assert_eq!(proof(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n"), Proof::Waiting);
        assert_eq!(proof(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n\x82\x02ab"), Proof::Proven);
        assert_eq!(proof(b"HTTP/1.1 400 Bad Request\r\ncontent-length: 5\r\n\r\nnope!"), Proof::Refused);
        assert_eq!(proof(b"HTTP/1.1 404 Not Found\r\n\r\n"), Proof::Refused);
        assert_eq!(proof(b"HTTP/1.1 1010 x\r\n\r\nzz"), Proof::Refused);
        assert_eq!(proof(b"HTTP/1.1 101"), Proof::Waiting);
        assert_eq!(proof(&vec![b'a'; 20_000]), Proof::Refused);
    }

    #[test]
    fn paths_resolve_like_the_url_parser() {
        assert_eq!(path_of(b"/api/state?x=1").as_deref(), Some("/api/state"));
        assert_eq!(path_of(b"/a/../api/state").as_deref(), Some("/api/state"));
        assert_eq!(path_of(b"/a/%2e%2e/b").as_deref(), Some("/b"));
        assert_eq!(path_of(b"http://x/t/abc").as_deref(), Some("/t/abc"));
        assert_eq!(path_of(b"\\healthz").as_deref(), Some("/healthz"));
    }

    #[test]
    fn the_job_struct_has_the_windows_size() {
        assert_eq!(std::mem::size_of::<ExtendedLimit>(), if cfg!(target_pointer_width = "64") { 144 } else { 112 });
    }
}
