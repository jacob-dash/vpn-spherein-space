// vpn.spherein.space: runs sing-box + Tor, serves the control page, and hands the
// secret websocket path to sing-box so phones and PCs can tunnel in through
// Cloudflare. Ported from the original Node panel (removed 2026-12-22; git history has it).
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
mod blocklist;
mod config;
mod devices;
mod history;
#[cfg(test)]
mod leak_test;
mod owners;
mod probe;
mod proxies;
mod sphere_auth;
mod sphere_kit;
mod tor;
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
use devices::SELFTEST;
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

/// An open tunnel: whose it is (known once its VLESS request was read), its byte counts, and its
/// two sockets, so revoking a device can close its tunnels at once.
struct Live {
    device: Arc<OnceLock<String>>,
    up: Arc<AtomicU64>,
    down: Arc<AtomicU64>,
    proven: Arc<AtomicBool>,
    client: TcpStream,
    upstream: TcpStream,
}
impl Live {
    fn close(&self) {
        abort(&self.client);
        abort(&self.upstream);
    }
}

#[repr(C)]
struct Linger { onoff: u16, linger: u16 }
#[link(name = "ws2_32")]
extern "system" {
    fn setsockopt(s: usize, level: i32, name: i32, val: *const c_void, len: i32) -> i32;
}
#[link(name = "kernel32")]
extern "system" {
    fn CancelIoEx(handle: *mut c_void, overlapped: *mut c_void) -> i32;
}

// Ends a connection now, even while another thread is blocked writing to it. shutdown() alone
// does neither on Windows: the FIN waits behind data the other side is slow to read, and a
// blocked send stays blocked (up to STALL). So: no linger (the close becomes a reset), the
// blocked send cancelled (the clone shares the socket the tunnel's threads use), then shutdown.
fn abort(s: &TcpStream) {
    use std::os::windows::io::AsRawSocket;
    let raw = s.as_raw_socket();
    let l = Linger { onoff: 1, linger: 0 };
    const SOL_SOCKET: i32 = 0xffff;
    const SO_LINGER: i32 = 0x0080;
    unsafe {
        setsockopt(raw as usize, SOL_SOCKET, SO_LINGER, &l as *const Linger as *const c_void, std::mem::size_of::<Linger>() as i32);
        CancelIoEx(raw as usize as *mut c_void, std::ptr::null_mut());
    }
    let _ = s.shutdown(Shutdown::Both);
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
    live: Mutex<HashMap<u64, Live>>,
    next_tunnel: AtomicU64,
    selftest: Mutex<Option<[u8; 16]>>,   // the remote test's one-off UUID, while it runs
    stats: Mutex<Map<String, Value>>,    // per device: lastSeen, connects, up, down (device-stats.json)
    stats_dirty: AtomicBool,
    blocked: Arc<AtomicU64>,             // how much the blocklist refused, in all (blocklist.json)
    blocklist_error: Mutex<Option<String>>,
    blocklist_files: Mutex<()>,          // one writer of the blocklist's files at a time; held only while writing
    blocklist_written: Mutex<Option<Instant>>,   // a change sing-box may have missed (blocklist_keeper)
    proxy_health: Mutex<proxies::Health>,   // test results per proxy (proxy-health.json)
    proxy_slots: Mutex<proxies::Slots>,     // where each task's selector stands
    proxy_testing: AtomicBool,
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
        // A rule-set sing-box cannot read would keep it from starting at all.
        if name == "sing-box" {
            let _one = lock(&a.blocklist_files);
            let st = lock(&a.state).clone();
            if let Err(e) = blocklist::ensure(&a.paths, &st) { log!("could not check the blocklist files: {e}"); }
        }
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
            // A deliberate kill restarts at once and doesn't count as a crash. (Nothing kills it on
            // purpose since links and paths change in the panel without a restart.)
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

type Api<'a> = &'a dyn Fn(&str, &str, Option<Value>) -> Result<Option<Value>, String>;

// Ends the connections that went out through the default-exit selectors on an exit less private
// than `exit`, so switching to Tor doesn't leave open connections on WARP or Direct. False when
// some may be left.
fn close_less_private(api: Api, exit: &str) -> bool {
    for wait in [500, 500, 0] {
        if let Ok(Some(c)) = api("GET", "/connections", None) {
            let ids = config::less_private(&c, exit);
            let closed = ids.iter().filter(|id| api("DELETE", &format!("/connections/{id}"), None).is_ok()).count();
            if closed > 0 { log!("closed {closed} connection(s) still on a less private exit than {exit}"); }
            if closed == ids.len() { return true; }
        }
        std::thread::sleep(Duration::from_millis(wait));
    }
    false
}

// Switches the default exit: the two selectors in the order exit_plan gives, sing-box.json (so that
// a sing-box that crashes comes back on this exit) and state.json. If any step fails, the ones
// already made are undone. sing-box.json goes first on the way to a more private exit and last
// otherwise, so a crash in between never brings back the less private one. Returns the new state,
// and whether every connection on a less private exit was closed.
fn switch_exit(api: Api, paths: &Paths, ports: &Ports, state: &Map<String, Value>, exit: &str) -> Result<(Map<String, Value>, bool), String> {
    let saved = state.get("exit").and_then(Value::as_str).unwrap_or("warp").to_string();
    let now = |sel: &str, fallback: &str| api("GET", &format!("/proxies/{sel}"), None).ok().flatten()
        .and_then(|v| v.get("now").and_then(Value::as_str).map(str::to_string)).unwrap_or_else(|| fallback.to_string());
    let old_exit = now("exit", &saved);
    let old_udp = now("udp-exit", config::udp_exit(&saved));
    let plan = config::exit_plan(exit, &old_exit, &old_udp);
    let more_private = config::privacy_rank(exit) > config::privacy_rank(&old_exit);
    let mut st = state.clone();
    st.insert("exit".into(), Value::from(exit));
    let undo = |done: &[(&str, String, String)]| {
        for (sel, _, old) in done.iter().rev() {
            if let Err(e) = api("PUT", &format!("/proxies/{sel}"), Some(json!({ "name": old }))) { log!("could not put {sel} back to {old}: {e}"); }
        }
        if let Err(e) = config::save_sing_box(paths, state, ports) { log!("could not put sing-box.json back: {e}"); }
    };
    let cannot_save = |e: std::io::Error| format!("cannot save the new exit: {e}");
    if more_private { config::save_sing_box(paths, &st, ports).map_err(cannot_save)?; }
    for (i, (sel, new, _)) in plan.iter().enumerate() {
        if let Err(e) = api("PUT", &format!("/proxies/{sel}"), Some(json!({ "name": new }))) {
            undo(&plan[..=i]);   // this one too: it may have taken effect before the error
            return Err(e);
        }
    }
    let files = if more_private { Ok(()) } else { config::save_sing_box(paths, &st, ports) };
    if let Err(e) = files.and_then(|_| config::save_state(paths, &st)) {
        undo(&plan);
        return Err(cannot_save(e));
    }
    let closed = !more_private || close_less_private(api, exit);
    Ok((st, closed))
}

fn set_exit(exit: &str) -> Result<(), String> {
    let a = app();
    let _one = lock(&a.mutate);
    let state = lock(&a.state).clone();
    let (st, closed) = switch_exit(&api, &a.paths, &a.ports, &state, exit)?;
    *lock(&a.state) = st;
    if !closed {
        // The devices' connections all end with their tunnels; they connect again on the new exit.
        let n = close_tunnels(None);
        log!("could not end every connection on a less private exit than {exit} one by one; closed all {n} tunnel(s). Programs on this PC may still have one open");
    }
    Ok(())
}

// A change to state.json. `f` works on a copy; memory changes only once the file (and
// gateway-open.json) is written, so a failed write changes nothing. One change at a time.
enum Fail {
    Bad(&'static str),   // the request: answered 400 with this text
    Internal(String),    // logged, answered 500
}
impl From<&'static str> for Fail {
    fn from(e: &'static str) -> Fail { Fail::Bad(e) }
}

fn change<T>(f: impl FnOnce(&mut Map<String, Value>) -> Result<T, Fail>) -> Result<T, Fail> {
    let a = app();
    let _one = lock(&a.mutate);
    let mut st = lock(&a.state).clone();
    let out = f(&mut st)?;
    config::save_state(&a.paths, &st).map_err(|e| Fail::Internal(format!("cannot save state.json: {e}")))?;
    *lock(&a.state) = st;
    Ok(out)
}

/// Closes the open tunnels of one device (None: of every device).
fn close_tunnels(device: Option<&str>) -> usize {
    let live = lock(&app().live);
    let mut n = 0;
    for t in live.values() {
        if device.is_none() || t.device.get().map(String::as_str) == device { t.close(); n += 1; }
    }
    n
}

/// Is what a tunnel was let in by (`st`) still how things are?
fn still_admitted(st: &Map<String, Value>, id: &str) -> bool { devices::same_access(st, &lock(&app().state), id) }

fn device_name(id: &str) -> String {
    devices::list(&lock(&app().state)).iter().find(|d| d.get("id").and_then(Value::as_str) == Some(id))
        .and_then(|d| d.get("name").and_then(Value::as_str).map(str::to_string)).unwrap_or_else(|| id.to_string())
}

// Tor settings: checked, applied to the running Tor first (so a line Tor refuses changes nothing),
// then saved and written to torrc for the next start. Bridges need the pinned lyrebird.exe.
fn set_tor(t: tor::Settings) -> Result<(), Fail> {
    let a = app();
    if !t.bridges.is_empty() {
        verify_binary(&a.paths, &a.pinned, &tor::lyrebird(&a.paths)).map_err(|_| Fail::Bad("lyrebird.exe failed its integrity check"))?;
    }
    change(|st| {
        if lock(&a.procs[1].info).running {
            tor::control(&a.paths, a.ports.tor_control, &tor::control_commands(&t, &a.paths)).map_err(|e| {
                log!("Tor refused the new settings: {e}");
                Fail::Bad("Tor refused these settings; the details are in server.log")
            })?;
        }
        tor::to_state(st, &t);
        sphere_kit::write_atomic(std::path::Path::new(&a.paths.torrc()), config::torrc(st, &a.ports, &a.paths).as_bytes())
            .map_err(|e| Fail::Internal(format!("cannot write torrc: {e}")))
    })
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
        // The throwaway client is the pinned sing-box too: checked like every other start. It
        // uses a one-off UUID that the panel admits only while this test runs (as the Default
        // exit profile), so no device's link is written to disk for it.
        let uuid = util::uuid_v4();
        *lock(&a.selftest) = devices::parse_uuid(&uuid);
        let path = lock(&a.state).get("wsPath").and_then(Value::as_str).unwrap_or("").to_string();
        let sb = join(&a.paths.bin, "sing-box.exe");
        let r = probe::test_remote(&uuid, &path, &a.paths, &|args| spawn_pinned(&sb, args, &a.paths.data, false).map_err(SpawnError::text));
        *lock(&a.selftest) = None;
        r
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
    let mut past = Vec::new();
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
        past.push(history::line(now_ms(), e, &r));
        lock(&a.results).insert(e.to_string(), r);
    }
    let text = pretty(&Value::Object(lock(&a.results).clone()));
    let _ = sphere_kit::write_atomic(std::path::Path::new(&a.paths.results()), text.as_bytes());
    history::append(&a.paths.history(), &past);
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
    tor::control(&a.paths, a.ports.tor_control, &["SIGNAL NEWNYM".to_string()])
}

// The blocklist: fetched once a day, and an hour after a failure (ten minutes while there is none at
// all). The one in place stays until a new one has passed every check.
fn blocklist_keeper() {
    let a = app();
    let mut failed_at: Option<Instant> = None;
    loop {
        std::thread::sleep(Duration::from_secs(20));
        // sing-box reads the files early in its start and watches them from late in it: a change in between
        // is written once more when the start is well over.
        let (running, started) = { let i = lock(&a.procs[0].info); (i.running, i.started) };
        if running && started.elapsed() >= Duration::from_secs(60) {
            let _one = lock(&a.blocklist_files);
            let written = lock(&a.blocklist_written).take();
            if written.is_some_and(|w| w < started + Duration::from_secs(60)) {
                if let Err(e) = blocklist::again(&a.paths) { log!("could not write the blocklist again: {e}"); }
            }
        }
        let meta = blocklist::read_meta(&a.paths);
        let have = truthy(meta.get("entries"));
        let fetched = meta.get("fetched").and_then(Value::as_u64).unwrap_or(0);
        let now = now_ms();
        let pause = Duration::from_secs(if have { 3600 } else { 600 });
        let due = !have || now >= fetched.saturating_add(blocklist::EVERY_MS) || fetched > now;
        if !due || failed_at.map(|t| t.elapsed() < pause).unwrap_or(false) || !lock(&a.procs[0].info).running { continue; }
        let r = blocklist::fetch(&a.paths, a.ports.warp).and_then(|names| {
            let list = blocklist::compile(&a.paths, &names, &|args| blocklist::run_sing_box(&a.paths, &a.pinned, args))?;
            let _one = lock(&a.blocklist_files);
            blocklist::install(&a.paths, &list, names.len(), now).map_err(|e| e.to_string())?;
            *lock(&a.blocklist_written) = Some(Instant::now());
            Ok(names.len())
        });
        failed_at = r.is_err().then(Instant::now);
        match &r {
            Ok(n) => log!("blocklist refreshed: {n} names"),
            Err(e) => log!("could not refresh the blocklist ({}): {e}", if have { "the old one stays" } else { "nothing is blocked yet" }),
        }
        *lock(&a.blocklist_error) = r.err();
    }
}

// The exceptions: saved, then written for the running sing-box, which takes them at once.
fn set_allowed(list: Vec<String>) -> Result<(), Fail> {
    let a = app();
    change(|st| { st.insert("adblockAllow".into(), Value::from(list)); Ok(()) })?;
    let _one = lock(&a.blocklist_files);
    let st = lock(&a.state).clone();
    *lock(&a.blocklist_written) = Some(Instant::now());
    blocklist::write_allowed(&a.paths, &st).map_err(|e| Fail::Internal(format!("cannot write the exceptions: {e}")))
}

// ---------------------------------------------------------------- proxies ----
/// Puts every task's selector where it belongs (one task: only that one, whose job starts if `next`).
fn steer(only: Option<&'static config::Task>, next: bool) -> Result<String, String> {
    let a = app();
    let mut slots = lock(&a.proxy_slots);
    let st = lock(&a.state).clone();
    let health = lock(&a.proxy_health).clone();
    let mut out = Ok(String::new());
    for t in config::TASKS.iter().filter(|t| only.map(|o| o.name == t.name).unwrap_or(true)) {
        let r = proxies::steer(&api, &st, &health, &mut slots, t, now_ms(), next);
        if out.is_ok() { out = r; }
    }
    out
}

/// A task's question through its own login (proxies::Control).
fn task_asks(t: &'static config::Task, next: bool) -> (u16, Value) {
    match steer(Some(t), next) {
        Ok(on) => proxies::told(&lock(&app().state).clone(), &on),
        Err(_) => (503, json!({ "error": "the VPN is starting" })),
    }
}

/// Tests these proxies (None: all that are switched on) and moves the tasks off the ones that fail.
/// False when a test was already running, or could tell nothing: then no result changes.
fn test_proxies(ids: Option<Vec<String>>) -> bool {
    let a = app();
    if a.proxy_testing.swap(true, Ordering::SeqCst) { return false; }
    let started = lock(&a.procs[0].info).started;
    let mut told = true;
    let list: Vec<proxies::Proxy> = proxies::list(&lock(&a.state)).into_iter().filter(|p| ids.as_ref().map(|i| i.contains(&p.id)).unwrap_or(p.on)).collect();
    if !list.is_empty() {
        let sb = join(&a.paths.bin, "sing-box.exe");
        let results = probe::test_proxies(&list, a.ports.warp, probe::PROXY_TRACE, &a.paths, &|args| spawn_pinned(&sb, args, &a.paths.data, false).map_err(SpawnError::text));
        // The proxies are reached through the running sing-box: one that restarted meanwhile proves nothing.
        let same = { let i = lock(&a.procs[0].info); i.running && i.started == started };
        let results = match results {
            Ok(r) if same || r.iter().all(|(_, r)| test_ok(r)) => r,
            r => { log!("the proxies could not be tested: {}", r.err().unwrap_or_else(|| "sing-box restarted".into())); told = false; Vec::new() }
        };
        let known: Vec<String> = proxies::list(&lock(&a.state)).into_iter().map(|p| p.id).collect();
        let mut h = lock(&a.proxy_health);
        for (id, r) in &results { proxies::note(&mut h, id, r, now_ms()); }
        h.retain(|id, _| known.contains(id));
        let failed = results.iter().filter(|(_, r)| !test_ok(r)).count();
        if told { log!("tested {} prox{}: {failed} failed", results.len(), if results.len() == 1 { "y" } else { "ies" }); }
        let text = Value::Object(h.clone()).to_string();
        drop(h);
        let _ = sphere_kit::write_atomic(std::path::Path::new(&a.paths.proxy_health()), text.as_bytes());
        let _ = steer(None, false);
    }
    a.proxy_testing.store(false, Ordering::SeqCst);
    told
}

// Every few seconds: the tasks' selectors (a restarted sing-box starts a pool on "refused"). In a thread of
// its own, because a test can take minutes.
fn proxy_steerer() {
    loop {
        std::thread::sleep(Duration::from_secs(3));
        if lock(&app().procs[0].info).running { let _ = steer(None, false); }
    }
}

// Every two minutes: does the proxy each task is on still answer? Every half hour all are tested, and the ones that
// failed every five minutes. Without a proxy there is nothing to do.
fn proxy_tester() {
    let a = app();
    let (mut all_at, mut failed_at, mut alive_at) = (None::<Instant>, Instant::now(), Instant::now());
    loop {
        std::thread::sleep(Duration::from_secs(3));
        let list = proxies::list(&lock(&a.state));
        let ready = { let i = lock(&a.procs[0].info); i.running && i.started.elapsed() >= Duration::from_secs(10) };
        if !ready || list.is_empty() { continue; }
        if all_at.map(|t| t.elapsed() >= Duration::from_secs(30 * 60)).unwrap_or(true) {
            if test_proxies(None) { (all_at, failed_at) = (Some(Instant::now()), Instant::now()); } else { std::thread::sleep(Duration::from_secs(30)); }
        } else if failed_at.elapsed() >= RECHECK {
            failed_at = Instant::now();
            let h = lock(&a.proxy_health).clone();
            let bad: Vec<String> = list.iter().filter(|p| p.on && !h.get(&p.id).map(test_ok).unwrap_or(false)).map(|p| p.id.clone()).collect();
            if !bad.is_empty() { test_proxies(Some(bad)); }
        } else if alive_at.elapsed() >= Duration::from_secs(120) {
            alive_at = Instant::now();
            let on: Vec<String> = lock(&a.proxy_slots).values().filter_map(|s| s.on.strip_prefix("p-").map(str::to_string)).collect();
            let dead: Vec<String> = on.into_iter().filter(|id| { let tag = format!("p-{id}"); !proxies::answers(&api, &tag) && !proxies::answers(&api, &tag) }).collect();
            if !dead.is_empty() { test_proxies(Some(dead)); }
        }
    }
}

/// Puts the edited list into use: checked by sing-box first, then sing-box alone is restarted. Every
/// connection through it drops for a few seconds.
fn apply_proxies() -> Result<(), Fail> {
    let a = app();
    // Checked on a copy first: that can take a while on a busy PC, and other changes should not wait for it.
    let mut st = lock(&a.state).clone();
    let checked_list = proxies::list(&st);
    {
        proxies::apply(&mut st);
        let file = join(&a.paths.data, "sing-box.check.json");
        let text = config::sing_box_config(&st, &a.ports, &a.paths).to_string();
        let checked = sphere_kit::write_atomic(std::path::Path::new(&file), text.as_bytes()).map_err(|e| e.to_string())
            .and_then(|_| blocklist::run_sing_box(&a.paths, &a.pinned, &["check", "-c", &file]));
        let _ = fs::remove_file(&file);
        if checked.is_err() { log!("sing-box refuses the new proxies"); return Err(Fail::Bad("sing-box refuses this list; the old one stays")); }
    }
    change_config(|st| {
        if proxies::list(st) != checked_list { return Err(Fail::Bad("The list changed meanwhile; apply it again")); }
        proxies::apply(st);
        Ok(())
    })?;
    restart_sing_box();
    Ok(())
}

/// A change that sing-box.json must follow, for the next start of sing-box. If either file cannot be written
/// neither changes.
fn change_config(f: impl FnOnce(&mut Map<String, Value>) -> Result<(), Fail>) -> Result<(), Fail> {
    let a = app();
    let save = |st: &Map<String, Value>| config::save_sing_box(&a.paths, st, &a.ports).map_err(|e| Fail::Internal(format!("cannot write sing-box.json: {e}")));
    let mut wrote = false;
    let r = change(|st| { f(st)?; wrote = true; save(st) });
    if r.is_err() && wrote {
        let _one = lock(&a.mutate);
        let st = lock(&a.state).clone();
        if save(&st).is_err() { log!("could not put sing-box.json back"); }
    }
    r
}

/// Ends sing-box on purpose; the supervisor starts it again at once with the sing-box.json there is.
fn restart_sing_box() {
    let p = &app().procs[0];
    let handle = lock(&p.handle);   // held, so the process cannot be reaped and its handle reused meanwhile
    if let Some(h) = *handle {
        { let mut i = lock(&p.info); i.expect_exit = true; i.killed = true; }
        unsafe { TerminateProcess(h as *mut c_void, 0); }
    }
}

fn save_blocked() {
    let a = app();
    let n = a.blocked.load(Ordering::Relaxed);
    let _one = lock(&a.blocklist_files);
    let Ok(mut m) = blocklist::meta(&a.paths) else { return };   // next minute
    if m.get("blocked").and_then(Value::as_u64).unwrap_or(0) == n { return; }
    m.insert("blocked".into(), Value::from(n));
    if let Err(e) = blocklist::write_meta(&a.paths, &m) { log!("could not save the blocked count: {e}"); }
}

// Once a minute: save the device counters if they changed, drop a previous tunnel path whose grace
// ran out, and move the public path when a scheduled move is due. None of this restarts anything.
fn housekeeping() {
    let a = app();
    loop {
        std::thread::sleep(Duration::from_secs(60));
        if a.stats_dirty.swap(false, Ordering::SeqCst) { save_stats(); }
        save_blocked();
        let now = now_ms();
        let st = lock(&a.state).clone();
        if devices::prev_expired(&st, now) {
            match change(|s| { devices::drop_prev(s); Ok(()) }) {
                Ok(()) => log!("the previous tunnel path's grace period ended; it no longer works"),
                Err(e) => log!("could not drop the previous tunnel path: {}", fail_msg(e)),
            }
        }
        if devices::rotation_due(&st, now) {
            let grace = devices::rotation_ms(&st);
            match change(|s| { devices::move_path(s, now, grace); Ok(()) }) {
                Ok(()) => log!("moved the public tunnel path on schedule; the old one works for {} more hours", grace.unwrap_or(0) / 3_600_000),
                Err(e) => log!("could not move the tunnel path on schedule: {}", fail_msg(e)),
            }
        }
    }
}

fn fail_msg(e: Fail) -> String {
    match e { Fail::Bad(m) => m.to_string(), Fail::Internal(m) => m }
}

fn save_stats() {
    let a = app();
    let ids: Vec<String> = devices::list(&lock(&a.state)).iter().filter_map(|d| d.get("id").and_then(Value::as_str).map(str::to_string)).collect();
    let mut s = lock(&a.stats);
    s.retain(|k, _| ids.contains(k));
    let text = Value::Object(s.clone()).to_string();
    drop(s);
    let _ = sphere_kit::write_atomic(std::path::Path::new(&a.paths.device_stats()), text.as_bytes());
}

fn stat_add(device: &str, f: impl FnOnce(&mut Map<String, Value>)) {
    if device == SELFTEST { return; }
    let a = app();
    let mut all = lock(&a.stats);
    let e = all.entry(device.to_string()).or_insert_with(|| json!({ "lastSeen": null, "connects": 0, "up": 0, "down": 0 }));
    if let Some(m) = e.as_object_mut() { f(m); }
    a.stats_dirty.store(true, Ordering::SeqCst);
}

fn bump(m: &mut Map<String, Value>, k: &str, by: u64) {
    let n = m.get(k).and_then(Value::as_u64).unwrap_or(0);
    m.insert(k.into(), Value::from(n.saturating_add(by)));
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
    extra: Vec<(&'static str, String)>,
}
fn json_resp(code: u16, v: Value) -> Resp {
    Resp { code, ctype: JSON_TYPE, body: v.to_string().into_bytes(), etag: None, extra: Vec::new() }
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
    for (k, v) in &r.extra { h.push_str(&format!("{k}: {v}\r\n")); }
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

const BODY_LIMIT: usize = 60_000;   // 200 exceptions of the greatest length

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
    let ok = sb && tor && tp >= 100 && (if tested { warp } else { true });
    // Which exits failed their last test (names only: the errors can quote addresses).
    let failing: Vec<&str> = ["warp", "tor", "direct", "remote"].into_iter()
        .filter(|e| res.get(*e).map(|r| !truthy(r.get("ok"))).unwrap_or(false)).collect();
    json!({
        "ok": ok,
        "reason": health_reason(sb, tor, tp, tested && !warp),
        "singbox": sb, "tor": tor, "torBootstrap": tp,
        "warp": if tested { Value::Bool(warp) } else { Value::Null },
        "remote": if truthy(remote) { Value::Bool(truthy(remote.and_then(|r| r.get("ok")))) } else { Value::Null },
        "failing": failing,
        "build": sphere_kit::build_info(),
    })
}

/// One line saying why /healthz is not ok, for the alert that reads it (null while ok).
fn health_reason(singbox: bool, tor: bool, tor_progress: u32, warp_failed: bool) -> Value {
    let r = if !singbox { "sing-box is not running".to_string() }
        else if !tor { "Tor is not running".to_string() }
        else if tor_progress < 100 { format!("Tor is still starting ({tor_progress}%)") }
        else if warp_failed { "the WARP exit failed its last test (and two retries)".to_string() }
        else { return Value::Null };
    Value::from(r)
}

fn profile_list() -> Vec<Value> {
    PROFILES.iter().map(|p| json!({ "name": p.name, "label": p.label, "note": p.note })).collect()
}

/// The devices without anything secret: name, profile and use. Open tunnels count live.
fn device_list(state: &Map<String, Value>) -> Vec<Value> {
    let a = app();
    let stats = lock(&a.stats).clone();
    let mut open: HashMap<String, (u64, u64, u64)> = HashMap::new();
    for t in lock(&a.live).values() {
        if !t.proven.load(Ordering::Relaxed) { continue; }
        if let Some(d) = t.device.get() {
            let e = open.entry(d.clone()).or_insert((0, 0, 0));
            e.0 += 1;
            e.1 += t.up.load(Ordering::Relaxed);
            e.2 += t.down.load(Ordering::Relaxed);
        }
    }
    let now = now_ms();
    devices::list(state).iter().map(|d| {
        let id = d.get("id").and_then(Value::as_str).unwrap_or("");
        let st = stats.get(id);
        let n = |k: &str| st.and_then(|s| s.get(k)).and_then(Value::as_u64).unwrap_or(0);
        let (o, up, down) = open.get(id).copied().unwrap_or((0, 0, 0));
        let profile = d.get("profile").and_then(Value::as_str).unwrap_or("");
        json!({
            "id": id, "name": d.get("name"), "profile": profile, "label": devices::label_of(profile), "created": d.get("created"),
            "adblock": if config::user_for(profile, true) == profile { Value::Null } else { Value::Bool(devices::blocks_ads(d)) },
            "lastSeen": if o > 0 { Value::from(now) } else { st.and_then(|s| s.get("lastSeen")).cloned().unwrap_or(Value::Null) },
            "connects": n("connects"), "up": n("up") + up, "down": n("down") + down, "open": o,
        })
    }).collect()
}

fn settings(state: &Map<String, Value>) -> Value {
    let t = tor::from_state(state);
    json!({
        "pathRotation": state.get("pathRotation"),
        "pathMovedAt": state.get("pathRotatedAt"),
        "oldPathUntil": if devices::prev_expired(state, now_ms()) { Value::Null } else { state.get("prevWsPathUntil").cloned().unwrap_or(Value::Null) },
        "torCountries": t.countries,
        "bridges": t.bridges.len(),
    })
}

fn proxy_view() -> Value {
    let a = app();
    let state = lock(&a.state).clone();
    let health = lock(&a.proxy_health).clone();   // no lock is held while waiting for the next one
    let mut v = proxies::view(&state, &health, &lock(&a.proxy_slots));
    v["testing"] = a.proxy_testing.load(Ordering::SeqCst).into();
    v
}

/// The blocklist and how much it refused: numbers only. The exceptions themselves come with the links.
fn blocklist_state(state: &Map<String, Value>) -> Value {
    let a = app();
    let m = blocklist::read_meta(&a.paths);
    json!({ "entries": m.get("entries"), "fetched": m.get("fetched"), "blocked": a.blocked.load(Ordering::Relaxed),
        "exceptions": blocklist::allowed(state).len(), "failed": lock(&a.blocklist_error).is_some() })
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
        "profiles": profile_list(),
        "devices": device_list(&state),
        "maxDevices": devices::MAX_DEVICES,
        "settings": settings(&state),
        "blocklist": blocklist_state(&state),
        "linksId": devices::links_id(&state),
        "local": { "http": format!("127.0.0.1:{}", a.ports.local), "socks": format!("127.0.0.1:{}", a.ports.local),
            "warp": format!("127.0.0.1:{}", a.ports.warp), "tor": format!("127.0.0.1:{}", a.ports.tor) },
        "torOverWarp": state.get("torOverWarp").cloned().unwrap_or(Value::Null),
        "warpDevice": device,
    })
}

// The secrets the page shows: each device's link and subscription address, and the bridge lines.
fn links() -> Value {
    let state = lock(&app().state).clone();
    let list: Vec<Value> = devices::list(&state).iter()
        .map(|d| json!({ "id": d.get("id"), "link": devices::link(&state, d), "sub": devices::sub_url(d) })).collect();
    json!({ "devices": list, "bridges": tor::from_state(&state).bridges, "allow": blocklist::allowed(&state), "linksId": devices::links_id(&state) })
}

// GET /s/<token>: a device's subscription, which its VPN app fetches by itself (the gateway lets
// these addresses through without a sign-in; they are as secret as the link they hand out).
fn subscription(p: &str) -> Option<Resp> {
    let token = p.strip_prefix("/s/")?;
    let state = lock(&app().state).clone();
    let Some(d) = devices::by_sub(&state, token) else { return Some(error(404, "Not found")) };
    let name = d.get("name").and_then(Value::as_str).unwrap_or("");
    let title = base64::engine::general_purpose::STANDARD.encode(format!("Spherein \u{b7} {name}"));
    Some(Resp { code: 200, ctype: "text/plain; charset=utf-8", body: devices::sub_body(&devices::link(&state, &d)).into_bytes(), etag: None,
        extra: vec![("profile-update-interval", "6".into()), ("profile-title", format!("base64:{title}"))] })
}

const NEED_KEY: &str = "Sign in with your security key.";
const FAILED: &str = "The request failed; the details are in server.log.";

fn route(s: &mut TcpStream, req: &Req, deadline: Instant) -> Resp {
    let Some(p) = path_of(&req.target) else { return error(400, "Bad request") };
    if p == "/healthz" { return json_resp(200, health()); }
    if req.method == "GET" || req.method == "HEAD" {
        if let Some(r) = subscription(&p) { return r; }
    }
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
        if p == "/api/history" {
            let since = now_ms().saturating_sub(7 * devices::DAY_MS);
            return Ok(json_resp(200, history::read(&a.paths.history(), since)));
        }
        if !strong { return Ok(error(403, NEED_KEY)); }
        if p == "/api/proxies" { return Ok(json_resp(200, proxy_view())); }
        if p == "/api/links" { return Ok(json_resp(200, links())); }
        if let Some((file, ctype)) = static_file(p) {
            let path = join(&join(&a.paths.root, "public"), file);
            let meta = fs::metadata(&path).map_err(|e| e.to_string())?;
            let etag = format!("\"{:x}-{:x}\"", meta.len(), meta.modified().map(util::unix_ms).unwrap_or(0));
            let same = req.joined("if-none-match")
                .map(|v| v.split(',').any(|t| { let t = t.trim(); t == "*" || t.strip_prefix("W/").unwrap_or(t) == etag }))
                .unwrap_or(false);
            if same { return Ok(Resp { code: 304, ctype, body: Vec::new(), etag: Some(etag), extra: Vec::new() }); }
            let body = fs::read(&path).map_err(|e| e.to_string())?;
            return Ok(Resp { code: 200, ctype, body, etag: Some(etag), extra: Vec::new() });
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
            let scope = body.get("scope").and_then(Value::as_str).unwrap_or("all");
            if scope == "path" {
                // A new public path; the old one keeps working a day, for devices on a subscription.
                answer(change(|s| { devices::move_path(s, now_ms(), Some(devices::DAY_MS)); Ok(()) }), || {
                    log!("{login} moved the public tunnel path (the old one works for a day)");
                })
            } else if scope == "all" {
                // After a leak: every link, subscription address and the path, and no grace.
                answer(change(|s| { devices::replace_all(s, now_ms()); Ok(()) }), || {
                    let n = close_tunnels(None);
                    log!("{login} replaced every connection link ({n} tunnel(s) closed)");
                })
            } else { Ok(error(400, "Unknown scope")) }
        }
        "/api/devices" => {
            let id = body.get("id").and_then(Value::as_str).unwrap_or("").to_string();
            let name = body.get("name").and_then(Value::as_str).unwrap_or("");
            match body.get("action").and_then(Value::as_str).unwrap_or("") {
                "add" => {
                    let profile = body.get("profile").and_then(Value::as_str).unwrap_or("");
                    match change(|s| Ok(devices::add(s, name, profile)?)) {
                        Ok(new) => { log!("{login} added device {}", device_name(&new)); Ok(json_resp(200, json!({ "ok": true, "id": new }))) }
                        Err(e) => fail_resp(e),
                    }
                }
                "rename" => {
                    let was = device_name(&id);
                    answer(change(|s| Ok(devices::rename(s, &id, name)?)), || log!("{login} renamed device {was} to {}", device_name(&id)))
                }
                "adblock" => {
                    let Some(on) = body.get("on").and_then(Value::as_bool) else { return Ok(error(400, "Bad request")) };
                    // Its tunnels carry the old setting: it connects again by itself with the new one.
                    answer(change(|s| Ok(devices::set_adblock(s, &id, on)?)), || {
                        let n = close_tunnels(Some(&id));
                        log!("{login} turned ad blocking {} for {} ({n} tunnel(s) closed)", if on { "on" } else { "off" }, device_name(&id));
                    })
                }
                "renew" => answer(change(|s| Ok(devices::renew(s, &id)?)), || {
                    let n = close_tunnels(Some(&id));
                    log!("{login} gave device {} a new link ({n} tunnel(s) closed)", device_name(&id));
                }),
                "remove" => {
                    let was = device_name(&id);
                    answer(change(|s| Ok(devices::remove(s, &id)?)), || {
                        let n = close_tunnels(Some(&id));
                        log!("{login} removed device {was} ({n} tunnel(s) closed)");
                    })
                }
                _ => Ok(error(400, "Unknown action")),
            }
        }
        "/api/settings" => {
            let Some(r) = body.get("pathRotation").and_then(Value::as_str).filter(|r| matches!(*r, "off" | "daily" | "weekly")) else {
                return Ok(error(400, "Unknown setting"));
            };
            let r = r.to_string();
            // Counted from now, so turning it on never moves the path at once.
            answer(change(|s| { s.insert("pathRotation".into(), Value::from(r.as_str())); s.insert("pathRotatedAt".into(), Value::from(now_ms())); Ok(()) }),
                || log!("{login} set the tunnel path to move: {r}"))
        }
        "/api/blocklist" => {
            let Some(raw) = body.get("allow").and_then(Value::as_array) else { return Ok(error(400, "Bad request")) };
            let raw: Vec<String> = raw.iter().filter_map(Value::as_str).map(str::to_string).collect();
            let list = match blocklist::clean_allowed(&raw) { Ok(l) => l, Err(e) => return Ok(error(400, e)) };
            let n = list.len();
            answer(set_allowed(list), || log!("{login} set {n} exception(s) to the blocklist"))
        }
        "/api/proxies" => proxy_change(&login, &body),
        "/api/tor" => {
            let strings = |k: &str| body.get(k).and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect::<Vec<_>>()).unwrap_or_default();
            let t = match tor::validate(&strings("countries"), &strings("bridges")) { Ok(t) => t, Err(e) => return Ok(error(400, e)) };
            let (c, b) = (t.countries.join(","), t.bridges.len());
            answer(set_tor(t), || log!("{login} set Tor exit countries [{c}] and {b} bridge(s)"))
        }
        _ => Ok(error(404, "Not found")),
    }
}

// The proxies, pools and tasks. Nothing here logs an address, a name or a password.
fn proxy_change(login: &str, body: &Map<String, Value>) -> Result<Resp, String> {
    let text = |k: &str| body.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    let id = text("id");
    let action = text("action");
    let test = |ids: Vec<String>| { spawn_thread("proxy-tests", 256 * 1024, move || {
        // A run that is under way may not have these yet: wait for it.
        for _ in 0..60 { if test_proxies(Some(ids.clone())) { break; } std::thread::sleep(Duration::from_secs(5)); }
    }); };
    let r: Result<(), Fail> = match action.as_str() {
        "add" => change(|s| Ok(proxies::add(s, &text("text"), &text("kind"), &text("label"))?)).map(test),
        "label" => { let Some(l) = devices::clean_name(&text("label")) else { return Ok(error(400, "Give the proxy a label")) }; change(|s| Ok(proxies::edit(s, &id, |p| p.label = l)?)) }
        "switch" => { let on = truthy(body.get("on")); change(|s| Ok(proxies::edit(s, &id, |p| p.on = on)?)).map(|_| if on { test(vec![id.clone()]) }) }
        "remove" => change(|s| Ok(proxies::remove(s, &id)?)),
        "test" => { if id.is_empty() { spawn_thread("proxy-tests", 256 * 1024, || { test_proxies(None); }); } else { test(vec![id.clone()]); } Ok(()) }
        "apply" => apply_proxies(),
        "pool" => {
            let l: Vec<String> = body.get("proxies").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect();
            change(|s| Ok(proxies::set_pool(s, (!id.is_empty()).then_some(id.as_str()), &text("name"), &l)?)).map(|_| ())
        }
        "remove-pool" => change(|s| Ok(proxies::remove_pool(s, &id)?)),
        // sing-box.json too: a sing-box that restarts must not start a task on the exit it had before.
        "task" => change_config(|s| Ok(proxies::set_task(s, &text("task"), &text("exit"), &text("rotate"), body.get("minutes").and_then(Value::as_u64).unwrap_or(30))?)),
        _ => return Ok(error(400, "Unknown action")),
    };
    answer(r, || {
        if action == "task" {
            let t = config::TASKS.iter().find(|t| t.name == text("task"));
            proxies::settle(|| steer(t, false).is_ok(), || { log!("sing-box did not take a task's new exit; restarting it"); restart_sing_box(); });
        } else if action != "test" && action != "label" { let _ = steer(None, false); }
        log!("{login} changed the proxies: {action}");
    })
}

fn fail_resp(e: Fail) -> Result<Resp, String> {
    match e { Fail::Bad(m) => Ok(error(400, m)), Fail::Internal(m) => Err(m) }
}

fn answer(r: Result<(), Fail>, done: impl FnOnce()) -> Result<Resp, String> {
    match r {
        Ok(()) => { done(); Ok(json_resp(200, json!({ "ok": true }))) }
        Err(e) => fail_resp(e),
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

// The request target sing-box gets: the internal path in place of the public one, query kept.
fn internal_target(target: &[u8], internal: &str) -> Vec<u8> {
    let q = target.iter().position(|&b| b == b'?').map(|i| &target[i..]).unwrap_or(&[]);
    let mut t = internal.as_bytes().to_vec();
    t.extend_from_slice(q);
    t
}

// sing-box echoes the early-data header in its 101 answer. The device must see the value it sent,
// not the one with the internal UUID (some clients check the echo).
fn restore_protocol(head: &[u8], sent: &str, original: &str) -> Vec<u8> {
    let Ok(text) = std::str::from_utf8(head) else { return head.to_vec() };
    let mut out = Vec::with_capacity(head.len());
    for (i, line) in text.split("\r\n").enumerate() {
        if i > 0 { out.extend_from_slice(b"\r\n"); }
        match line.split_once(':') {
            Some((k, v)) if k.trim().eq_ignore_ascii_case("sec-websocket-protocol") && v.trim() == sent => {
                out.extend_from_slice(format!("{k}: {original}").as_bytes());
            }
            _ => out.extend_from_slice(line.as_bytes()),
        }
    }
    out
}

fn tunnel(mut client: TcpStream, req: Req) {
    let a = app();
    let Some(p) = path_of(&req.target) else { return raw_status(&mut client, "400 Bad Request") };
    let st = lock(&a.state).clone();
    if !devices::path_ok(&st, &p, now_ms()) { return raw_status(&mut client, "404 Not Found"); }
    let internal_path = devices::internal_path(&st).as_str().unwrap_or("").to_string();
    if internal_path.is_empty() { return raw_status(&mut client, "404 Not Found"); }
    // Whose tunnel is it? With early data the VLESS request is in the upgrade's headers;
    // otherwise it comes in the first websocket frame (checked by the device -> sing-box pump).
    let selftest = *lock(&a.selftest);
    let device: Arc<OnceLock<String>> = Arc::new(OnceLock::new());
    let early = req.first("sec-websocket-protocol").filter(|v| !v.trim().is_empty());
    let mut swapped: Option<(String, String)> = None;   // (sent to sing-box, sent by the device)
    if let Some(orig) = &early {
        match devices::rewrite_early(orig, &|u| devices::admit(&st, selftest, u)) {
            Ok((new, who)) => { let _ = device.set(who.device); swapped = Some((new, orig.trim().to_string())); }
            Err(()) => return raw_status(&mut client, "404 Not Found"),
        }
    }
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
    let up_bytes = Arc::new(AtomicU64::new(0));
    let down_bytes = Arc::new(AtomicU64::new(0));
    let proven_flag = Arc::new(AtomicBool::new(false));
    let key = a.next_tunnel.fetch_add(1, Ordering::Relaxed);
    let mut registered = false;

    'pipe: {
        let Ok(mut up) = TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], a.ports.vless))) else { break 'pipe };
        let _ = up.set_nodelay(true);
        let _ = client.set_nodelay(true);
        let _ = client.set_write_timeout(Some(STALL));
        let _ = up.set_write_timeout(Some(STALL));
        // Registered before anything reaches sing-box, so a revoke from here on closes it; a
        // device revoked just before is caught by the check after.
        let (Ok(c2), Ok(u2)) = (client.try_clone(), up.try_clone()) else { break 'pipe };
        lock(&a.live).insert(key, Live { device: device.clone(), up: up_bytes.clone(), down: down_bytes.clone(), proven: proven_flag.clone(), client: c2, upstream: u2 });
        registered = true;
        if let Some(d) = device.get() { if !still_admitted(&st, d) { break 'pipe; } }
        let mut head = Vec::with_capacity(1024);
        head.extend_from_slice(req.method.as_bytes());
        head.push(b' ');
        head.extend_from_slice(&internal_target(&req.target, &internal_path));
        head.extend_from_slice(b" HTTP/1.1\r\n");
        let mut replaced = false;
        for (k, v) in &req.headers {
            head.extend_from_slice(k);
            head.extend_from_slice(b": ");
            match &swapped {
                Some((new, _)) if !replaced && k.eq_ignore_ascii_case(b"sec-websocket-protocol") => { head.extend_from_slice(new.as_bytes()); replaced = true; }
                _ => head.extend_from_slice(v),
            }
            head.extend_from_slice(b"\r\n");
        }
        head.extend_from_slice(b"\r\n");
        // Without early data, bytes already read past the headers belong to the first frame.
        let first: Vec<u8> = if swapped.is_some() { head.extend_from_slice(&req.rest); Vec::new() } else { req.rest.clone() };
        if up.write_all(&head).is_err() { break 'pipe; }
        drop(head);
        let (Ok(mut client_r), Ok(mut up_w)) = (client.try_clone(), up.try_clone()) else { break 'pipe };
        let (Ok(client_x), Ok(up_x)) = (client.try_clone(), up.try_clone()) else { break 'pipe };
        // device -> sing-box
        let _ = client_r.set_read_timeout(Some(TICK));
        let last_f = last.clone();
        let up_count = up_bytes.clone();
        let device_f = device.clone();
        let frame_mode = swapped.is_none();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let fed = spawn_thread("tunnel-up", 64 * 1024, move || {
            let mut buf = vec![0u8; 16 * 1024];
            let mut ok = true;
            if frame_mode {
                // Hold the device's bytes until its first frame shows a known UUID.
                let mut pending = first;
                ok = loop {
                    match devices::rewrite_first_frame(&mut pending, &|u| devices::admit(&st, selftest, u)) {
                        devices::Frame::Done(who) => {
                            // Named first, so that a change made from here on closes this tunnel too.
                            let _ = device_f.set(who.device.clone());
                            let known = still_admitted(&st, &who.device);
                            break known && up_w.write_all(&pending).is_ok();
                        }
                        devices::Frame::Bad => break false,
                        devices::Frame::NeedMore if pending.len() > 16_384 => break false,
                        devices::Frame::NeedMore => {}
                    }
                    match client_r.read(&mut buf) {
                        Ok(0) => break false,
                        Ok(n) => { last_f.store(now_ms(), Ordering::Relaxed); up_count.fetch_add(n as u64, Ordering::Relaxed); pending.extend_from_slice(&buf[..n]); }
                        Err(e) if timed_out(&e) => if idle(&last_f) { break false },
                        Err(_) => break false,
                    }
                };
            }
            if ok {
                loop {
                    match client_r.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            last_f.store(now_ms(), Ordering::Relaxed);
                            up_count.fetch_add(n as u64, Ordering::Relaxed);
                            if up_w.write_all(&buf[..n]).is_err() { break }
                        }
                        Err(e) if timed_out(&e) => if idle(&last_f) { break },
                        Err(_) => break,
                    }
                }
            }
            let _ = up_w.shutdown(Shutdown::Both);
            let _ = client_r.shutdown(Shutdown::Both);
            let _ = done_tx.send(());
        });
        if !fed { break 'pipe; }
        // sing-box -> device. Watch what sing-box sends: the 101 answer's headers, then
        // (proof) anything after them. The headers are held until whole, to put back the
        // early-data value the device sent.
        let mut buf = vec![0u8; 16 * 1024];
        let mut seen: Option<Vec<u8>> = Some(Vec::new());
        let mut head: Option<Vec<u8>> = Some(Vec::new());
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
            down_bytes.fetch_add(n as u64, Ordering::Relaxed);
            let wrote = match head.as_mut() {
                None => client.write_all(&buf[..n]),
                Some(h) => {
                    h.extend_from_slice(&buf[..n]);
                    match find(h, b"\r\n\r\n") {
                        Some(end) => {
                            let mut out = match &swapped { Some((sent, orig)) => restore_protocol(&h[..end], sent, orig), None => h[..end].to_vec() };
                            out.extend_from_slice(&h[end..]);
                            head = None;
                            client.write_all(&out)
                        }
                        None if h.len() > 16_384 => { let r = client.write_all(h); head = None; r }
                        None => Ok(()),
                    }
                }
            };
            if wrote.is_err() { break; }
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
                        drop(t);
                        proven_flag.store(true, Ordering::Relaxed);
                        if let Some(d) = device.get() {
                            stat_add(d, |m| { bump(m, "connects", 1); m.insert("lastSeen".into(), Value::from(now_ms())); });
                        }
                    }
                }
            }
        }
        let _ = up_x.shutdown(Shutdown::Both);
        let _ = client_x.shutdown(Shutdown::Both);
        let _ = done_rx.recv_timeout(Duration::from_secs(5));
    }
    let _ = client.shutdown(Shutdown::Both);
    if registered { lock(&a.live).remove(&key); }
    if proven {
        if let Some(d) = device.get() {
            let (u, dn) = (up_bytes.load(Ordering::Relaxed), down_bytes.load(Ordering::Relaxed));
            stat_add(d, |m| { bump(m, "up", u); bump(m, "down", dn); m.insert("lastSeen".into(), Value::from(now_ms())); });
        }
    }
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
    let _ = fs::remove_file(paths.proxy_test());
    let _ = fs::remove_file(join(&paths.data, "sing-box.check.json"));
    if let Ok(dir) = fs::read_dir(&paths.data) {
        for e in dir.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if ["remote-test.json.", "proxy-test.json.", "sing-box.check.json."].iter().any(|p| n.starts_with(p)) && n.ends_with(".tmp") { let _ = fs::remove_file(e.path()); }
        }
    }
}

fn main() {
    let (mut ports, test) = match Ports::load() {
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
    let so_far = blocklist::read_meta(&paths).get("blocked").and_then(Value::as_u64).unwrap_or(0);
    let blocked = match blocklist::Counter::start(so_far, &ports.fixed()) {
        Ok(c) => { ports.blocked = c.port; c.blocked }
        Err(e) => { log!("cannot start the counter for blocked names: {e}. Nothing is blocked until the next start"); Arc::new(AtomicU64::new(so_far)) }
    };
    match proxies::Control::start(Arc::new(task_asks), &ports.fixed()) {
        Ok(c) => { ports.control = c.port; state.insert("controlSecret".into(), c.secret.into()); }
        Err(e) => { log!("cannot start the port where tasks ask for their next proxy: {e}. They stay on one until the next start"); }
    }
    let proxy_health = fs::read(paths.proxy_health()).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()).and_then(|v| v.as_object().cloned()).unwrap_or_default();
    let written = config::save_state(&paths, &state)
        .and_then(|_| config::save_sing_box(&paths, &state, &ports))
        .and_then(|_| sphere_kit::write_atomic(std::path::Path::new(&paths.torrc()), config::torrc(&state, &ports, &paths).as_bytes()));
    if let Err(e) = written { log!("cannot write the settings in {}: {e}; exiting", paths.data); std::process::exit(1); }
    // Left by older versions, and wrong as soon as the exit is switched: an older exe put back
    // must start on the exit in state.json too.
    let _ = fs::remove_file(paths.cache_db());
    let results = match fs::read_to_string(paths.results()).ok().and_then(|t| serde_json::from_str::<Value>(&t).ok()) {
        Some(Value::Object(m)) => m,
        _ => Map::new(),
    };
    let stats = match fs::read_to_string(paths.device_stats()).ok().and_then(|t| serde_json::from_str::<Value>(&t).ok()) {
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
        live: Mutex::new(HashMap::new()), next_tunnel: AtomicU64::new(1), selftest: Mutex::new(None),
        stats: Mutex::new(stats), stats_dirty: AtomicBool::new(false), blocked, blocklist_error: Mutex::new(None), blocklist_files: Mutex::new(()), blocklist_written: Mutex::new(None),
        proxy_health: Mutex::new(proxy_health), proxy_slots: Mutex::new(proxies::Slots::new()), proxy_testing: AtomicBool::new(false),
        started: Instant::now(), pinned, tor_helpers, job,
    });
    let started = spawn_thread("supervise-sing-box", 256 * 1024, move || supervise(0, sb_exe, sb_args, sb_log))
        && spawn_thread("supervise-tor", 256 * 1024, move || supervise(1, tor_exe, tor_args, tor_log))
        && spawn_thread("scheduler", 256 * 1024, scheduler)
        && spawn_thread("blocklist", 256 * 1024, blocklist_keeper)
        && spawn_thread("proxy-steerer", 256 * 1024, proxy_steerer)
        && spawn_thread("proxies", 256 * 1024, proxy_tester)
        && spawn_thread("housekeeping", 128 * 1024, housekeeping);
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

    fn switch_paths(name: &str) -> Paths {
        let d = std::env::temp_dir().join(format!("sphere-vpn-{name}-{}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        Paths { data: d.to_string_lossy().into_owned(), bin: String::new(), root: String::new() }
    }
    fn exit_on_disk(paths: &Paths) -> String {
        let c: Value = serde_json::from_slice(&fs::read(paths.sing_box_json()).unwrap()).unwrap();
        c["outbounds"].as_array().unwrap().iter().find(|o| o["tag"] == "exit").unwrap()["default"].as_str().unwrap().to_string()
    }

    #[test]
    fn a_crash_during_a_switch_never_brings_back_a_less_private_exit() {
        let paths = switch_paths("switch-order");
        for (from, to, during) in [("direct", "tor", "tor"), ("tor", "direct", "tor")] {
            let mut state = Map::new();
            state.insert("exit".into(), from.into());
            config::save_sing_box(&paths, &state, &config::LIVE_PORTS).unwrap();
            let api = |method: &str, p: &str, _: Option<Value>| {
                if method == "PUT" { assert_eq!(exit_on_disk(&paths), during, "{from} -> {to}"); }
                Ok(Some(match p { "/proxies/exit" => json!({ "now": from }), "/proxies/udp-exit" => json!({ "now": config::udp_exit(from) }), _ => json!({ "connections": [] }) }))
            };
            let (st, closed) = switch_exit(&api, &paths, &config::LIVE_PORTS, &state, to).unwrap();
            assert_eq!((st["exit"].as_str(), exit_on_disk(&paths).as_str(), closed), (Some(to), to, true));
        }
        let _ = fs::remove_dir_all(&paths.data);
    }

    #[test]
    fn a_failed_switch_puts_everything_back() {
        let paths = switch_paths("switch-undo");
        let mut state = Map::new();
        state.insert("exit".into(), "warp".into());
        config::save_sing_box(&paths, &state, &config::LIVE_PORTS).unwrap();
        let puts = Mutex::new(Vec::new());
        let api = |method: &str, p: &str, body: Option<Value>| {
            if method == "GET" { return Ok(Some(json!({ "now": "warp" }))); }
            let to = body.unwrap()["name"].as_str().unwrap().to_string();
            lock(&puts).push(format!("{p} {to}"));
            if p == "/proxies/exit" && to == "tor" { Err("no".into()) } else { Ok(None) }
        };
        assert!(switch_exit(&api, &paths, &config::LIVE_PORTS, &state, "tor").is_err());
        assert_eq!(*lock(&puts), ["/proxies/udp-exit tor", "/proxies/exit tor", "/proxies/exit warp", "/proxies/udp-exit warp"]);
        assert_eq!(exit_on_disk(&paths), "warp");
        let _ = fs::remove_dir_all(&paths.data);
    }

    #[test]
    fn connections_that_cannot_be_closed_are_reported() {
        let one = json!({ "connections": [{ "id": "a1", "chains": ["warp", "exit"] }] });
        assert!(!close_less_private(&|_, _, _| Err("down".into()), "tor"));
        assert!(!close_less_private(&|m, _, _| if m == "GET" { Ok(Some(one.clone())) } else { Err("no".into()) }, "tor"));
        assert!(close_less_private(&|_, _, _| Ok(Some(one.clone())), "tor"));
        assert!(close_less_private(&|m, _, _| if m == "GET" { Ok(Some(one.clone())) } else { Err("no".into()) }, "warp"));
    }

    #[test]
    fn sing_box_gets_the_internal_path_and_the_device_its_own_echo() {
        assert_eq!(internal_target(b"/t/public?ed=2048", "/t/internal"), b"/t/internal?ed=2048".to_vec());
        assert_eq!(internal_target(b"/t/public", "/t/internal"), b"/t/internal".to_vec());
        let head = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nSec-WebSocket-Protocol: NEW\r\nX: NEW";
        let out = restore_protocol(head, "NEW", "ORIG");
        assert_eq!(out, b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nSec-WebSocket-Protocol: ORIG\r\nX: NEW".to_vec());
        assert_eq!(restore_protocol(b"HTTP/1.1 101 x\r\nsec-websocket-protocol: other", "NEW", "ORIG"), b"HTTP/1.1 101 x\r\nsec-websocket-protocol: other".to_vec());
    }

    #[test]
    fn health_says_why_it_is_not_ok() {
        assert_eq!(health_reason(true, true, 100, false), Value::Null);
        assert_eq!(health_reason(false, true, 100, true), "sing-box is not running");
        assert_eq!(health_reason(true, true, 40, false), "Tor is still starting (40%)");
        assert!(health_reason(true, true, 100, true).as_str().unwrap().contains("WARP"));
    }

    #[test]
    fn the_job_struct_has_the_windows_size() {
        assert_eq!(std::mem::size_of::<ExtendedLimit>(), if cfg!(target_pointer_width = "64") { 144 } else { 112 });
    }
}
