// Small helpers: time formatting (the same strings JavaScript's Date prints), the log file,
// random values and file writes.
use std::fs;
use std::io::Write;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::Value;

pub fn unix_ms(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO).as_millis() as u64
}

pub fn now_secs_f64() -> f64 {
    unix_ms(SystemTime::now()) as f64 / 1000.0
}

// (year, month, day, hour, minute, second, millisecond, weekday 0=Sunday), UTC.
fn civil(ms: u64) -> (i64, u32, u32, u32, u32, u32, u32, u32) {
    let secs = (ms / 1000) as i64;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400) as u32;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    let wd = (days + 4).rem_euclid(7) as u32;
    (y, m, d, rem / 3600, rem % 3600 / 60, rem % 60, (ms % 1000) as u32, wd)
}

// new Date(t).toISOString()
pub fn iso(t: SystemTime) -> String {
    let (y, mo, d, h, mi, s, ms, _) = civil(unix_ms(t));
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}.{ms:03}Z")
}

pub fn now_iso() -> String {
    iso(SystemTime::now())
}

// The Date header: "Tue, 08 Dec 2026 02:26:26 GMT"
pub fn http_date() -> String {
    const WD: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MON: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let (y, mo, d, h, mi, s, _, wd) = civil(unix_ms(SystemTime::now()));
    format!("{}, {d:02} {} {y:04} {h:02}:{mi:02}:{s:02} GMT", WD[wd as usize], MON[(mo - 1) as usize])
}

// ------------------------------------------------------------------ log ----
// server.log is written here (no console, no wrapper redirect), so it can be capped:
// past LOG_CAP it becomes server.log.1 and a new file starts. Under systemd (JOURNAL_STREAM is
// set) or with SPHERE_VPN_LOG=stderr the lines go to stderr instead, and so to the journal.
struct Logger {
    path: String,
    cap: u64,
    stderr: bool,
}
static LOGGER: OnceLock<Mutex<Logger>> = OnceLock::new();

pub fn log_cap() -> u64 {
    std::env::var("SPHERE_VPN_LOG_CAP").ok().and_then(|v| v.parse().ok()).unwrap_or(1 << 20)
}

pub fn log_to_stderr() -> bool {
    match std::env::var("SPHERE_VPN_LOG").ok().as_deref() {
        Some("stderr") => true,
        Some("file") => false,
        _ => !cfg!(windows) && std::env::var_os("JOURNAL_STREAM").is_some(),
    }
}

pub fn init_log(path: String) {
    let _ = LOGGER.set(Mutex::new(Logger { path, cap: log_cap(), stderr: log_to_stderr() }));
}

pub fn log(msg: &str) {
    let line = format!("{} {}\n", now_iso(), msg);
    let Some(l) = LOGGER.get() else { return };
    let l = l.lock().unwrap_or_else(|e| e.into_inner());
    if l.stderr {
        let _ = std::io::stderr().write_all(line.as_bytes());
        return;
    }
    if fs::metadata(&l.path).map(|m| m.len() > l.cap).unwrap_or(false) {
        let old = format!("{}.1", l.path);
        let _ = fs::remove_file(&old);
        let _ = fs::rename(&l.path, &old);
    }
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(&l.path) {
        let _ = f.write_all(line.as_bytes());
    }
}

#[macro_export]
macro_rules! log {
    ($($a:tt)*) => { $crate::util::log(&format!($($a)*)) };
}

// A log another program holds open (sing-box.log, tor.log) can't be renamed while it runs.
// Both open it shared and append, so past the cap it is copied to <name>.1 and emptied in
// place. `running` false: nobody holds it, so a plain rename does.
pub fn cap_foreign_log(path: &str, cap: u64, running: bool) {
    let Ok(m) = fs::metadata(path) else { return };
    if m.len() <= cap {
        return;
    }
    let old = format!("{path}.1");
    if !running {
        let _ = fs::remove_file(&old);
        if fs::rename(path, &old).is_ok() {
            return;
        }
    }
    if fs::copy(path, &old).is_ok() {
        if let Ok(f) = fs::OpenOptions::new().write(true).open(path) {
            let _ = f.set_len(0);
        }
    }
}

// --------------------------------------------------------------- random ----
pub fn rand_bytes(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    SystemRandom::new().fill(&mut b).expect("system RNG failed");
    b
}

pub fn b64url(b: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

// crypto.randomUUID()
pub fn uuid_v4() -> String {
    let mut b = rand_bytes(16);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}


// JSON.stringify(v, null, 2)
pub fn pretty(v: &Value) -> String {
    serde_json::to_string_pretty(v).unwrap_or_default()
}

// A number the way JSON.stringify prints it: 40 and not 40.0.
pub fn js_num(x: f64) -> Value {
    if x.is_finite() && x.fract() == 0.0 && x.abs() < 9e15 {
        Value::from(x as i64)
    } else if x.is_finite() {
        Value::from(x)
    } else {
        Value::Null
    }
}

// JavaScript truthiness of a JSON value.
pub fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().map(|x| x != 0.0 && !x.is_nan()).unwrap_or(true),
        Some(Value::String(s)) => !s.is_empty(),
        Some(_) => true,
    }
}

/// Starts a named thread. The build aborts on panic, so a failed thread start (out of memory or
/// handles) must come back as `false`, never as `std::thread::spawn`'s panic.
pub fn spawn_thread<F: FnOnce() + Send + 'static>(name: &str, stack: usize, f: F) -> bool {
    std::thread::Builder::new().name(name.to_string()).stack_size(stack).spawn(f).is_ok()
}
