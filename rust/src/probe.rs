// Quality checks for each exit, run through that exit's own loopback SOCKS port with
// Windows' curl.exe (a port of src/probe.js):
//   identity   https://www.cloudflare.com/cdn-cgi/trace  -> exit IP, country, warp=on/off
//   tor        https://check.torproject.org/api/ip       -> IsTor (Tor exit only)
//   latency    median total time of three small HTTPS requests
//   speed      a timed download from speed.cloudflare.com (5 MB, 1 MB through Tor)
// The remote check goes the whole way a phone does: a throwaway sing-box client dials
// vpn.spherein.space:443 (Cloudflare, the tunnel, the gateway, this server) with the
// Default-exit profile and asks for the trace page through it.
use std::io::Read;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::windows::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};

use crate::config::{Paths, Ports, HOST};
use crate::sphere_kit::write_atomic;
use crate::util::{js_num, now_iso, spawn_thread};

pub const NO_WINDOW: u32 = 0x0800_0000;
const TRACE: &str = "https://www.cloudflare.com/cdn-cgi/trace";

pub struct Ran {
    pub ok: bool,
    pub out: String,
    pub err: String,
}

// Runs a program hidden, with a hard time limit; stdout and stderr are collected.
pub fn run(exe: &str, args: &[String], limit: Duration) -> Ran {
    let mut cmd = Command::new(exe);
    cmd.args(args);
    run_cmd(cmd, limit)
}

pub fn run_cmd(mut cmd: Command, limit: Duration) -> Ran {
    let child = cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).creation_flags(NO_WINDOW).spawn();
    let mut child = match child {
        Ok(c) => c,
        Err(e) => return Ran { ok: false, out: String::new(), err: e.to_string() },
    };
    let fail = |child: &mut std::process::Child, e: &str| {
        let _ = child.kill();
        let _ = child.wait();
        Ran { ok: false, out: String::new(), err: e.to_string() }
    };
    let (Some(so), Some(se)) = (child.stdout.take(), child.stderr.take()) else { return fail(&mut child, "no output pipes") };
    let (tx1, rx1) = std::sync::mpsc::channel();
    let (tx2, rx2) = std::sync::mpsc::channel();
    let drain = |mut r: Box<dyn Read + Send>, tx: std::sync::mpsc::Sender<Vec<u8>>| move || {
        let mut b = Vec::new();
        let _ = (&mut r).take(1 << 20).read_to_end(&mut b);
        let _ = tx.send(b);
    };
    if !spawn_thread("probe-out", 64 * 1024, drain(Box::new(so), tx1)) || !spawn_thread("probe-err", 64 * 1024, drain(Box::new(se), tx2)) {
        return fail(&mut child, "could not start a reader thread");
    }
    let until = Instant::now() + limit;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) if Instant::now() >= until => { let _ = child.kill(); let _ = child.wait(); break None; }
            Ok(None) => std::thread::sleep(Duration::from_millis(40)),
            Err(_) => break None,
        }
    };
    let out = String::from_utf8_lossy(&rx1.recv().unwrap_or_default()).into_owned();
    let stderr = String::from_utf8_lossy(&rx2.recv().unwrap_or_default()).into_owned();
    let ok = status.map(|s| s.success()).unwrap_or(false);
    let err = if ok { String::new() } else {
        let last = stderr.trim().split('\n').last().unwrap_or("").to_string();
        let msg = if last.is_empty() { match status { Some(s) => format!("Command failed ({s})"), None => "Command timed out".to_string() } } else { last };
        msg.chars().take(160).collect()
    };
    Ran { ok, out, err }
}

fn curl_exe() -> String {
    format!("{}\\System32\\curl.exe", std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into()))
}

pub fn curl(args: &[&str], timeout_sec: u64) -> Ran {
    let mut a: Vec<String> = vec!["-sS".into(), "--max-time".into(), timeout_sec.to_string()];
    a.extend(args.iter().map(|s| s.to_string()));
    run(&curl_exe(), &a, Duration::from_secs(timeout_sec + 5))
}

// { ip, country, colo, warp } or Err(message)
fn identity(port: u16, timeout: u64) -> Result<Vec<(&'static str, String)>, String> {
    let via = format!("127.0.0.1:{port}");
    let r = curl(&["--socks5-hostname", &via, TRACE], timeout);
    if !r.ok {
        return Err(r.err);
    }
    let mut t: Vec<(String, String)> = Vec::new();
    for l in r.out.split('\n') {
        let p: Vec<&str> = l.split('=').collect();
        if p.len() == 2 {
            t.retain(|(k, _)| k != p[0]);
            t.push((p[0].to_string(), p[1].to_string()));
        }
    }
    let get = |k: &str| t.iter().find(|(a, _)| a == k).map(|(_, v)| v.clone());
    match get("ip").filter(|ip| !ip.is_empty()) {
        None => Err("no trace answer".into()),
        Some(ip) => {
            let mut o = vec![("ip", ip)];
            for (name, key) in [("country", "loc"), ("colo", "colo"), ("warp", "warp")] {
                if let Some(v) = get(key) { o.push((name, v)); }
            }
            Ok(o)
        }
    }
}

pub fn test_exit(exit: &str, ports: &Ports) -> Value {
    let port = match exit { "warp" => ports.warp, "tor" => ports.tor, _ => ports.direct };
    let slow = exit == "tor";
    let started = now_iso();
    let id = match identity(port, if slow { 45 } else { 20 }) {
        Ok(id) => id,
        Err(e) => return json!({ "exit": exit, "ok": false, "started": started, "error": e }),
    };
    let mut result = Map::new();
    result.insert("exit".into(), Value::from(exit));
    result.insert("ok".into(), Value::Bool(true));
    result.insert("started".into(), Value::from(started));
    let mut warp_on = false;
    for (k, v) in &id {
        if *k == "warp" { warp_on = v == "on"; }
        result.insert((*k).into(), Value::from(v.clone()));
    }
    let via = format!("127.0.0.1:{port}");
    let mut is_tor = false;
    if exit == "tor" {
        let r = curl(&["--socks5-hostname", &via, "https://check.torproject.org/api/ip"], 45);
        is_tor = serde_json::from_str::<Value>(&r.out).ok().and_then(|v| v.get("IsTor").and_then(Value::as_bool)).unwrap_or(false);
        result.insert("isTor".into(), Value::Bool(is_tor));
    }
    let mut times: Vec<f64> = Vec::new();
    for _ in 0..3 {
        let r = curl(&["--socks5-hostname", &via, "-o", "NUL", "-w", "%{time_total}", TRACE], if slow { 30 } else { 15 });
        if r.ok {
            if let Ok(t) = r.out.trim().parse::<f64>() { times.push(t * 1000.0); }
        }
    }
    times.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let latency = if times.is_empty() { None } else { Some((times[times.len() / 2] + 0.5).floor()) };
    result.insert("latencyMs".into(), latency.map(js_num).unwrap_or(Value::Null));
    // Small payloads: this runs every 30 minutes on every exit (about 0.5 GB a day in all,
    // down from 2.6 GB with 25 MB / 5 MB). Enough to tell good from poor on a home line.
    let bytes = if slow { 1_000_000 } else { 5_000_000 };
    let url = format!("https://speed.cloudflare.com/__down?bytes={bytes}");
    let d = curl(&["--socks5-hostname", &via, "-o", "NUL", "-w", "%{speed_download} %{size_download}", &url], if slow { 40 } else { 25 });
    let nums: Vec<f64> = d.out.trim().split(' ').map(|x| if x.is_empty() { 0.0 } else { x.parse::<f64>().unwrap_or(f64::NAN) }).collect();
    let bps = nums.first().copied().unwrap_or(f64::NAN);
    let size = nums.get(1).copied().unwrap_or(f64::NAN);
    // A download cut off by --max-time still tells us the speed it reached.
    let mbps = if size > 200_000.0 { Some(((bps * 8.0 / 1e6) * 10.0 + 0.5).floor() / 10.0) } else { None };
    result.insert("mbps".into(), mbps.map(js_num).unwrap_or(Value::Null));
    if !d.ok && mbps.is_none() {
        result.insert("speedError".into(), Value::from(d.err));
    }
    // Mbps / ms that count as good for each kind of exit (Tor is slow by design).
    let (good_mbps, good_ms) = if slow { (1.5, 3000.0) } else { (20.0, 800.0) };
    let grade = if (exit == "warp" && !warp_on) || (exit == "tor" && !is_tor) { "degraded" }
        else if mbps.map(|m| m >= good_mbps).unwrap_or(false) && latency.map(|l| l <= good_ms).unwrap_or(false) { "good" }
        else if mbps.is_some() { "fair" }
        else { "degraded" };
    result.insert("grade".into(), Value::from(grade));
    Value::Object(result)
}

fn free_port() -> std::io::Result<u16> {
    Ok(TcpListener::bind("127.0.0.1:0")?.local_addr()?.port())
}

fn listening(port: u16) -> bool {
    TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], port)), Duration::from_secs(2)).is_ok()
}

/// `spawn` starts the pinned sing-box with these arguments (checked against bin.sha256 and
/// put in the panel's job, so it can't outlive the panel).
pub fn test_remote(state: &Map<String, Value>, paths: &Paths, spawn: &dyn Fn(&[String]) -> Result<Child, String>) -> Value {
    let started = now_iso();
    let fail = |e: String| json!({ "exit": "remote", "ok": false, "started": started, "error": e });
    let port = match free_port() { Ok(p) => p, Err(e) => return fail(e.to_string()) };
    let cfg_path = paths.remote_test();
    let cfg = json!({
        "log": { "level": "error" },
        "inbounds": [{ "type": "socks", "listen": "127.0.0.1", "listen_port": port }],
        "outbounds": [{ "type": "vless", "server": HOST, "server_port": 443, "uuid": state.get("users").and_then(|u| u.get("auto")).cloned().unwrap_or(Value::Null),
            "tls": { "enabled": true, "server_name": HOST, "alpn": ["http/1.1"], "utls": { "enabled": true, "fingerprint": "chrome" } },
            "transport": { "type": "ws", "path": state.get("wsPath").cloned().unwrap_or(Value::Null), "headers": { "Host": HOST }, "max_early_data": 2048, "early_data_header_name": "Sec-WebSocket-Protocol" } }],
    });
    // It holds a UUID and the secret path: written whole, and removed again in every case
    // (and at the next start, if the panel died in between).
    if let Err(e) = write_atomic(std::path::Path::new(&cfg_path), serde_json::to_string(&cfg).unwrap_or_default().as_bytes()) {
        return fail(e.to_string());
    }
    let mut child = match spawn(&["run".to_string(), "-c".to_string(), cfg_path.clone()]) {
        Ok(c) => c,
        Err(e) => { let _ = std::fs::remove_file(&cfg_path); return fail(e); }
    };
    // Wait until the throwaway client listens (a fixed 1.5 s was sometimes too short).
    let until = Instant::now() + Duration::from_secs(10);
    while Instant::now() < until && !listening(port) {
        std::thread::sleep(Duration::from_millis(250));
    }
    let t0 = Instant::now();
    let id = identity(port, 25);
    let ms = t0.elapsed().as_millis() as f64;
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_file(&cfg_path);
    match id {
        Err(e) => fail(e),
        Ok(id) => {
            let mut r = Map::new();
            r.insert("exit".into(), Value::from("remote"));
            r.insert("ok".into(), Value::Bool(true));
            r.insert("started".into(), Value::from(started.clone()));
            for (k, v) in id { r.insert(k.into(), Value::from(v)); }
            r.insert("latencyMs".into(), js_num(ms));
            r.insert("grade".into(), Value::from("good"));
            Value::Object(r)
        }
    }
}
