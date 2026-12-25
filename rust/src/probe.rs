// Quality checks for each exit, run through that exit's own loopback SOCKS port with
// Windows' curl.exe:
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
fn identity(port: u16, timeout: u64) -> Result<Vec<(&'static str, String)>, String> { identity_at(port, timeout, TRACE) }

fn identity_at(port: u16, timeout: u64, url: &str) -> Result<Vec<(&'static str, String)>, String> {
    let via = format!("127.0.0.1:{port}");
    let r = curl(&["--socks5-hostname", &via, url], timeout);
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

/// The page a proxy is tested with. An address, not a name, because the tasks' connections reach a proxy
/// that way too.
pub const PROXY_TRACE: &str = "https://1.1.1.1/cdn-cgi/trace";

/// curl's error in the owner's words. It speaks SOCKS to the throwaway sing-box, so its own text names
/// SOCKS5 for an HTTP proxy too and says nothing about the proxy.
fn proxy_fault(e: String) -> String {
    if e.contains("(97)") { return "no connection: it is down, or the address or login is wrong".into(); }
    if e.contains("(28)") { return "no answer in time".into(); }
    e
}

/// Tests proxies through one throwaway sing-box, whether or not the running one has them yet: each gets a
/// loopback port, and is dialled through `warp_port` as in real use. (id, result) for each, or why
/// nothing can be said about them, when the fault is not theirs.
pub fn test_proxies(list: &[crate::proxies::Proxy], warp_port: u16, url: &'static str, paths: &Paths, spawn: &dyn Fn(&[String]) -> Result<Child, String>) -> Result<Vec<(String, Value)>, String> {
    if list.is_empty() { return Ok(Vec::new()); }
    // All held at once, so no two are the same.
    let held: Vec<_> = list.iter().filter_map(|_| crate::blocklist::free_port(&[]).ok()).collect();
    let ports: Vec<u16> = held.iter().map(|h| h.2).collect();
    if ports.len() != list.len() { return Err("no free port".into()); }
    let mut outbounds = vec![json!({ "type": "block", "tag": "refused" }), json!({ "type": "socks", "tag": "warp", "server": "127.0.0.1", "server_port": warp_port, "version": "5" })];
    outbounds.extend(list.iter().map(|p| p.outbound("warp")));
    let cfg = json!({
        "log": { "level": "panic" },
        "inbounds": list.iter().zip(&ports).map(|(p, port)| json!({ "type": "socks", "tag": format!("in-{}", p.id), "listen": "127.0.0.1", "listen_port": port })).collect::<Vec<_>>(),
        "outbounds": outbounds,
        "route": { "rules": list.iter().map(|p| json!({ "inbound": [format!("in-{}", p.id)], "outbound": p.tag() })).collect::<Vec<_>>(), "final": "refused" },
    });
    // It holds the proxies' passwords: removed in every case, and at the next start if the panel dies here.
    let file = paths.proxy_test();
    if let Err(e) = write_atomic(std::path::Path::new(&file), cfg.to_string().as_bytes()) { return Err(e.to_string()); }
    drop(held);
    let mut child = match spawn(&["run".to_string(), "-c".to_string(), file.clone()]) {
        Ok(c) => c,
        Err(e) => { let _ = std::fs::remove_file(&file); return Err(e); }
    };
    let until = Instant::now() + Duration::from_secs(60);   // it has taken half a minute on a busy PC
    while Instant::now() < until && !listening(ports[ports.len() - 1]) { std::thread::sleep(Duration::from_millis(250)); }
    let up = listening(ports[ports.len() - 1]);
    let mut out: Vec<(String, Value)> = Vec::new();
    for some in list.iter().zip(&ports).filter(|_| up).collect::<Vec<_>>().chunks(8) {
        let (tx, rx) = std::sync::mpsc::channel();
        for (p, port) in some {
            let (tx, id, port) = (tx.clone(), p.id.clone(), **port);
            spawn_thread("proxy-test", 128 * 1024, move || {
                let mut t0 = Instant::now();
                let mut r = identity_at(port, 15, url);
                if r.is_err() { (t0, r) = (Instant::now(), identity_at(port, 15, url)); }
                let r = match r {
                    Ok(x) => {
                        let mut r = json!({ "ok": true, "ms": t0.elapsed().as_millis() as u64 });
                        for (k, v) in x { if k == "ip" || k == "country" { r[k] = v.into(); } }
                        r
                    }
                    Err(e) => json!({ "ok": false, "error": proxy_fault(e) }),
                };
                let _ = tx.send((id, r));
            });
        }
        drop(tx);
        out.extend(rx.iter());
    }
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_file(&file);
    if !up { return Err("sing-box did not start".into()); }
    // All of them fail while the way to them is down.
    if out.iter().any(|(_, r)| r["ok"] != true) { identity_at(warp_port, 15, url).map_err(|e| format!("WARP does not answer: {e}"))?; }
    Ok(out)
}

/// `spawn` starts the pinned sing-box with these arguments (checked against bin.sha256 and
/// put in the panel's job, so it can't outlive the panel).
pub fn test_remote(uuid: &str, ws_path: &str, paths: &Paths, spawn: &dyn Fn(&[String]) -> Result<Child, String>) -> Value {
    let started = now_iso();
    let fail = |e: String| json!({ "exit": "remote", "ok": false, "started": started, "error": e });
    let port = match free_port() { Ok(p) => p, Err(e) => return fail(e.to_string()) };
    let cfg_path = paths.remote_test();
    let cfg = json!({
        "log": { "level": "error" },
        "inbounds": [{ "type": "socks", "listen": "127.0.0.1", "listen_port": port }],
        "outbounds": [{ "type": "vless", "server": HOST, "server_port": 443, "uuid": uuid,
            "tls": { "enabled": true, "server_name": HOST, "alpn": ["http/1.1"], "utls": { "enabled": true, "fingerprint": "chrome" } },
            "transport": { "type": "ws", "path": ws_path, "headers": { "Host": HOST }, "max_early_data": 2048, "early_data_header_name": "Sec-WebSocket-Protocol" } }],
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

#[cfg(test)]
mod tests {
    #[test]
    fn a_failing_proxy_is_told_in_plain_words() {
        assert!(super::proxy_fault("curl: (97) cannot complete SOCKS5 connection to 1.1.1.1. (1)".into()).starts_with("no connection"));
        assert_eq!(super::proxy_fault("curl: (28) Operation timed out".into()), "no answer in time");
        assert_eq!(super::proxy_fault("curl: (60) certificate".into()), "curl: (60) certificate");
    }
}
