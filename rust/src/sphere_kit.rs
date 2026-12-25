// Generated from auth-spherein-space/clients/rust/sphere_kit.rs. Do not edit in place: change the canonical file and run npm run clients:sync there.
//! sphere-kit: the shared storage and wire helpers every spherein.space Rust app uses (see docs/conventions.md).
//! One canonical copy per language (sphere-kit.mjs, sphere_kit.py, rust/sphere_kit.rs), vendored by clients:sync.
//! Needs only `serde` + `serde_json`, which every consumer already has.
//!
//!   write_atomic(path, bytes)      unique temp file + fsync + rename, retried while Windows holds the target
//!   write_json(path, value)        compact JSON through write_atomic (write_json_pretty for files people edit)
//!   read_json(path)                Option<T>: None when missing or unreadable (a corrupt file is copied aside first)
//!   read_json_state(path)          JsonState: Ok(v), Missing, Corrupt(copy) or Unreadable(error); a corrupt file
//!                                  is left in place and copied once to <file>.bad-<mtime ms> before the app
//!                                  writes a fresh one over it
//!   health(ok, extra)              the /healthz body: {"ok": .., ...extra}
//!   error_body(code, message)      {"error": {"code", "message"}}
//!   request_line(method, route, status, ms, traceparent)
//!                                  one request as a log line: "request GET /api/leads/{id} 500 12ms trace_id=<32 hex>".
//!                                  route is the route's template, never the address asked for: a query is cut off and
//!                                  segments that look like values become :x, but a plain word (/u/jane) would stay
//!   now_ms()                       storage timestamps are integer ms
//!   build_info()                   which build runs, for /healthz "build": {commit, dirty, built_at, source}. From env
//!                                  SPHERE_BUILD at run time (JSON, set in images; source "env"), else the same JSON
//!                                  baked in at compile time by sphere_build.rs in build.rs (source "compiled"), else
//!                                  all null (source "none"). Computed once.
#![allow(dead_code)]

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        if !dir.as_os_str().is_empty() {
            std::fs::create_dir_all(dir)?;
        }
    }
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0);
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let tmp = path.with_file_name(format!("{name}.{}.{nonce:08x}.tmp", std::process::id()));
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    let mut i = 0u64;
    loop {
        match std::fs::rename(&tmp, path) {
            Ok(()) => return Ok(()),
            // A reader (antivirus, backup, another process) can hold the target for a moment on Windows.
            Err(e) if rename_busy(&e) && i < 20 => {
                i += 1;
                std::thread::sleep(Duration::from_millis(25 * i));
            }
            Err(e) => {
                let _ = std::fs::remove_file(&tmp);
                return Err(e);
            }
        }
    }
}

/// A rename that may work in a moment: Windows answers ERROR_ACCESS_DENIED (5) or ERROR_SHARING_VIOLATION (32)
/// while another process (antivirus, backup, a reader) holds the target.
pub fn rename_busy(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::PermissionDenied || matches!(e.raw_os_error(), Some(5) | Some(32))
}

pub fn write_json<T: serde::Serialize + ?Sized>(path: &Path, value: &T) -> std::io::Result<()> {
    let data = serde_json::to_vec(value).map_err(std::io::Error::other)?;
    write_atomic(path, &data)
}

pub fn write_json_pretty<T: serde::Serialize + ?Sized>(path: &Path, value: &T) -> std::io::Result<()> {
    let mut data = serde_json::to_vec_pretty(value).map_err(std::io::Error::other)?;
    data.push(b'\n');
    write_atomic(path, &data)
}

pub enum JsonState<T> {
    Ok(T),
    Missing,
    /// Not valid JSON. The copy kept beside it (None if it could not be made).
    Corrupt(Option<PathBuf>),
    Unreadable(std::io::Error),
}

pub fn read_json_state<T: serde::de::DeserializeOwned>(path: &Path) -> JsonState<T> {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return JsonState::Missing,
        Err(e) => return JsonState::Unreadable(e),
    };
    match serde_json::from_slice(&bytes) {
        Ok(v) => JsonState::Ok(v),
        Err(_) => JsonState::Corrupt(keep_bad_copy(path, &bytes)),
    }
}

/// Copies a corrupt file to <file>.bad-<mtime ms>, once per version (the same mtime is not copied again).
fn keep_bad_copy(path: &Path, bytes: &[u8]) -> Option<PathBuf> {
    let mtime = std::fs::metadata(path).ok()?.modified().ok()?;
    let ms = mtime.duration_since(UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0);
    let mut name = path.file_name()?.to_os_string();
    name.push(format!(".bad-{ms}"));
    let copy = path.with_file_name(name);
    if !copy.exists() {
        std::fs::write(&copy, bytes).ok()?;
        eprintln!("sphere-kit: {} is not valid JSON; kept a copy as {}", path.display(), copy.display());
    }
    Some(copy)
}

pub fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Option<T> {
    match read_json_state(path) {
        JsonState::Ok(v) => Some(v),
        _ => None,
    }
}

pub fn health(ok: bool, extra: serde_json::Value) -> serde_json::Value {
    let mut body = serde_json::json!({ "ok": ok });
    if let (Some(map), serde_json::Value::Object(more)) = (body.as_object_mut(), extra) {
        map.extend(more);
    }
    body
}

pub fn error_body(code: &str, message: &str) -> serde_json::Value {
    serde_json::json!({ "error": { "code": code, "message": message } })
}

// The same cleaning as route_of/trace_of in sphere_errors.rs (each file is vendored on its own); clients/kit-vectors.json.
fn fixed_segment(s: &str) -> bool {
    let name = |s: &str| (1..=24).contains(&s.len()) && s.chars().all(|c| c.is_ascii_alphabetic() || c == '_');
    if let Some(n) = s.strip_prefix(':') {
        return name(n);
    }
    if let Some(n) = s.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
        return name(n.strip_prefix('*').unwrap_or(n));
    }
    let plain = s.chars().all(|c| c.is_ascii_lowercase() || "._-".contains(c));
    s.is_empty() || s == "*" || (s.len() <= 24 && plain && s.starts_with(|c: char| c.is_ascii_lowercase()))
}

pub fn request_line(method: &str, route: &str, status: u16, ms: u64, traceparent: &str) -> String {
    let path = route.split(['?', '#']).next().unwrap_or("");
    let segments: Vec<&str> = path.split('/').take(9).map(|s| if fixed_segment(s) { s } else { ":x" }).collect();
    let path: String = segments.join("/").chars().take(160).collect();
    let good = (3..=7).contains(&method.len()) && method.chars().all(|c| c.is_ascii_uppercase());
    let status = if (100..=599).contains(&status) { status.to_string() } else { "-".into() };
    let p: Vec<&str> = traceparent.split('-').collect();
    let hex = |i: usize, n: usize| p[i].len() == n && p[i].chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'));
    let traced = p.len() == 4 && hex(0, 2) && hex(1, 32) && hex(2, 16) && hex(3, 2) && p[1].contains(|c| c != '0');
    let trace = if traced { format!(" trace_id={}", p[1]) } else { String::new() };
    format!("request {} {} {status} {ms}ms{trace}", if good { method } else { "-" }, if path.is_empty() { "-" } else { &path })
}

pub fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// {"commit","dirty","built_at"} JSON from SPHERE_BUILD, normalised to the wire shape; None when it is not an object.
pub fn parse_build(text: &str, source: &str) -> Option<serde_json::Value> {
    let v: serde_json::Value = serde_json::from_str(text).ok()?;
    let v = v.as_object()?;
    let commit = v
        .get("commit")
        .and_then(|c| c.as_str())
        .map(|c| c.to_ascii_lowercase())
        .filter(|c| (c.len() == 40 || c.len() == 64) && c.bytes().all(|b| b.is_ascii_hexdigit()));
    let dirty = v.get("dirty").and_then(|d| d.as_bool());
    let built_at = v.get("built_at").and_then(|t| t.as_str()).filter(|t| !t.is_empty());
    Some(serde_json::json!({ "commit": commit, "dirty": dirty, "built_at": built_at, "source": source }))
}

pub fn build_info() -> serde_json::Value {
    static INFO: std::sync::OnceLock<serde_json::Value> = std::sync::OnceLock::new();
    INFO.get_or_init(|| {
        std::env::var("SPHERE_BUILD")
            .ok()
            .filter(|t| !t.is_empty())
            .and_then(|t| parse_build(&t, "env"))
            .or_else(|| option_env!("SPHERE_BUILD").and_then(|t| parse_build(t, "compiled")))
            .unwrap_or_else(|| {
                serde_json::json!({ "commit": null, "dirty": null, "built_at": null, "source": "none" })
            })
    })
    .clone()
}

#[cfg(test)]
mod kit_tests {
    use super::*;

    #[test]
    fn atomic_json_round_trip() {
        let dir = std::env::temp_dir().join(format!("sphere-kit-{}", now_ms()));
        let file = dir.join("x.json");
        write_json(&file, &serde_json::json!({"a": 1})).unwrap();
        write_json(&file, &serde_json::json!({"a": 2})).unwrap();
        let v: serde_json::Value = read_json(&file).unwrap();
        assert_eq!(v["a"], 2);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1, "no temp files left");
        assert_eq!(health(true, serde_json::json!({"n": 3}))["n"], 3);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn sharing_violation_is_retried() {
        // Windows: ERROR_ACCESS_DENIED (5) and ERROR_SHARING_VIOLATION (32) mean someone holds the file for a moment.
        assert!(rename_busy(&std::io::Error::from_raw_os_error(5)));
        assert!(rename_busy(&std::io::Error::from_raw_os_error(32)));
        assert!(rename_busy(&std::io::Error::from(std::io::ErrorKind::PermissionDenied)));
        assert!(!rename_busy(&std::io::Error::from(std::io::ErrorKind::NotFound)));
        assert!(!rename_busy(&std::io::Error::from_raw_os_error(112))); // disk full: no point waiting
    }

    #[test]
    fn corrupt_json_is_told_apart_and_copied() {
        let dir = std::env::temp_dir().join(format!("sphere-kit-bad-{}-{}", std::process::id(), now_ms()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("s.json");
        assert!(matches!(read_json_state::<serde_json::Value>(&file), JsonState::Missing));
        std::fs::write(&file, "{\"a\":1").unwrap();
        assert!(read_json::<serde_json::Value>(&file).is_none());
        let copy = match read_json_state::<serde_json::Value>(&file) {
            JsonState::Corrupt(Some(copy)) => copy,
            _ => panic!("corrupt with a copy"),
        };
        assert!(copy.to_string_lossy().contains("s.json.bad-"));
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "{\"a\":1", "original left in place");
        let bad = std::fs::read_dir(&dir).unwrap().flatten().filter(|e| e.file_name().to_string_lossy().contains(".bad-")).count();
        assert_eq!(bad, 1, "one copy per corrupt version");
        write_json(&file, &serde_json::json!({"a": 2})).unwrap();
        assert!(matches!(read_json_state::<serde_json::Value>(&file), JsonState::Ok(v) if v["a"] == 2));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn request_lines() {
        // Only in this repo: a vendored copy has no vectors beside it.
        let Ok(text) = std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("../kit-vectors.json")) else { return };
        let v: serde_json::Value = serde_json::from_slice(&text).unwrap();
        for c in v["request_line"].as_array().unwrap() {
            let s = |i: usize| c[i].as_str().unwrap();
            assert_eq!(request_line(s(0), s(1), c[2].as_u64().unwrap() as u16, c[3].as_u64().unwrap(), s(4)), s(5));
        }
    }

    #[test]
    fn build_shapes() {
        let c = "0123456789ABCDEF0123456789abcdef01234567";
        let v = parse_build(&format!(r#"{{"commit":"{c}","dirty":false,"built_at":"2026-12-12T10:00:00Z"}}"#), "env").unwrap();
        assert_eq!(v["commit"], c.to_ascii_lowercase());
        assert_eq!(v["dirty"], false);
        assert_eq!(v["built_at"], "2026-12-12T10:00:00Z");
        assert_eq!(v["source"], "env");
        let v = parse_build(r#"{"commit":"abc","dirty":"yes"}"#, "compiled").unwrap();
        assert!(v["commit"].is_null() && v["dirty"].is_null() && v["built_at"].is_null());
        assert!(parse_build("not json", "env").is_none());
        assert!(parse_build("[1]", "env").is_none());
        let b = build_info();
        assert_eq!(b.as_object().unwrap().len(), 4);
        assert!(["env", "compiled", "none"].contains(&b["source"].as_str().unwrap()));
        assert_eq!(build_info(), b, "computed once");
    }
}
