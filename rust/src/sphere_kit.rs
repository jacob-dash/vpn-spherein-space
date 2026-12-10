// Generated from auth-spherein-space/clients/rust/sphere_kit.rs. Do not edit in place: change the canonical file and run npm run clients:sync there.
//! sphere-kit: the shared storage and wire helpers every spherein.space Rust app uses (see docs/conventions.md).
//! One canonical copy per language (sphere-kit.mjs, sphere_kit.py, rust/sphere_kit.rs), vendored by clients:sync.
//! Needs only `serde` + `serde_json`, which every consumer already has.
//!
//!   write_atomic(path, bytes)      unique temp file + fsync + rename, retried while Windows holds the target
//!   write_json(path, value)        compact JSON through write_atomic (write_json_pretty for files people edit)
//!   read_json(path)                Option<T>: None when missing or unreadable
//!   health(ok, extra)              the /healthz body: {"ok": .., ...extra}
//!   error_body(code, message)      {"error": {"code", "message"}}
//!   now_ms()                       storage timestamps are integer ms
#![allow(dead_code)]

use std::io::Write;
use std::path::Path;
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
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied && i < 20 => {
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

pub fn write_json<T: serde::Serialize + ?Sized>(path: &Path, value: &T) -> std::io::Result<()> {
    let data = serde_json::to_vec(value).map_err(std::io::Error::other)?;
    write_atomic(path, &data)
}

pub fn write_json_pretty<T: serde::Serialize + ?Sized>(path: &Path, value: &T) -> std::io::Result<()> {
    let mut data = serde_json::to_vec_pretty(value).map_err(std::io::Error::other)?;
    data.push(b'\n');
    write_atomic(path, &data)
}

pub fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Option<T> {
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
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

pub fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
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
}
