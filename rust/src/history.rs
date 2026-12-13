// Test history: one line per exit test in history.jsonl (time, exit, ok, response time, speed),
// so the page can show how each exit did over the last days. results.json keeps only the latest.
// About 200 lines a day; the file is cut back to the newest KEEP lines once it passes CAP bytes.
use std::fs;
use std::io::Write;

use serde_json::{json, Map, Value};

const CAP: u64 = 512 * 1024;
const KEEP: usize = 3000;

/// One line for a test result. Errors are not kept: they can name addresses and the page shows
/// the latest one anyway.
pub fn line(t_ms: u64, exit: &str, r: &Value) -> String {
    let n = |k: &str| r.get(k).filter(|v| v.is_number()).cloned().unwrap_or(Value::Null);
    json!({ "t": t_ms, "e": exit, "ok": r.get("ok").and_then(Value::as_bool).unwrap_or(false), "ms": n("latencyMs"), "mbps": n("mbps") }).to_string()
}

pub fn append(file: &str, lines: &[String]) {
    if lines.is_empty() { return; }
    let text: String = lines.iter().map(|l| format!("{l}\n")).collect();
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(file) { let _ = f.write_all(text.as_bytes()); }
    if fs::metadata(file).map(|m| m.len() > CAP).unwrap_or(false) {
        if let Ok(all) = fs::read_to_string(file) {
            let l: Vec<&str> = all.lines().collect();
            let keep = &l[l.len().saturating_sub(KEEP)..];
            let _ = crate::sphere_kit::write_atomic(std::path::Path::new(file), (keep.join("\n") + "\n").as_bytes());
        }
    }
}

/// { "warp": [[t, ok, ms, mbps], ...], "tor": [...], ... } since `since_ms`, oldest first.
pub fn read(file: &str, since_ms: u64) -> Value {
    let mut out: Map<String, Value> = Map::new();
    for e in ["warp", "tor", "direct", "remote"] { out.insert(e.into(), Value::Array(Vec::new())); }
    let Ok(text) = fs::read_to_string(file) else { return Value::Object(out) };
    for l in text.lines() {
        let Ok(v) = serde_json::from_str::<Value>(l) else { continue };
        let t = v.get("t").and_then(Value::as_u64).unwrap_or(0);
        if t < since_ms { continue; }
        let Some(Value::Array(a)) = v.get("e").and_then(Value::as_str).and_then(|e| out.get_mut(e)) else { continue };
        a.push(json!([t, v.get("ok").and_then(Value::as_bool).unwrap_or(false), v.get("ms"), v.get("mbps")]));
    }
    Value::Object(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_are_kept_read_back_and_capped() {
        let d = std::env::temp_dir().join(format!("sphere-vpn-history-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        let f = d.join("history.jsonl").to_string_lossy().into_owned();
        let ok = json!({ "ok": true, "latencyMs": 120, "mbps": 41.5, "error": "x", "ip": "203.0.113.9" });
        let bad = json!({ "ok": false, "error": "timed out" });
        append(&f, &[line(10, "warp", &ok), line(20, "tor", &bad), line(30, "nope", &ok)]);
        assert!(!fs::read_to_string(&f).unwrap().contains("203.0.113.9"));
        let h = read(&f, 15);
        assert_eq!(h["warp"].as_array().unwrap().len(), 0);
        assert_eq!(h["tor"][0], json!([20, false, null, null]));
        assert_eq!(read(&f, 0)["warp"][0], json!([10, true, 120, 41.5]));
        let many: Vec<String> = (0..12_000).map(|i| line(100 + i, "direct", &ok)).collect();
        append(&f, &many);
        let n = fs::read_to_string(&f).unwrap().lines().count();
        assert_eq!(n, KEEP);
        assert_eq!(read(&f, 0)["direct"].as_array().unwrap().last().unwrap()[0], 12_099);
        let _ = fs::remove_dir_all(&d);
    }
}
