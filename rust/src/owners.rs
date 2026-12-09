// The owner allowlist. The gateway's assertion says *who* signed in; this says whether that
// account is the owner. Guest links and members carry the owner's `sub` too, so they pass
// here and are limited by their amr afterwards, as before.
//
// Where the ids come from, first match wins:
//   1. SPHERE_OWNER_IDS: GitHub user ids, separated by commas or spaces.
//   2. `allowedGithubIds` in the gateway's sphere.config.json: SPHERE_AUTH_DIR\sphere.config.json,
//      else auth-spherein-space\sphere.config.json next to a folder above this exe (the repos
//      sit side by side). Re-read when the file changes, so no restart is needed.
// Nothing readable means nobody gets in (logged once): never "everyone".
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::SystemTime;

/// Digits-only ids from a comma or space separated list; anything else is dropped.
pub fn parse_list(s: &str) -> Vec<String> {
    s.split(|c: char| c == ',' || c.is_whitespace())
        .filter(|x| !x.is_empty() && x.bytes().all(|b| b.is_ascii_digit()))
        .map(str::to_string)
        .collect()
}

/// `allowedGithubIds` from the text of a sphere.config.json (numbers or digit strings).
pub fn from_config(raw: &str) -> Vec<String> {
    let Ok(v) = serde_json::from_str::<Value>(raw.trim_start_matches('\u{feff}')) else { return Vec::new() };
    v.get("allowedGithubIds").and_then(Value::as_array).map(|a| {
        a.iter().filter_map(|x| match x {
            Value::Number(n) => n.as_u64().map(|n| n.to_string()),
            Value::String(s) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => Some(s.clone()),
            _ => None,
        }).collect()
    }).unwrap_or_default()
}

pub fn config_file() -> Option<PathBuf> {
    if let Some(d) = std::env::var_os("SPHERE_AUTH_DIR").filter(|d| !d.is_empty()) {
        return Some(Path::new(&d).join("sphere.config.json"));
    }
    let exe = std::env::current_exe().ok()?;
    exe.ancestors().skip(1)
        .map(|a| a.join("auth-spherein-space").join("sphere.config.json"))
        .find(|f| f.is_file())
}

static CACHE: Mutex<Option<(PathBuf, Option<SystemTime>, Vec<String>)>> = Mutex::new(None);
static WARNED: AtomicBool = AtomicBool::new(false);

pub fn allowed_ids() -> Vec<String> {
    if let Ok(s) = std::env::var("SPHERE_OWNER_IDS") {
        return parse_list(&s);
    }
    let ids = config_file().map(|f| {
        let mtime = std::fs::metadata(&f).and_then(|m| m.modified()).ok();
        let mut c = CACHE.lock().unwrap_or_else(|e| e.into_inner());
        match c.as_ref() {
            Some((p, t, ids)) if *p == f && *t == mtime && mtime.is_some() => ids.clone(),
            _ => {
                let ids = std::fs::read_to_string(&f).map(|r| from_config(&r)).unwrap_or_default();
                *c = Some((f, mtime, ids.clone()));
                ids
            }
        }
    }).unwrap_or_default();
    if ids.is_empty() && !WARNED.swap(true, Ordering::Relaxed) {
        crate::util::log("no owner ids (SPHERE_OWNER_IDS or the gateway's sphere.config.json allowedGithubIds): every signed-in request is refused");
    } else if !ids.is_empty() {
        WARNED.store(false, Ordering::Relaxed);
    }
    ids
}

/// Whether the assertion's `sub` (a string or a number) is one of `ids`.
pub fn sub_in(p: &Value, ids: &[String]) -> bool {
    let sub = match p.get("sub") {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        _ => return false,
    };
    !sub.is_empty() && ids.iter().any(|i| *i == sub)
}

pub fn is_owner(p: &Value) -> bool {
    sub_in(p, &allowed_ids())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn ids_come_from_a_list_or_the_gateway_config() {
        assert_eq!(parse_list(" 12, 34 x5 ,,56 "), vec!["12", "34", "56"]);
        assert!(parse_list("").is_empty());
        assert_eq!(from_config("\u{feff}{\"allowedGithubIds\": [121268690, \"7\", \"x\", -1]}"), vec!["121268690", "7"]);
        assert!(from_config("{}").is_empty());
        assert!(from_config("not json").is_empty());
    }

    #[test]
    fn only_a_listed_sub_is_the_owner() {
        let ids = vec!["121268690".to_string()];
        assert!(sub_in(&json!({"sub": "121268690"}), &ids));
        assert!(sub_in(&json!({"sub": 121268690}), &ids));
        assert!(!sub_in(&json!({"sub": "1"}), &ids));
        assert!(!sub_in(&json!({"sub": ""}), &ids));
        assert!(!sub_in(&json!({}), &ids));
        assert!(!sub_in(&json!({"sub": "121268690"}), &[]));
    }

    #[test]
    fn the_real_gateway_config_is_found_from_the_exe() {
        // Test exes live under target\, which is also below the Infrastructure folder.
        if std::env::var_os("SPHERE_AUTH_DIR").is_none() {
            if let Some(f) = config_file() {
                assert!(!from_config(&std::fs::read_to_string(f).unwrap()).is_empty());
            }
        }
    }
}
