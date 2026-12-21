// Generated from auth-spherein-space/clients/rust/sphere_auth.rs. Do not edit in place: change the canonical file and run npm run clients:sync there.
//! Trust the sphere-auth gateway's X-Sphere-Auth header in a Rust site.
//!
//!   let who = sphere_auth::identity(headers.get(sphere_auth::HEADER).and_then(|v| v.to_str().ok()),
//!                                   "music.spherein.space", false);
//!
//! The header: `v2.<base64url(JSON payload)>.<base64url(Ed25519 signature over "v2." + payload)>`,
//! payload `{ sub, login, host, amr, iat, exp }`. The gateway mints one per request, valid 60 s.
//! The old v1 (HMAC with a shared key) is refused: the gateway no longer has that key.
//!
//! The assertion must name `expect_host`, the site's own public name (never the request's Host
//! header, which the client chooses), compared without port or case. It must be current: `exp`
//! not more than 30 s past ([`CLOCK_SLACK`], for drift between the gateway's clock and the site's)
//! and at most 120 s ahead, at most 120 s after `iat`, `iat` at most 30 s ahead. `amr`
//! must be a list. Guest links and People carry the owner's `sub` with "guest" in `amr`: they are
//! refused unless `guests` is true, and then the site must check [`is_guest`] itself.
//!
//! The public key is `%LOCALAPPDATA%\sphere-auth\signing.pub` (`SPHERE_AUTH_PUBLIC_KEY_FILE`
//! overrides), a PEM `PUBLIC KEY`. It is read again whenever its modification time or size
//! changes; a read that fails or finds no key keeps the last good keys (retried after 5 s). No key
//! file: nobody is signed in.
//!
//! The file may hold several PEM keys (at most 8), one after the other: an assertion signed by any
//! of them is accepted. That is how the gateway's signing key is replaced without a moment where
//! sites refuse sign-ins (scripts/rotate-key.mjs in the gateway's repo). The key bytes this module
//! hands around ([`public_key`], [`public_key_from`], the `public` argument of [`verify`]) are the
//! 32-byte keys one after the other, so callers need no change.
//!
//! Needs the crates `ring` 0.17, `base64` 0.22 and `serde_json` 1.
#![allow(dead_code)]

use base64::Engine;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

/// The request header the gateway sets (and strips from what clients send).
pub const HEADER: &str = "x-sphere-auth";

/// SubjectPublicKeyInfo for an Ed25519 key: this prefix, then the 32 key bytes.
pub const ED25519_SPKI_PREFIX: [u8; 12] = [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];

/// The most keys a key file may list.
pub const MAX_KEYS: usize = 8;

/// The raw 32-byte Ed25519 key of one SPKI PEM block, or None.
fn ed25519_from_block(body: &str) -> Option<Vec<u8>> {
    let b64: String = body.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with("-----")).collect();
    let der = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
    (der.len() == 44 && der[..12] == ED25519_SPKI_PREFIX).then(|| der[12..].to_vec())
}

/// Every Ed25519 key in a PEM text (`PUBLIC KEY` blocks, in order, at most [`MAX_KEYS`]), the
/// 32-byte keys one after the other, or None when there is none. Blocks that are not an
/// Ed25519 key are skipped.
pub fn ed25519_from_pem(pem: &str) -> Option<Vec<u8>> {
    const BEGIN: &str = "-----BEGIN PUBLIC KEY-----";
    const END: &str = "-----END PUBLIC KEY-----";
    let mut out = Vec::new();
    let mut rest = pem;
    let mut found = 0;
    while let Some(b) = rest.find(BEGIN) {
        let after = &rest[b + BEGIN.len()..];
        let Some(e) = after.find(END) else { break };
        if let Some(k) = ed25519_from_block(&after[..e]) {
            out.extend_from_slice(&k);
            found += 1;
            if found == MAX_KEYS {
                break;
            }
        }
        rest = &after[e + END.len()..];
    }
    (!out.is_empty()).then_some(out)
}

/// `SPHERE_AUTH_PUBLIC_KEY_FILE`, else `%LOCALAPPDATA%\sphere-auth\signing.pub`.
pub fn default_key_file() -> Option<PathBuf> {
    std::env::var_os("SPHERE_AUTH_PUBLIC_KEY_FILE")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("LOCALAPPDATA").map(|d| PathBuf::from(d).join("sphere-auth").join("signing.pub")))
}

/// After a read of the key file that failed or found no key, how long until it is read again
/// (unless the file's time or size changes first).
pub const KEY_RETRY: Duration = Duration::from_secs(5);

/// Seconds an assertion is still taken past its `exp`, and may be issued ahead of this clock: the
/// gateway's clock (WSL) and the site's (Windows) drift apart.
pub const CLOCK_SLACK: f64 = 30.0;

/// One key file's cached read: the (mtime, size) it was read at, whether that read was good, the
/// keys in use (the last good ones after a bad read) and when it was read.
struct Cached {
    path: PathBuf,
    stamp: Option<(SystemTime, u64)>,
    ok: bool,
    keys: Option<Vec<u8>>,
    at: Instant,
}

static KEYS: Mutex<Vec<Cached>> = Mutex::new(Vec::new());

/// The gateway's public key from `path`, read again when the file's modification time or size
/// changes. A read that fails, comes up short of the file's size, or finds no key is never cached
/// as the answer: the last good keys stay in use and the file is read again after [`KEY_RETRY`].
/// One EBUSY or a write caught half-way must not sign everyone out. Only a missing file drops them.
pub fn public_key_from(path: &Path) -> Option<Vec<u8>> {
    public_key_at(path, Instant::now())
}

fn public_key_at(path: &Path, now: Instant) -> Option<Vec<u8>> {
    let meta = match std::fs::metadata(path) {
        Ok(m) => Some(m),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            KEYS.lock().unwrap_or_else(|e| e.into_inner()).retain(|c| c.path != path);
            return None;
        }
        Err(_) => None, // EBUSY and the like: try reading anyway, below
    };
    let stamp = meta.as_ref().and_then(|m| Some((m.modified().ok()?, m.len())));
    let mut cache = KEYS.lock().unwrap_or_else(|e| e.into_inner());
    let last = cache.iter().position(|c| c.path == path);
    if let Some(c) = last.map(|i| &cache[i]) {
        let recent = now.checked_duration_since(c.at).unwrap_or_default() < KEY_RETRY;
        if stamp.is_some() && c.stamp == stamp && (c.ok || recent) {
            return c.keys.clone();
        }
    }
    let read = stamp.and_then(|(_, size)| {
        let bytes = std::fs::read(path).ok()?;
        (bytes.len() as u64 == size).then(|| ed25519_from_pem(&String::from_utf8_lossy(&bytes)))?
    });
    let entry = match read {
        Some(k) => Cached { path: path.to_path_buf(), stamp, ok: true, keys: Some(k), at: now },
        None => Cached { path: path.to_path_buf(), stamp, ok: false, keys: last.and_then(|i| cache[i].keys.clone()), at: now },
    };
    let keys = entry.keys.clone();
    if let Some(i) = last {
        cache[i] = entry;
    } else {
        cache.push(entry);
    }
    keys
}

/// The gateway's public key from [`default_key_file`].
pub fn public_key() -> Option<Vec<u8>> {
    public_key_from(&default_key_file()?)
}

/// Seconds since the Unix epoch.
pub fn now_secs() -> f64 {
    SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

fn norm(h: &str) -> String {
    h.split(':').next().unwrap_or("").to_ascii_lowercase()
}

/// True when a verified payload came from a guest link or a People member.
pub fn is_guest(p: &Value) -> bool {
    p.get("amr").and_then(Value::as_array).is_some_and(|a| a.iter().any(|m| m.as_str() == Some("guest")))
}

/// The verified payload of an assertion, or None. `public`: one or more raw 32-byte keys one after
/// the other (as [`public_key_from`] returns them); a signature by any of them is accepted.
pub fn verify(public: &[u8], token: &str, expect_host: &str, now: f64, guests: bool) -> Option<Value> {
    let b64 = |s: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s.trim_end_matches('=')).ok();
    let mut parts = token.split('.');
    let (Some("v2"), Some(body), Some(sig)) = (parts.next(), parts.next(), parts.next()) else {
        return None;
    };
    let want = norm(expect_host);
    if body.is_empty() || sig.is_empty() || parts.next().is_some() || want.is_empty() {
        return None;
    }
    if public.is_empty() || public.len() % 32 != 0 || public.len() / 32 > MAX_KEYS {
        return None;
    }
    let (signed, signature) = (format!("v2.{body}"), b64(sig)?);
    public
        .chunks(32)
        .find(|k| ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, k).verify(signed.as_bytes(), &signature).is_ok())?;
    let p: Value = serde_json::from_slice(&b64(body)?).ok()?;
    if !p.is_object() || p.get("host").and_then(Value::as_str).map(norm) != Some(want) {
        return None;
    }
    let (exp, iat) = (p.get("exp").and_then(Value::as_f64)?, p.get("iat").and_then(Value::as_f64)?);
    // The gateway mints them for 60 s: anything claiming to live much longer was not made by it.
    if !(exp >= now - CLOCK_SLACK && iat <= now + CLOCK_SLACK && exp <= now + 120.0 && exp - iat <= 120.0) {
        return None;
    }
    if !p.get("amr").is_some_and(Value::is_array) || (!guests && is_guest(&p)) {
        return None;
    }
    Some(p)
}

/// The verified payload of the header `token` for this site, using the default key file and clock.
pub fn identity(token: Option<&str>, expect_host: &str, guests: bool) -> Option<Value> {
    verify(&public_key()?, token?, expect_host, now_secs(), guests)
}

// ---------- api.<domain> opt-in (api_routes) ----------
// The API gateway calls a site as the key's owner with amr ["api"] (["api", "write"] for a write the
// key was allowed to make). A site that wants to answer some of those lists them:
//     const API_ROUTES: &[&str] = &["/api/stats", "/api/items", "POST /api/items/*/skip"];
//     if !sphere_auth::amr_allows(&who, method.as_str(), uri.path(), API_ROUTES) { ...refuse... }
// - A plain path is GET (and HEAD) only. A method in front ("POST /x") allows that method, and only
//   when amr also has "write".
// - "*" stands for exactly one path segment of letters, digits, "_" or "-" (1 to 128 of them), so
//   nothing like "..", "%2e" or "%2f" can stand in for it. Anything else must match exactly,
//   compared against the path the site routes on (no query string, no trailing-slash tidying).
// - Everything not listed still needs a security key: amr "hwk" and no "api". An API assertion
//   never counts as a security-key session, whatever else its amr says.
// With no api_routes this is the plain "signed in with a security key" check.

fn amr_list(p: &Value) -> Option<Vec<&str>> {
    p.get("amr").and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).collect())
}

/// True when the payload is the API gateway calling for an API key (amr has "api").
pub fn is_api(p: &Value) -> bool {
    amr_list(p).is_some_and(|a| a.contains(&"api"))
}

fn api_segment(s: &str) -> bool {
    (1..=128).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// One `api_routes` entry against a request (see above).
pub fn api_route_matches(entry: &str, method: &str, path: &str) -> bool {
    let entry = entry.trim();
    let (want, pattern) = if entry.starts_with('/') {
        ("GET".to_string(), entry)
    } else {
        let Some((m, rest)) = entry.split_once(char::is_whitespace) else { return false };
        if m.is_empty() || !m.bytes().all(|b| b.is_ascii_alphabetic()) {
            return false;
        }
        (m.to_ascii_uppercase(), rest.trim_start())
    };
    if !pattern.starts_with('/') || pattern.chars().any(char::is_whitespace) {
        return false;
    }
    let have = method.to_ascii_uppercase();
    if !(have == want || (want == "GET" && have == "HEAD")) {
        return false;
    }
    let (a, b): (Vec<&str>, Vec<&str>) = (pattern.split('/').collect(), path.split('?').next().unwrap_or("").split('/').collect());
    a.len() == b.len() && a.iter().zip(&b).all(|(x, y)| if *x == "*" { api_segment(y) } else { x == y })
}

/// True when this verified payload may make this request: a security-key session ("hwk"), or the
/// API gateway on a route listed in `api_routes` (see above).
pub fn amr_allows(p: &Value, method: &str, path: &str, api_routes: &[&str]) -> bool {
    let Some(amr) = amr_list(p) else { return false };
    if !amr.contains(&"api") {
        return amr.contains(&"hwk");
    }
    let write = !matches!(method.to_ascii_uppercase().as_str(), "GET" | "HEAD");
    if write && !amr.contains(&"write") {
        return false;
    }
    api_routes.iter().any(|e| api_route_matches(e, method, path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use serde_json::json;

    const HOST: &str = "site.spherein.space";

    fn b64(b: &[u8]) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
    }
    fn pair() -> Ed25519KeyPair {
        let rng = ring::rand::SystemRandom::new();
        Ed25519KeyPair::from_pkcs8(Ed25519KeyPair::generate_pkcs8(&rng).unwrap().as_ref()).unwrap()
    }
    fn mint(pair: &Ed25519KeyPair, p: &Value) -> String {
        let body = b64(p.to_string().as_bytes());
        format!("v2.{body}.{}", b64(pair.sign(format!("v2.{body}").as_bytes()).as_ref()))
    }
    fn me() -> Value {
        json!({ "sub": "42", "login": "a", "host": HOST, "iat": 1000, "exp": 1060, "amr": ["hwk"] })
    }
    fn with(extra: Value) -> Value {
        let mut p = me();
        for (k, v) in extra.as_object().unwrap() {
            if v.is_null() { p.as_object_mut().unwrap().remove(k); } else { p[k] = v.clone(); }
        }
        p
    }

    #[test]
    fn sphere_auth_valid_assertion_and_host_pin() {
        let k = pair();
        let public = k.public_key().as_ref().to_vec();
        assert_eq!(verify(&public, &mint(&k, &me()), HOST, 1030.0, false).unwrap()["sub"], "42");
        assert!(verify(&public, &mint(&k, &me()), "Site.Spherein.Space:443", 1030.0, false).is_some());
        assert!(verify(&public, &mint(&k, &with(json!({ "host": "Site.spherein.space" }))), HOST, 1030.0, false).is_some());
        assert!(verify(&public, &mint(&k, &with(json!({ "host": "other.spherein.space" }))), HOST, 1030.0, false).is_none());
        assert!(verify(&public, &mint(&k, &me()), "", 1030.0, false).is_none());
        assert!(verify(&public, &mint(&k, &with(json!({ "host": null }))), HOST, 1030.0, false).is_none());
    }

    #[test]
    fn sphere_auth_time_rules() {
        let k = pair();
        let public = k.public_key().as_ref().to_vec();
        let t = |p: Value, now: f64| verify(&public, &mint(&k, &p), HOST, now, false);
        assert!(t(me(), 1091.0).is_none()); // expired, past the clock slack
        assert!(t(me(), 1061.0).is_some()); // 1 s past exp: within the 30 s slack
        assert!(t(me(), 1090.0).is_some());
        assert!(t(me(), 969.0).is_none()); // issued too far ahead
        assert!(t(with(json!({ "iat": 1030, "exp": 1150 })), 1030.0).is_some());
        assert!(t(with(json!({ "iat": 1031, "exp": 1151 })), 1030.0).is_none()); // exp > now + 120
        assert!(t(with(json!({ "iat": 900, "exp": 1040 })), 1030.0).is_none()); // lifetime > 120
        assert!(t(with(json!({ "exp": null })), 1030.0).is_none());
        assert!(t(with(json!({ "iat": null })), 1030.0).is_none());
        assert!(t(with(json!({ "exp": "later" })), 1030.0).is_none());
    }

    #[test]
    fn sphere_auth_bad_signatures_and_versions() {
        let (k, other) = (pair(), pair());
        let public = k.public_key().as_ref().to_vec();
        let token = mint(&k, &me());
        assert!(verify(&public, &mint(&other, &me()), HOST, 1030.0, false).is_none());
        assert!(verify(&public, &token[..token.len() - 2], HOST, 1030.0, false).is_none());
        assert!(verify(&public, &token.replacen("v2", "v1", 1), HOST, 1030.0, false).is_none());
        assert!(verify(&public, &format!("{token}.x"), HOST, 1030.0, false).is_none());
        assert!(verify(&public, "v2..", HOST, 1030.0, false).is_none());
        assert!(verify(&[0u8; 5], &token, HOST, 1030.0, false).is_none());
        let sig = token.rsplit('.').next().unwrap();
        let forged = format!("v2.{}.{sig}", b64(with(json!({ "sub": "1" })).to_string().as_bytes()));
        assert!(verify(&public, &forged, HOST, 1030.0, false).is_none());
    }

    #[test]
    fn sphere_auth_amr_and_guests() {
        let k = pair();
        let public = k.public_key().as_ref().to_vec();
        let t = |p: Value, guests: bool| verify(&public, &mint(&k, &p), HOST, 1030.0, guests);
        assert!(t(with(json!({ "amr": null })), true).is_none());
        assert!(t(with(json!({ "amr": "hwk" })), true).is_none());
        assert!(t(with(json!({ "amr": [] })), false).is_some());
        let guest = with(json!({ "login": "guest", "amr": ["guest", "member"] }));
        assert!(t(guest.clone(), false).is_none());
        let g = t(guest, true).unwrap();
        assert!(is_guest(&g));
        assert!(!is_guest(&me()));
    }

    #[test]
    fn sphere_auth_reads_the_pem_key_file() {
        let k = pair();
        let mut der = ED25519_SPKI_PREFIX.to_vec();
        der.extend_from_slice(k.public_key().as_ref());
        let pem = format!("-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n", base64::engine::general_purpose::STANDARD.encode(&der));
        assert_eq!(ed25519_from_pem(&pem).as_deref(), Some(k.public_key().as_ref()));
        assert_eq!(ed25519_from_pem("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----"), None);
        let f = std::env::temp_dir().join(format!("sphere-auth-rs-test-{}.pub", std::process::id()));
        std::fs::write(&f, &pem).unwrap();
        assert_eq!(public_key_from(&f).as_deref(), Some(k.public_key().as_ref()));
        let _ = std::fs::remove_file(&f);
        assert!(public_key_from(&f).is_none());
    }

    fn pem_of(k: &Ed25519KeyPair) -> String {
        let mut der = ED25519_SPKI_PREFIX.to_vec();
        der.extend_from_slice(k.public_key().as_ref());
        format!("-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n", base64::engine::general_purpose::STANDARD.encode(&der))
    }

    #[test]
    fn sphere_auth_a_failed_or_empty_key_read_is_not_cached() {
        let (first, second) = (pair(), pair());
        let good = pem_of(&first);
        // Same length as `good`, but the DER prefix is broken, so it holds no key.
        let broken = good.replacen("MCowBQYDK2VwAyEA", "ACowBQYDK2VwAyEA", 1);
        assert_eq!(broken.len(), good.len());
        let other = format!("{}\n", pem_of(&second)); // differs in size: the change shows with the mtime pinned
        let f = std::env::temp_dir().join(format!("sphere-auth-rs-flaky-{}.pub", std::process::id()));
        let mtime = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let put = |text: &str| {
            std::fs::write(&f, text).unwrap();
            std::fs::File::options().write(true).open(&f).unwrap().set_modified(mtime).unwrap();
        };
        let t0 = Instant::now();
        let at = |secs: u64| public_key_at(&f, t0 + Duration::from_secs(secs));
        let first_key = Some(first.public_key().as_ref().to_vec());
        put(&broken);
        assert_eq!(at(0), None); // nothing good yet
        put(&good);
        assert_eq!(at(1), None); // same mtime and size: not read again before 5 s
        assert_eq!(at(6), first_key); // 6 s later it is
        put("");
        assert_eq!(at(6), first_key); // emptied (half-written): the last good keys stay
        put(&broken);
        assert_eq!(at(16), first_key); // still no key in it after the retry: still the last good keys
        put(&other);
        assert_eq!(at(16), Some(second.public_key().as_ref().to_vec())); // a good read replaces them
        let _ = std::fs::remove_file(&f);
        assert_eq!(at(16), None); // no key file: nobody
    }

    #[test]
    fn sphere_auth_a_key_file_may_list_several_keys() {
        let (old, new, stranger) = (pair(), pair(), pair());
        let both = ed25519_from_pem(&format!("{}{}", pem_of(&old), pem_of(&new))).unwrap();
        assert_eq!(both.len(), 64);
        assert!(verify(&both, &mint(&old, &me()), HOST, 1030.0, false).is_some());
        assert!(verify(&both, &mint(&new, &me()), HOST, 1030.0, false).is_some());
        assert!(verify(&both, &mint(&stranger, &me()), HOST, 1030.0, false).is_none());
        // A block that is not an Ed25519 key is skipped; the others still count.
        let junk = "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n";
        assert_eq!(ed25519_from_pem(&format!("{junk}{}", pem_of(&new))).unwrap().len(), 32);
        // Never more than MAX_KEYS, and a key list of the wrong length is refused.
        let many: String = (0..10).map(|_| pem_of(&pair())).collect();
        assert_eq!(ed25519_from_pem(&many).unwrap().len(), 32 * MAX_KEYS);
        assert!(verify(&both[..40], &mint(&old, &me()), HOST, 1030.0, false).is_none());
        assert!(verify(&[], &mint(&old, &me()), HOST, 1030.0, false).is_none());
    }

    // The same table as test/clients.test.js (amrAllows), so the three verifiers agree.
    #[test]
    fn sphere_auth_amr_allows_api_routes_only_where_listed() {
        let routes: &[&str] = &["/api/stats", "/api/items", "POST /api/items/*/skip", "  get   /api/x/*  ", "nonsense", "PO$T /api/y"];
        let hwk = json!({ "amr": ["hwk"] });
        let api = json!({ "amr": ["api"] });
        let write = json!({ "amr": ["api", "write"] });
        let both = json!({ "amr": ["hwk", "api"] });
        let cases: &[(&Value, &str, &str, &[&str], bool)] = &[
            (&hwk, "GET", "/api/anything", &[], true),
            (&hwk, "POST", "/api/anything", &[], true),
            (&json!({ "amr": ["github"] }), "GET", "/api/stats", routes, false),
            (&json!({ "amr": "hwk" }), "GET", "/api/stats", routes, false),
            (&json!({}), "GET", "/api/stats", routes, false),
            (&api, "GET", "/api/stats", &[], false),
            (&api, "GET", "/api/stats", routes, true),
            (&api, "head", "/api/stats", routes, true),
            (&api, "GET", "/api/stats?x=1", routes, true),
            (&api, "GET", "/api/stats/", routes, false),
            (&api, "GET", "/api/stats/more", routes, false),
            (&api, "GET", "/api/other", routes, false),
            (&api, "POST", "/api/stats", routes, false),
            (&api, "POST", "/api/items/abc/skip", routes, false),
            (&write, "POST", "/api/items/abc/skip", routes, true),
            (&write, "post", "/api/items/a_b-9/skip", routes, true),
            (&write, "POST", "/api/items/../skip", routes, false),
            (&write, "POST", "/api/items/%2e%2e/skip", routes, false),
            (&write, "POST", "/api/items/a%2fb/skip", routes, false),
            (&write, "POST", "/api/items//skip", routes, false),
            (&write, "GET", "/api/items/abc/skip", routes, false),
            (&write, "DELETE", "/api/items/abc/skip", routes, false),
            (&write, "GET", "/api/x/abc", routes, true),
            (&write, "POST", "/api/y", routes, false),
            (&both, "GET", "/api/anything", &[], false),
            (&both, "GET", "/api/stats", routes, true),
        ];
        for (p, method, path, r, want) in cases {
            assert_eq!(amr_allows(p, method, path, r), *want, "{p} {method} {path}");
        }
        let long = format!("/api/items/{}/skip", "a".repeat(129));
        assert!(!amr_allows(&write, "POST", &long, routes));
        assert!(is_api(&api) && !is_api(&hwk));
    }
}
