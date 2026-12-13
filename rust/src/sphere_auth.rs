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
//! not past and at most 120 s ahead, at most 120 s after `iat`, `iat` at most 30 s ahead. `amr`
//! must be a list. Guest links and People carry the owner's `sub` with "guest" in `amr`: they are
//! refused unless `guests` is true, and then the site must check [`is_guest`] itself.
//!
//! The public key is `%LOCALAPPDATA%\sphere-auth\signing.pub` (`SPHERE_AUTH_PUBLIC_KEY_FILE`
//! overrides), a PEM `PUBLIC KEY`. The gateway writes a new one on every start, so the file is
//! read again whenever its modification time changes. No key file: nobody is signed in.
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
use std::time::SystemTime;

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

static KEYS: Mutex<Vec<(PathBuf, SystemTime, Option<Vec<u8>>)>> = Mutex::new(Vec::new());

/// The gateway's public key from `path`, read again only when the file's modification time changes.
pub fn public_key_from(path: &Path) -> Option<Vec<u8>> {
    let mtime = std::fs::metadata(path).and_then(|m| m.modified()).ok()?;
    let mut keys = KEYS.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((_, m, k)) = keys.iter().find(|(p, _, _)| p == path) {
        if *m == mtime {
            return k.clone();
        }
    }
    let key = std::fs::read_to_string(path).ok().and_then(|t| ed25519_from_pem(&t));
    keys.retain(|(p, _, _)| p != path);
    keys.push((path.to_path_buf(), mtime, key.clone()));
    key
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
    if !(exp >= now && iat <= now + 30.0 && exp <= now + 120.0 && exp - iat <= 120.0) {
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
        assert!(t(me(), 1061.0).is_none()); // expired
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
}
