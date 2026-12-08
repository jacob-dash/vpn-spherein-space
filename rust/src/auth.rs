// Trust the sphere-auth gateway's X-Sphere-Auth header. A port of src/sphere-auth.mjs
// (the gateway's own verifier) as server.js calls it: expectHost pinned, guests refused.
//
//   v2.<base64url(JSON payload)>.<base64url(Ed25519 signature over "v2." + payload)>
//
// The public key is %LOCALAPPDATA%\sphere-auth\signing.pub (SPHERE_AUTH_PUBLIC_KEY_FILE
// overrides), read on every call because it changes whenever the gateway restarts.
// No key file: nobody is signed in. v1 (HMAC with shared.key) is not accepted at all:
// the gateway deleted shared.key and mints only v2 for this site.
use base64::Engine;
use ring::signature::{UnparsedPublicKey, ED25519};
use serde_json::{Map, Value};

use crate::config::HOST;
use crate::util::truthy;

// SubjectPublicKeyInfo for an Ed25519 key: this prefix, then the 32 key bytes.
const SPKI_ED25519: [u8; 12] = [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];

fn public_key() -> Option<Vec<u8>> {
    let file = std::env::var("SPHERE_AUTH_PUBLIC_KEY_FILE").ok().filter(|v| !v.is_empty()).unwrap_or_else(|| {
        format!("{}\\sphere-auth\\signing.pub", std::env::var("LOCALAPPDATA").unwrap_or_default())
    });
    let pem = std::fs::read_to_string(file).ok()?;
    let b64: String = pem.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with("-----")).collect();
    let der = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
    if der.len() != 44 || der[..12] != SPKI_ED25519 {
        return None;
    }
    Some(der[12..].to_vec())
}

// The claims of a valid, unexpired, non-guest assertion minted for this site, or None.
pub fn identity(token: Option<&str>, now: f64) -> Option<Map<String, Value>> {
    let token = token?;
    let mut parts = token.split('.');
    let v = parts.next().unwrap_or("");
    let body = parts.next().unwrap_or("");
    let sig = parts.next().unwrap_or("");
    if body.is_empty() || sig.is_empty() || v != "v2" {
        return None;
    }
    let key = public_key()?;
    let sig = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(sig).ok()?;
    UnparsedPublicKey::new(&ED25519, &key).verify(format!("v2.{body}").as_bytes(), &sig).ok()?;
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(body).ok()?;
    let p = match serde_json::from_slice::<Value>(&raw).ok()? {
        Value::Object(m) => m,
        _ => return None,
    };
    // The assertion must name this site. The request's Host header is not consulted here,
    // so a token minted for another site can never be replayed by sending a matching Host.
    if p.get("host").and_then(Value::as_str) != Some(HOST) {
        return None;
    }
    let exp = p.get("exp").and_then(Value::as_f64)?;
    let iat = p.get("iat").and_then(Value::as_f64)?;
    // The gateway mints them for 60 s: anything claiming to live much longer was not made by it.
    if !(exp >= now) || iat > now + 30.0 || !(exp <= now + 120.0) || !(exp - iat <= 120.0) {
        return None;
    }
    let amr = p.get("amr").and_then(Value::as_array)?;
    if amr.iter().any(|a| a.as_str() == Some("guest")) {
        return None;
    }
    Some(p)
}

// Nothing else is trusted: not the Host header alone (anyone who reaches the port can set
// it) and not guest links (a guest must never see the connection links or change anything).
pub fn signed_in(host_header: Option<&str>, token: Option<&str>, now: f64) -> Option<Map<String, Value>> {
    let host = host_header.unwrap_or("").split(':').next().unwrap_or("").to_lowercase();
    if host != HOST {
        return None;
    }
    let p = identity(token, now)?;
    if p.get("login").and_then(Value::as_str) == Some("guest") || truthy(p.get("guest")) {
        return None;
    }
    Some(p)
}

// Replacing every link locks all devices out until they import again: only a session
// made with the security key (or the PC's enrolment link) may do it.
pub fn strong(who: &Map<String, Value>) -> bool {
    who.get("amr").and_then(Value::as_array)
        .map(|a| a.iter().any(|x| matches!(x.as_str(), Some("hwk") | Some("enroll"))))
        .unwrap_or(false)
}
