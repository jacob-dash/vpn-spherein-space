// Trust the sphere-auth gateway's X-Sphere-Auth header, as src/server.js does: expectHost pinned,
// guests refused. The assertion itself is checked by sphere_auth.rs (vendored from
// auth-spherein-space/clients, the same rules as src/sphere-auth.mjs): v2 only, short-lived,
// with an amr list. No key file: nobody is signed in.
use serde_json::{Map, Value};

use crate::config::HOST;
use crate::owners;
use crate::sphere_auth;
use crate::util::truthy;

// The claims of a valid, unexpired, non-guest assertion minted for this site, or None.
pub fn identity(token: Option<&str>, now: f64) -> Option<Map<String, Value>> {
    match sphere_auth::verify(&sphere_auth::public_key()?, token?, HOST, now, false)? {
        Value::Object(m) => Some(m),
        _ => None,
    }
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
    // The gateway vouches for the account; only the owner's may in (owners.rs).
    if !owners::is_owner(&Value::Object(p.clone())) {
        return None;
    }
    Some(p)
}

// The secret tunnel path, compared in constant time (no timing hint about how much of a guess
// matched). Lengths are not secret: every path is /t/ plus 24 characters.
pub fn same_secret(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

// The page, the connection links and every change need a session made with the security key.
// The gateway asks for one too (requireAmr), but that is a line in a shared config file; this
// check keeps the links safe if it is ever dropped. Anything weaker (an API key's `api`, a
// device code) may only read the status, without links.
pub fn strong(who: &Map<String, Value>) -> bool {
    who.get("amr").and_then(Value::as_array)
        .map(|a| a.iter().any(|x| x.as_str() == Some("hwk")))
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use serde_json::json;

    fn b64(b: &[u8]) -> String { base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b) }
    fn mint(pair: &Ed25519KeyPair, p: Value) -> String {
        let body = b64(p.to_string().as_bytes());
        format!("v2.{body}.{}", b64(pair.sign(format!("v2.{body}").as_bytes()).as_ref()))
    }

    #[test]
    fn only_the_owner_is_signed_in() {
        let rng = ring::rand::SystemRandom::new();
        let k = Ed25519KeyPair::from_pkcs8(Ed25519KeyPair::generate_pkcs8(&rng).unwrap().as_ref()).unwrap();
        let dir = std::env::temp_dir().join(format!("sphere-vpn-key-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut der = sphere_auth::ED25519_SPKI_PREFIX.to_vec();
        der.extend_from_slice(k.public_key().as_ref());
        let pem = format!("-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n", base64::engine::general_purpose::STANDARD.encode(&der));
        std::fs::write(dir.join("signing.pub"), &pem).unwrap();
        std::env::set_var("SPHERE_AUTH_PUBLIC_KEY_FILE", dir.join("signing.pub"));
        std::env::set_var("SPHERE_OWNER_IDS", "7");
        let now = crate::util::now_secs_f64();
        let tok = |sub: &str, login: &str, amr: &[&str]| {
            mint(&k, json!({"sub": sub, "login": login, "host": HOST, "iat": now as u64, "exp": now as u64 + 60, "amr": amr}))
        };
        let owner = tok("7", "o", &["hwk"]);
        assert!(signed_in(Some(HOST), Some(&owner), now).is_some());
        assert!(signed_in(Some("vpn.spherein.space:443"), Some(&owner), now).is_some());
        // the Host must be this site's
        assert!(signed_in(Some("127.0.0.1:8850"), Some(&owner), now).is_none());
        // any other account, even with a valid assertion and a security key
        assert!(signed_in(Some(HOST), Some(&tok("8", "o", &["hwk"])), now).is_none());
        // guests and members never, though they carry the owner's sub
        assert!(signed_in(Some(HOST), Some(&tok("7", "guest", &["guest"])), now).is_none());
        assert!(signed_in(Some(HOST), Some(&tok("7", "m", &["guest", "member"])), now).is_none());
        // no owner ids configured: nobody
        std::env::set_var("SPHERE_OWNER_IDS", "");
        assert!(signed_in(Some(HOST), Some(&owner), now).is_none());
        std::env::remove_var("SPHERE_OWNER_IDS");
        std::env::remove_var("SPHERE_AUTH_PUBLIC_KEY_FILE");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn only_a_security_key_session_is_strong() {
        let m = |v: Value| v.as_object().unwrap().clone();
        assert!(strong(&m(json!({"amr": ["hwk"]}))));
        assert!(strong(&m(json!({"amr": ["github", "hwk"]}))));
        assert!(!strong(&m(json!({"amr": ["enroll"]}))));
        assert!(!strong(&m(json!({"amr": ["api"]}))));
        assert!(!strong(&m(json!({"amr": "hwk"}))));
        assert!(!strong(&m(json!({}))));
    }

    #[test]
    fn the_tunnel_path_must_match_exactly() {
        assert!(same_secret("/t/abcdefabcdefabcdefabcdef", "/t/abcdefabcdefabcdefabcdef"));
        assert!(!same_secret("/t/abcdefabcdefabcdefabcdeX", "/t/abcdefabcdefabcdefabcdef"));
        assert!(!same_secret("/t/abc", "/t/abcdefabcdefabcdefabcdef"));
        assert!(!same_secret("", "/t/a"));
    }
}
