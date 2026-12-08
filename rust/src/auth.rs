// Trust the sphere-auth gateway's X-Sphere-Auth header, as src/server.js does: expectHost pinned,
// guests refused. The assertion itself is checked by sphere_auth.rs (vendored from
// auth-spherein-space/clients, the same rules as src/sphere-auth.mjs): v2 only, short-lived,
// with an amr list. No key file: nobody is signed in.
use serde_json::{Map, Value};

use crate::config::HOST;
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
    Some(p)
}

// Replacing every link locks all devices out until they import again: only a session
// made with the security key (or the PC's enrolment link) may do it.
pub fn strong(who: &Map<String, Value>) -> bool {
    who.get("amr").and_then(Value::as_array)
        .map(|a| a.iter().any(|x| matches!(x.as_str(), Some("hwk") | Some("enroll"))))
        .unwrap_or(false)
}
