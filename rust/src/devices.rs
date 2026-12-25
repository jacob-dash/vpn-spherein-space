// Devices: one connection link per phone or PC, each with its own VLESS UUID and its own
// subscription address, so one device can be renamed, given a new link or revoked without
// touching the others.
//
// sing-box only knows the internal UUIDs (state.users, one per profile and one more where ads can be blocked) and one internal websocket
// path (state.internalPath). Every tunnel passes through this panel, which checks the device's
// UUID and puts the internal one in its place before sing-box sees it, and sends the internal
// path instead of the public one. So adding, revoking or renewing a device, and moving the public
// path, never restarts sing-box and never drops the other devices.
//
// The UUID travels in the VLESS request header: either in the websocket early data
// (Sec-WebSocket-Protocol, base64url, which `?ed=2048` in the links asks for) or in the first
// websocket frame from the device. Both are handled.
use base64::Engine;
use serde_json::{json, Map, Value};

use crate::config::{user_for, HOST, PROFILES};
use crate::util::{b64url, hex, now_iso, rand_bytes, truthy, uuid_v4};

pub const MAX_DEVICES: usize = 32;
const NAME_MAX: usize = 40;
pub const DAY_MS: u64 = 86_400_000;
/// The device id the remote self-test uses; it is never saved and never counted.
pub const SELFTEST: &str = "selftest";

pub fn new_sub() -> String { b64url(&rand_bytes(24)) }
fn new_id() -> String { format!("d{}", hex(&rand_bytes(5))) }

fn str_of<'a>(m: &'a Map<String, Value>, k: &str) -> &'a str {
    m.get(k).and_then(Value::as_str).unwrap_or("")
}

pub fn list(s: &Map<String, Value>) -> Vec<Map<String, Value>> {
    s.get("devices").and_then(Value::as_array).map(|a| a.iter().filter_map(|d| d.as_object().cloned()).collect()).unwrap_or_default()
}
fn set_list(s: &mut Map<String, Value>, l: Vec<Map<String, Value>>) {
    s.insert("devices".into(), Value::Array(l.into_iter().map(Value::Object).collect()));
}

/// First start with devices: the three links that already exist become three devices with the
/// same UUIDs, so nothing that is set up today stops working. The public path starts as the
/// internal one, so sing-box.json does not change either.
pub fn migrate(s: &mut Map<String, Value>, now_ms: u64) {
    if !matches!(s.get("devices"), Some(Value::Array(_))) {
        let users = s.get("users").cloned().unwrap_or(Value::Null);
        let l: Vec<Map<String, Value>> = PROFILES.iter().map(|p| {
            let uuid = users.get(p.name).cloned().unwrap_or_else(|| Value::from(uuid_v4()));
            json!({ "id": new_id(), "name": p.label, "profile": p.name, "uuid": uuid, "sub": new_sub(), "created": now_iso() })
                .as_object().cloned().unwrap_or_default()
        }).collect();
        set_list(s, l);
    }
    if !truthy(s.get("internalPath")) {
        let p = s.get("wsPath").cloned().unwrap_or(Value::Null);
        s.insert("internalPath".into(), p);
    }
    if !matches!(s.get("pathRotation").and_then(Value::as_str), Some("off" | "daily" | "weekly")) {
        s.insert("pathRotation".into(), Value::from("off"));
    }
    if !s.get("pathRotatedAt").map(Value::is_u64).unwrap_or(false) {
        s.insert("pathRotatedAt".into(), Value::from(now_ms));
    }
}

// ---------------------------------------------------------------- uuids ----
pub fn parse_uuid(t: &str) -> Option<[u8; 16]> {
    let h: String = t.chars().filter(|c| *c != '-').collect();
    if h.len() != 32 || t.len() != 36 { return None; }
    let mut out = [0u8; 16];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(h.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

fn same16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    a.iter().zip(b.iter()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Who a tunnel belongs to: the device id and the internal UUID sing-box knows for its profile.
#[derive(Clone, Debug, PartialEq)]
pub struct Admit {
    pub device: String,
    pub internal: [u8; 16],
}

/// Looks the UUID up among the devices (and the self-test's one-off UUID), without stopping at
/// the first match, so the time taken says nothing about how many devices there are before it.
pub fn admit(s: &Map<String, Value>, selftest: Option<[u8; 16]>, uuid: &[u8; 16]) -> Option<Admit> {
    let internal = |profile: &str| s.get("users").and_then(|u| u.get(profile)).and_then(Value::as_str).and_then(parse_uuid);
    let mut found: Option<Admit> = None;
    for d in list(s) {
        let Some(u) = parse_uuid(str_of(&d, "uuid")) else { continue };
        if same16(&u, uuid) && found.is_none() {
            if let Some(i) = internal(user_for(str_of(&d, "profile"), blocks_ads(&d))) { found = Some(Admit { device: str_of(&d, "id").to_string(), internal: i }); }
        }
    }
    if let (Some(t), None) = (selftest, &found) {
        if same16(&t, uuid) { if let Some(i) = internal("auto") { found = Some(Admit { device: SELFTEST.into(), internal: i }); } }
    }
    found
}

/// The early-data header (base64url, no padding, as sing-box reads it): Ok(new header, who) with
/// the internal UUID in place, or Err when it is not a VLESS request or the UUID is unknown.
pub fn rewrite_early(header: &str, admit: &dyn Fn(&[u8; 16]) -> Option<Admit>) -> Result<(String, Admit), ()> {
    let mut data = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(header.trim()).map_err(|_| ())?;
    if data.len() < 17 || data[0] != 0 { return Err(()); }
    let mut u = [0u8; 16];
    u.copy_from_slice(&data[1..17]);
    let who = admit(&u).ok_or(())?;
    data[1..17].copy_from_slice(&who.internal);
    Ok((b64url(&data), who))
}

#[derive(Debug, PartialEq)]
pub enum Frame {
    NeedMore,
    Bad,
    Done(Admit),
}

/// The device's first websocket frame (masked, as every frame from a client is), when the
/// request had no early data. Once 17 bytes of its payload are in `buf`, the UUID is checked and
/// replaced in place, masked again with the same key.
pub fn rewrite_first_frame(buf: &mut [u8], admit: &dyn Fn(&[u8; 16]) -> Option<Admit>) -> Frame {
    if buf.len() < 2 { return Frame::NeedMore; }
    let (b0, b1) = (buf[0], buf[1]);
    if b0 & 0x0f != 2 || b1 & 0x80 == 0 { return Frame::Bad; }   // a binary frame, masked
    let (len, at) = match b1 & 0x7f {
        126 => { if buf.len() < 4 { return Frame::NeedMore; } (u16::from_be_bytes([buf[2], buf[3]]) as u64, 4) }
        127 => {
            if buf.len() < 10 { return Frame::NeedMore; }
            let mut b = [0u8; 8];
            b.copy_from_slice(&buf[2..10]);
            (u64::from_be_bytes(b), 10)
        }
        n => (n as u64, 2),
    };
    if len < 17 { return Frame::Bad; }
    let start = at + 4;
    if buf.len() < start + 17 { return Frame::NeedMore; }
    let mask = [buf[at], buf[at + 1], buf[at + 2], buf[at + 3]];
    let plain: Vec<u8> = (0..17).map(|i| buf[start + i] ^ mask[i % 4]).collect();
    if plain[0] != 0 { return Frame::Bad; }
    let mut u = [0u8; 16];
    u.copy_from_slice(&plain[1..17]);
    let Some(who) = admit(&u) else { return Frame::Bad };
    for i in 0..16 { buf[start + 1 + i] = who.internal[i] ^ mask[(1 + i) % 4]; }
    Frame::Done(who)
}

// ---------------------------------------------------------------- paths ----
/// The public path a tunnel may use: the current one, or the one before it while its grace
/// period runs (after a scheduled move, so devices on a subscription have time to pick it up).
pub fn path_ok(s: &Map<String, Value>, p: &str, now_ms: u64) -> bool {
    let cur = str_of(s, "wsPath");
    let mut ok = !cur.is_empty() && crate::auth::same_secret(p, cur);
    let prev = str_of(s, "prevWsPath");
    let until = s.get("prevWsPathUntil").and_then(Value::as_u64).unwrap_or(0);
    if !prev.is_empty() && now_ms < until && crate::auth::same_secret(p, prev) { ok = true; }
    ok
}

/// The path sing-box listens on.
pub fn internal_path(s: &Map<String, Value>) -> Value {
    s.get("internalPath").filter(|v| truthy(Some(v))).or_else(|| s.get("wsPath")).cloned().unwrap_or(Value::Null)
}

/// What the gateway may pass without a sign-in: the tunnel path (and the previous one while it
/// is still valid) and each device's subscription address.
pub fn open_paths(s: &Map<String, Value>, now_ms: u64) -> Vec<String> {
    let mut o = vec![str_of(s, "wsPath").to_string()];
    let prev = str_of(s, "prevWsPath");
    if !prev.is_empty() && now_ms < s.get("prevWsPathUntil").and_then(Value::as_u64).unwrap_or(0) { o.push(prev.to_string()); }
    for d in list(s) {
        let sub = str_of(&d, "sub");
        if !sub.is_empty() { o.push(format!("/s/{sub}")); }
    }
    o
}

pub fn rotation_ms(s: &Map<String, Value>) -> Option<u64> {
    match str_of(s, "pathRotation") { "daily" => Some(DAY_MS), "weekly" => Some(7 * DAY_MS), _ => None }
}

/// Is a scheduled move of the public path due?
pub fn rotation_due(s: &Map<String, Value>, now_ms: u64) -> bool {
    let at = s.get("pathRotatedAt").and_then(Value::as_u64).unwrap_or(now_ms);
    rotation_ms(s).map(|every| now_ms >= at + every).unwrap_or(false)
}

/// Does the previous path need dropping from the open list (its grace ran out)?
pub fn prev_expired(s: &Map<String, Value>, now_ms: u64) -> bool {
    truthy(s.get("prevWsPath")) && now_ms >= s.get("prevWsPathUntil").and_then(Value::as_u64).unwrap_or(0)
}
pub fn drop_prev(s: &mut Map<String, Value>) {
    s.remove("prevWsPath");
    s.remove("prevWsPathUntil");
}

/// A new public path. `grace`: how long the old one keeps working (None: at once, as after a leak).
pub fn move_path(s: &mut Map<String, Value>, now_ms: u64, grace: Option<u64>) {
    let old = s.get("wsPath").cloned().unwrap_or(Value::Null);
    match grace {
        Some(g) if truthy(Some(&old)) => {
            s.insert("prevWsPath".into(), old);
            s.insert("prevWsPathUntil".into(), Value::from(now_ms + g));
        }
        _ => drop_prev(s),
    }
    s.insert("wsPath".into(), Value::from(crate::config::new_ws_path()));
    s.insert("pathRotatedAt".into(), Value::from(now_ms));
}

/// Everything public at once: every device's UUID and subscription address, and the path.
pub fn replace_all(s: &mut Map<String, Value>, now_ms: u64) {
    let l = list(s).into_iter().map(|mut d| {
        d.insert("uuid".into(), Value::from(uuid_v4()));
        d.insert("sub".into(), Value::from(new_sub()));
        d
    }).collect();
    set_list(s, l);
    move_path(s, now_ms, None);
}

// -------------------------------------------------------------- devices ----
pub fn clean_name(raw: &str) -> Option<String> {
    let t: String = raw.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let t = t.split_whitespace().collect::<Vec<_>>().join(" ");
    let t: String = t.chars().take(NAME_MAX).collect();
    if t.is_empty() { None } else { Some(t) }
}

pub fn add(s: &mut Map<String, Value>, name: &str, profile: &str) -> Result<String, &'static str> {
    if !PROFILES.iter().any(|p| p.name == profile) { return Err("Unknown profile"); }
    let name = clean_name(name).ok_or("Give the device a name")?;
    let mut l = list(s);
    if l.len() >= MAX_DEVICES { return Err("Too many devices"); }
    let id = new_id();
    l.push(json!({ "id": id, "name": name, "profile": profile, "uuid": uuid_v4(), "sub": new_sub(), "created": now_iso() })
        .as_object().cloned().unwrap_or_default());
    set_list(s, l);
    Ok(id)
}

fn with_device(s: &mut Map<String, Value>, id: &str, f: impl FnOnce(&mut Map<String, Value>)) -> Result<(), &'static str> {
    let mut l = list(s);
    let d = l.iter_mut().find(|d| str_of(d, "id") == id).ok_or("Unknown device")?;
    f(d);
    set_list(s, l);
    Ok(())
}

pub fn rename(s: &mut Map<String, Value>, id: &str, name: &str) -> Result<(), &'static str> {
    let name = clean_name(name).ok_or("Give the device a name")?;
    with_device(s, id, |d| { d.insert("name".into(), Value::from(name)); })
}

pub fn blocks_ads(d: &Map<String, Value>) -> bool { d.get("adblock").and_then(Value::as_bool).unwrap_or(false) }

/// Does this device get in the same way in both states: still there, same UUID, same internal user?
pub fn same_access(a: &Map<String, Value>, b: &Map<String, Value>, id: &str) -> bool {
    let of = |s| list(s).into_iter().find(|d| str_of(d, "id") == id).map(|d| (str_of(&d, "uuid").to_string(), user_for(str_of(&d, "profile"), blocks_ads(&d)).to_string()));
    id == SELFTEST || matches!((of(a), of(b)), (Some(x), Some(y)) if x == y)
}

/// Blocks ads and trackers for one device, or stops doing so. Its open tunnels keep the old setting.
pub fn set_adblock(s: &mut Map<String, Value>, id: &str, on: bool) -> Result<(), &'static str> {
    let l = list(s);
    let d = l.iter().find(|d| str_of(d, "id") == id).ok_or("Unknown device")?;
    if user_for(str_of(d, "profile"), true) == str_of(d, "profile") { return Err("Tor devices are left as they are"); }
    with_device(s, id, |d| { d.insert("adblock".into(), Value::Bool(on)); })
}

/// A new UUID and subscription address for one device (its old link stops working).
pub fn renew(s: &mut Map<String, Value>, id: &str) -> Result<(), &'static str> {
    with_device(s, id, |d| {
        d.insert("uuid".into(), Value::from(uuid_v4()));
        d.insert("sub".into(), Value::from(new_sub()));
    })
}

pub fn remove(s: &mut Map<String, Value>, id: &str) -> Result<(), &'static str> {
    let mut l = list(s);
    let n = l.len();
    l.retain(|d| str_of(d, "id") != id);
    if l.len() == n { return Err("Unknown device"); }
    set_list(s, l);
    Ok(())
}

// ---------------------------------------------------------------- links ----
pub fn label_of(profile: &str) -> &'static str {
    PROFILES.iter().find(|p| p.name == profile).map(|p| p.label).unwrap_or("")
}

pub fn link(s: &Map<String, Value>, d: &Map<String, Value>) -> String {
    crate::config::link(s, str_of(d, "uuid"), str_of(d, "name"))
}

pub fn sub_url(d: &Map<String, Value>) -> String {
    format!("https://{HOST}/s/{}", str_of(d, "sub"))
}

/// The device whose subscription address this is.
pub fn by_sub(s: &Map<String, Value>, token: &str) -> Option<Map<String, Value>> {
    let mut found = None;
    for d in list(s) {
        let sub = str_of(&d, "sub");
        if !sub.is_empty() && crate::auth::same_secret(token, sub) && found.is_none() { found = Some(d.clone()); }
    }
    found
}

/// A subscription answer: the link, base64 encoded, as v2rayN, v2rayNG and Hiddify read it.
pub fn sub_body(link: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(format!("{link}\n"))
}

/// A fingerprint of everything secret the page shows (links and subscription addresses), so it
/// fetches them again only when they change.
pub fn links_id(s: &Map<String, Value>) -> String {
    let mut all: Vec<String> = list(s).iter().map(|d| format!("{}\n{}", link(s, d), sub_url(d))).collect();
    all.push(str_of(s, "wsPath").to_string());
    let d = ring::digest::digest(&ring::digest::SHA256, all.join("\n").as_bytes());
    hex(&d.as_ref()[..6])
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "11111111-2222-4333-8444-555555555555";
    const INT_AUTO: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    const INT_TOR: &str = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";

    fn state() -> Map<String, Value> {
        let mut s = json!({
            "wsPath": "/t/public-path-aaaaaaaaaaaa", "internalPath": "/t/internal-path-bbbbbbbbbb",
            "users": { "auto": INT_AUTO, "warp": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "tor": INT_TOR },
            "devices": [{ "id": "d1", "name": "Phone", "profile": "tor", "uuid": A, "sub": "subtoken-1234567890" }],
        }).as_object().cloned().unwrap();
        migrate(&mut s, 1_000);
        s
    }

    fn vless(uuid: &[u8; 16]) -> Vec<u8> {
        let mut v = vec![0u8];
        v.extend_from_slice(uuid);
        v.extend_from_slice(&[0, 1, 0x01, 0xbb, 1, 1, 1, 1, 1]);
        v
    }

    #[test]
    fn migration_keeps_the_existing_links_working() {
        let mut s = json!({ "wsPath": "/t/old-path-cccccccccccccc", "users": { "auto": A, "warp": INT_AUTO, "tor": INT_TOR } }).as_object().cloned().unwrap();
        migrate(&mut s, 5);
        let l = list(&s);
        assert_eq!(l.len(), 3);
        assert_eq!(l[0]["uuid"], A);
        assert_eq!(l[0]["profile"], "auto");
        assert_eq!(s["internalPath"], "/t/old-path-cccccccccccccc");
        assert_eq!(s["pathRotation"], "off");
        let who = admit(&s, None, &parse_uuid(A).unwrap()).unwrap();
        assert_eq!(who.internal, parse_uuid(A).unwrap());
        // A second run changes nothing.
        let before = s.clone();
        migrate(&mut s, 99);
        assert_eq!(s, before);
    }

    #[test]
    fn early_data_gets_the_internal_uuid_and_unknown_ones_are_refused() {
        let s = state();
        let look = |u: &[u8; 16]| admit(&s, None, u);
        let hdr = b64url(&vless(&parse_uuid(A).unwrap()));
        let (out, who) = rewrite_early(&hdr, &look).unwrap();
        assert_eq!(who.device, "d1");
        let data = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(out).unwrap();
        assert_eq!(&data[1..17], &parse_uuid(INT_TOR).unwrap());
        assert_eq!(&data[17..], &vless(&[0; 16])[17..]);
        // The internal UUID itself is not a device: it never gets in from outside.
        assert!(rewrite_early(&b64url(&vless(&parse_uuid(INT_TOR).unwrap())), &look).is_err());
        assert!(rewrite_early("!!notbase64", &look).is_err());
        assert!(rewrite_early(&b64url(&[0u8; 10]), &look).is_err());
    }

    #[test]
    fn the_switch_changes_only_which_internal_user_a_device_gets() {
        let mut s = state();
        s.get_mut("users").unwrap()["warp-noads"] = "dddddddd-dddd-4ddd-8ddd-dddddddddddd".into();
        assert!(set_adblock(&mut s, "d1", true).is_err());   // a Tor device
        assert!(set_adblock(&mut s, "nope", true).is_err());
        let id = add(&mut s, "Laptop", "warp").unwrap();
        let uuid = list(&s).iter().find(|d| d["id"] == id.as_str()).unwrap()["uuid"].as_str().and_then(parse_uuid).unwrap();
        let links = links_id(&s);
        for (on, first) in [(true, 0xdd), (false, 0xbb)] {
            // A tunnel let in just before the change is not one to keep.
            let before = s.clone();
            set_adblock(&mut s, &id, on).unwrap();
            assert!(!same_access(&before, &s, &id) && same_access(&before, &s, "d1") && same_access(&s, &s, &id));
            assert_eq!(admit(&s, None, &uuid).unwrap().internal[0], first);
        }
        assert_eq!(links_id(&s), links);
    }

    #[test]
    fn a_revoked_or_renewed_device_is_refused() {
        let mut s = state();
        let a = parse_uuid(A).unwrap();
        renew(&mut s, "d1").unwrap();
        assert!(admit(&s, None, &a).is_none());
        let mut s = state();
        let before = s.clone();
        remove(&mut s, "d1").unwrap();
        assert!(admit(&s, None, &a).is_none());
        assert!(!same_access(&before, &s, "d1"));
        assert!(remove(&mut s, "d1").is_err());
    }

    #[test]
    fn the_first_frame_is_rewritten_in_place_under_its_mask() {
        let s = state();
        let look = |u: &[u8; 16]| admit(&s, None, u);
        let mask = [0x12, 0x34, 0x56, 0x78];
        let payload = vless(&parse_uuid(A).unwrap());
        let mut f = vec![0x82, 0x80 | payload.len() as u8];
        f.extend_from_slice(&mask);
        f.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
        assert_eq!(rewrite_first_frame(&mut f[..10].to_vec(), &look), Frame::NeedMore);
        let Frame::Done(who) = rewrite_first_frame(&mut f, &look) else { panic!("not admitted") };
        assert_eq!(who.device, "d1");
        let plain: Vec<u8> = f[6..].iter().enumerate().map(|(i, b)| b ^ mask[i % 4]).collect();
        assert_eq!(&plain[1..17], &parse_uuid(INT_TOR).unwrap());
        assert_eq!(&plain[17..], &payload[17..]);
        // Unmasked, a text frame, or an unknown UUID: refused.
        let mut text = f.clone(); text[0] = 0x81;
        assert_eq!(rewrite_first_frame(&mut text, &look), Frame::Bad);
        let mut unmasked = vec![0x82, payload.len() as u8];
        unmasked.extend_from_slice(&payload);
        assert_eq!(rewrite_first_frame(&mut unmasked, &look), Frame::Bad);
    }

    #[test]
    fn the_self_test_uuid_works_only_while_it_is_set() {
        let s = state();
        let t = [7u8; 16];
        assert_eq!(admit(&s, Some(t), &t).unwrap().device, SELFTEST);
        assert!(admit(&s, None, &t).is_none());
    }

    #[test]
    fn a_scheduled_path_move_keeps_the_old_path_for_its_grace() {
        let mut s = state();
        let old = s["wsPath"].as_str().unwrap().to_string();
        assert!(!rotation_due(&s, 10 * DAY_MS));
        s.insert("pathRotation".into(), Value::from("daily"));
        assert!(rotation_due(&s, 1_000 + DAY_MS));
        assert!(!rotation_due(&s, 1_000 + DAY_MS - 1));
        move_path(&mut s, 2_000, Some(DAY_MS));
        let new = s["wsPath"].as_str().unwrap().to_string();
        assert_ne!(new, old);
        assert!(path_ok(&s, &new, 3_000) && path_ok(&s, &old, 3_000));
        assert!(open_paths(&s, 3_000).contains(&old));
        assert!(!path_ok(&s, &old, 2_000 + DAY_MS));
        assert!(!open_paths(&s, 2_000 + DAY_MS).contains(&old));
        assert!(prev_expired(&s, 2_000 + DAY_MS));
        // The internal path never moves: sing-box is not restarted.
        assert_eq!(s["internalPath"], "/t/internal-path-bbbbbbbbbb");
        // Replacing everything (a leak) leaves no grace for the old path.
        replace_all(&mut s, 5_000);
        assert!(!path_ok(&s, &new, 5_001));
        assert!(s.get("prevWsPath").is_none());
        assert!(admit(&s, None, &parse_uuid(A).unwrap()).is_none());
    }

    #[test]
    fn devices_are_added_named_and_found_by_subscription() {
        let mut s = state();
        assert!(add(&mut s, "Laptop", "nope").is_err());
        assert!(add(&mut s, "  \n ", "warp").is_err());
        let id = add(&mut s, "  My\tLaptop  ", "warp").unwrap();
        let d = list(&s).into_iter().find(|d| d["id"] == id.as_str()).unwrap();
        assert_eq!(d["name"], "My Laptop");
        assert!(open_paths(&s, 0).contains(&format!("/s/{}", d["sub"].as_str().unwrap())));
        assert_eq!(by_sub(&s, d["sub"].as_str().unwrap()).unwrap()["id"], id.as_str());
        assert!(by_sub(&s, "wrong").is_none());
        rename(&mut s, &id, &"x".repeat(80)).unwrap();
        assert_eq!(list(&s).iter().find(|d| d["id"] == id.as_str()).unwrap()["name"].as_str().unwrap().len(), 40);
        let before = links_id(&s);
        renew(&mut s, &id).unwrap();
        assert_ne!(links_id(&s), before);
        while list(&s).len() < MAX_DEVICES { add(&mut s, "n", "auto").unwrap(); }
        assert!(add(&mut s, "one more", "auto").is_err());
    }

    #[test]
    fn a_subscription_is_the_base64_link() {
        let s = state();
        let d = &list(&s)[0];
        let body = base64::engine::general_purpose::STANDARD.decode(sub_body(&link(&s, d))).unwrap();
        let text = String::from_utf8(body).unwrap();
        assert!(text.starts_with(&format!("vless://{A}@vpn.spherein.space:443?")));
        assert!(text.contains("public-path"));
        assert!(text.trim_end().ends_with("Spherein%20%C2%B7%20Phone"));
    }
}
