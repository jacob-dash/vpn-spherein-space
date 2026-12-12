// Generated from auth-spherein-space/clients/rust/sphere_build.rs. Do not edit in place: change the canonical file and run npm run clients:sync there.
// sphere-build: build-script half of the build identity (the run-time half is build_info() in sphere_kit.rs).
// One canonical copy in rust/sphere_build.rs, vendored by clients:sync next to sphere_kit.rs. It is not a module:
// an app's build.rs pulls it in with include!, so it has no inner attributes, no `use` lines and only std.
//
//     // build.rs
//     include!("src/sphere_build.rs");
//     fn main() {
//         sphere_build_emit();
//     }
//
//   sphere_build_emit()            runs git in the crate folder and sets SPHERE_BUILD for the compiler as
//                                  {"commit","dirty","built_at"} JSON (built_at = now, UTC), read by option_env! in
//                                  build_info(). Nothing when git or the repo is missing. A SPHERE_BUILD already in
//                                  the environment (an image build) is left to option_env! as it is.
//   sphere_build_emit_for(dir)     the same, naming the repo at dir instead of the crate's own folder
//   sphere_build_json(dir)         that JSON for a folder, or None
//   sphere_build_utc(secs)         ISO 8601 UTC for Unix seconds, by hand (no chrono in build scripts)
//
// Git runs with core.autocrlf=true and core.filemode=false, so a CRLF checkout or a 9p mount's file modes do not
// count as changes. The script reruns when HEAD, the index, the current branch ref or src/ change.

pub fn sphere_build_emit() {
    let dir = std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| ".".into()));
    sphere_build_emit_for(&dir);
}

// The same for a repo folder other than the crate's own, e.g. when the crate folder holds a nested .git that is not
// the repo the build should name (the noo panel's T3 checkpoint repo).
pub fn sphere_build_emit_for(dir: &std::path::Path) {
    println!("cargo:rerun-if-env-changed=SPHERE_BUILD");
    if std::env::var("SPHERE_BUILD").map(|v| !v.is_empty()).unwrap_or(false) {
        return;
    }
    let crate_dir = std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| ".".into()));
    let Some((git_dir, common)) = sphere_build_git_dirs(dir) else {
        return;
    };
    let mut watch = vec![git_dir.join("HEAD"), git_dir.join("index"), common.join("packed-refs"), crate_dir.join("src")];
    let head = std::fs::read_to_string(git_dir.join("HEAD")).unwrap_or_default();
    if let Some(name) = head.trim().strip_prefix("ref:") {
        // A branch with no commit yet has no ref file: watch its folder until the first commit makes one.
        let r = common.join(name.trim());
        watch.push(if r.exists() { r } else { r.parent().map(|p| p.to_path_buf()).unwrap_or(r) });
    }
    for path in watch {
        // A missing path would make cargo rerun the script on every build.
        if path.exists() {
            println!("cargo:rerun-if-changed={}", path.display());
        }
    }
    if let Some(json) = sphere_build_json(dir) {
        println!("cargo:rustc-env=SPHERE_BUILD={json}");
    }
}

pub fn sphere_build_json(dir: &std::path::Path) -> Option<String> {
    let commit = sphere_build_git(dir, &["rev-parse", "HEAD"])?.trim().to_ascii_lowercase();
    if !((commit.len() == 40 || commit.len() == 64) && commit.bytes().all(|b| b.is_ascii_hexdigit())) {
        return None;
    }
    let dirty = match sphere_build_git(dir, &["status", "--porcelain", "--untracked-files=no"]) {
        Some(out) if out.trim().is_empty() => "false",
        Some(_) => "true",
        None => "null",
    };
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let built_at = sphere_build_utc(now);
    Some(format!(r#"{{"commit":"{commit}","dirty":{dirty},"built_at":"{built_at}"}}"#))
}

// stdout of one git command, or None on failure or after 2 s.
fn sphere_build_git(dir: &std::path::Path, args: &[&str]) -> Option<String> {
    use std::io::Read;
    let mut child = std::process::Command::new("git")
        .args(["-c", "core.autocrlf=true", "-c", "core.filemode=false"])
        .args(args)
        .current_dir(dir)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;
    let mut out = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = out.read_to_end(&mut buf);
        buf
    });
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if std::time::Instant::now() < deadline => std::thread::sleep(std::time::Duration::from_millis(10)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };
    let buf = reader.join().ok()?;
    if !status.success() {
        return None;
    }
    String::from_utf8(buf).ok()
}

// (git dir, common dir) for the repo holding `start`: .git may be a folder, or a file naming the real one (worktrees,
// submodules), and may sit in any parent folder.
fn sphere_build_git_dirs(start: &std::path::Path) -> Option<(std::path::PathBuf, std::path::PathBuf)> {
    let mut cur = Some(start);
    while let Some(d) = cur {
        let dot = d.join(".git");
        if dot.is_dir() {
            return Some((dot.clone(), dot));
        }
        if dot.is_file() {
            let text = std::fs::read_to_string(&dot).ok()?;
            let rel = text.lines().find_map(|l| l.strip_prefix("gitdir:"))?.trim().to_string();
            let git_dir = d.join(rel);
            let common = match std::fs::read_to_string(git_dir.join("commondir")) {
                Ok(c) => git_dir.join(c.trim()),
                Err(_) => git_dir.clone(),
            };
            return git_dir.is_dir().then_some((git_dir, common));
        }
        cur = d.parent();
    }
    None
}

pub fn sphere_build_utc(secs: u64) -> String {
    // Days to civil date (H. Hinnant's algorithm).
    let z = (secs / 86_400) as i64 + 719_468;
    let rem = secs % 86_400;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + if month <= 2 { 1 } else { 0 };
    format!("{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z", rem / 3_600, rem % 3_600 / 60, rem % 60)
}
