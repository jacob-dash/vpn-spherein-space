// Everything that differs between Windows and Linux: how a child is started and tied to the
// panel's life, how a leftover from an earlier run is found and ended, file names and the
// default data folder.
//
//   Windows: sing-box, Tor and the remote-test client go into a kill-on-close job object, so
//            they end with the panel however it ends. A checked binary is held open with a
//            share mode that forbids writes, renames and deletes until it has started.
//   Linux:   each child gets its own process group and PR_SET_PDEATHSIG(SIGKILL), so it dies
//            with the panel (also on SIGKILL of the panel); a deliberate kill signals the whole
//            group. A checked binary is started through its open descriptor
//            (/proc/self/fd/N), so the bytes that run are the bytes that were hashed, even if
//            the path is swapped in between. Leftovers are found through /proc/<pid>/exe.
use std::fs;
use std::process::{Child, Command};

/// The path separator the panel writes into its paths and configs.
pub const SEP: char = if cfg!(windows) { '\\' } else { '/' };
/// Where curl's output goes when only its timing matters.
pub const NULL_DEVICE: &str = if cfg!(windows) { "NUL" } else { "/dev/null" };
/// ".exe" on Windows, "" elsewhere.
pub const EXE: &str = std::env::consts::EXE_SUFFIX;

/// A relative path from bin.sha256 or the code (always written with '/') in this OS's form.
pub fn native(rel: &str) -> String {
    if cfg!(windows) { rel.replace('/', "\\") } else { rel.to_string() }
}

/// The live data folder when SPHERE_VPN_DATA is not set.
pub fn default_data() -> String {
    #[cfg(windows)]
    {
        let base = std::env::var("LOCALAPPDATA").ok().filter(|v| !v.is_empty()).unwrap_or_else(|| ".".into());
        format!("{}\\sphere-vpn", base.replace('/', "\\").trim_end_matches('\\'))
    }
    #[cfg(not(windows))]
    {
        // systemd's StateDirectory= sets STATE_DIRECTORY (colon separated if there are several).
        std::env::var("STATE_DIRECTORY").ok()
            .and_then(|v| v.split(':').next().map(str::to_string))
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "/var/lib/sphere/vpn".into())
            .trim_end_matches('/').to_string()
    }
}

/// The curl the probes run.
pub fn curl_exe() -> String {
    #[cfg(windows)]
    { format!("{}\\System32\\curl.exe", std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into())) }
    #[cfg(not(windows))]
    { std::env::var("SPHERE_VPN_CURL").ok().filter(|v| !v.is_empty()).unwrap_or_else(|| "curl".into()) }
}

/// Files the panel creates (state.json holds every secret) are for its own user only.
pub fn private_files() {
    #[cfg(unix)]
    unsafe { libc::umask(0o077); }
}

/// Opens a binary for its integrity check, in the way that keeps it from changing until the
/// returned handle is dropped (Windows) or lets it be started through the handle (Linux).
pub fn open_for_check(file: &str) -> std::io::Result<fs::File> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 1;
        fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).open(file)
    }
    #[cfg(not(windows))]
    { fs::OpenOptions::new().read(true).open(file) }
}

/// A program the panel runs and waits for (curl, sing-box's key generator): no window on
/// Windows; on Linux it dies with the thread that started it.
pub fn prepare(cmd: &mut Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(NO_WINDOW);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let parent = std::process::id() as libc::pid_t;
        unsafe {
            cmd.pre_exec(move || {
                #[cfg(target_os = "linux")]
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong, 0, 0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                // The panel may have died before the prctl took effect.
                if libc::getppid() != parent { libc::_exit(1); }
                Ok(())
            });
        }
    }
}

/// The command that starts the binary `exe` that was just checked through `checked`.
pub fn pinned_command(exe: &str, checked: &fs::File) -> Command {
    #[cfg(windows)]
    {
        let _ = checked;   // held by the caller until the process has started
        let mut c = Command::new(exe);
        prepare(&mut c);
        c
    }
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        use std::os::unix::process::CommandExt;
        // The descriptor is close-on-exec; the kernel opens /proc/self/fd/N before it closes
        // such descriptors, so this runs exactly the inode that was hashed.
        let mut c = Command::new(format!("/proc/self/fd/{}", checked.as_raw_fd()));
        c.arg0(exe);
        let parent = std::process::id() as libc::pid_t;
        unsafe {
            c.pre_exec(move || {
                // Its own process group, so a deliberate kill also ends anything it started.
                if libc::setpgid(0, 0) != 0 { return Err(std::io::Error::last_os_error()); }
                #[cfg(target_os = "linux")]
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong, 0, 0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::getppid() != parent { libc::_exit(1); }
                Ok(())
            });
        }
        c
    }
}

// ------------------------------------------------------------------- job ----
#[cfg(windows)]
mod win {
    use std::ffi::c_void;

    #[link(name = "kernel32")]
    extern "system" {
        pub fn TerminateProcess(handle: *mut c_void, code: u32) -> i32;
        pub fn CreateJobObjectW(attrs: *mut c_void, name: *const u16) -> *mut c_void;
        pub fn SetInformationJobObject(job: *mut c_void, class: i32, info: *const c_void, len: u32) -> i32;
        pub fn AssignProcessToJobObject(job: *mut c_void, process: *mut c_void) -> i32;
        pub fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
        pub fn QueryFullProcessImageNameW(process: *mut c_void, flags: u32, name: *mut u16, size: *mut u32) -> i32;
        pub fn CloseHandle(handle: *mut c_void) -> i32;
    }

    #[repr(C)]
    #[derive(Default)]
    pub struct BasicLimit {
        pub per_process_user_time: i64,
        pub per_job_user_time: i64,
        pub limit_flags: u32,
        pub min_working_set: usize,
        pub max_working_set: usize,
        pub active_process_limit: u32,
        pub affinity: usize,
        pub priority_class: u32,
        pub scheduling_class: u32,
    }
    #[repr(C)]
    #[derive(Default)]
    pub struct ExtendedLimit {
        pub basic: BasicLimit,
        pub io: [u64; 6],
        pub process_memory_limit: usize,
        pub job_memory_limit: usize,
        pub peak_process_memory: usize,
        pub peak_job_memory: usize,
    }
    pub const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x2000;
    pub const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION: i32 = 9;
}

/// The kill-on-close job (Windows). Linux needs none: every pinned child carries
/// PR_SET_PDEATHSIG, so this returns a marker that is never used.
pub fn make_job() -> Result<Option<usize>, String> {
    #[cfg(windows)]
    unsafe {
        use std::ffi::c_void;
        use win::*;
        let job = CreateJobObjectW(std::ptr::null_mut(), std::ptr::null());
        if job.is_null() { return Err(std::io::Error::last_os_error().to_string()); }
        let mut info = ExtendedLimit::default();
        info.basic.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ok = SetInformationJobObject(job, JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
            &info as *const ExtendedLimit as *const c_void, std::mem::size_of::<ExtendedLimit>() as u32);
        if ok == 0 { let e = std::io::Error::last_os_error().to_string(); CloseHandle(job); return Err(e); }
        Ok(Some(job as usize))
    }
    #[cfg(not(windows))]
    { Ok(None) }
}

pub fn into_job(job: Option<usize>, child: &Child) -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        if let Some(j) = job {
            if unsafe { win::AssignProcessToJobObject(j as *mut std::ffi::c_void, child.as_raw_handle()) } == 0 {
                return Err(std::io::Error::last_os_error().to_string());
            }
        }
        Ok(())
    }
    #[cfg(not(windows))]
    { let _ = (job, child); Ok(()) }
}

/// What kill_child needs to end a running child later: its handle (Windows) or PID (Linux).
pub fn child_token(child: &Child) -> usize {
    #[cfg(windows)]
    { use std::os::windows::io::AsRawHandle; child.as_raw_handle() as usize }
    #[cfg(not(windows))]
    { child.id() as usize }
}

/// Ends a running child on purpose (its supervisor still owns and reaps it).
pub fn kill_child(token: usize) {
    #[cfg(windows)]
    unsafe { win::TerminateProcess(token as *mut std::ffi::c_void, 1); }
    #[cfg(unix)]
    unsafe {
        let pid = token as libc::pid_t;
        // The child leads its own group (pinned_command); fall back to the PID alone.
        if pid > 0 && libc::killpg(pid, libc::SIGKILL) != 0 { libc::kill(pid, libc::SIGKILL); }
    }
}

/// The program a PID runs now, or None (gone, or not ours to look at).
pub fn exe_of(pid: u32) -> Option<String> {
    #[cfg(windows)]
    unsafe {
        use win::*;
        const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() { return None; }
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) != 0;
        CloseHandle(h);
        ok.then(|| String::from_utf16_lossy(&buf[..len as usize]))
    }
    #[cfg(not(windows))]
    {
        let p = fs::read_link(format!("/proc/{pid}/exe")).ok()?;
        let s = p.to_string_lossy().into_owned();
        Some(s.strip_suffix(" (deleted)").map(str::to_string).unwrap_or(s))
    }
}

/// Ends a process from an earlier run, but only if that PID still runs `exe` (a PID can be
/// reused). True when it was ended.
pub fn end_leftover(pid: u32, exe: &str) -> bool {
    let Some(name) = exe_of(pid) else { return false };
    let same = if cfg!(windows) { name.eq_ignore_ascii_case(exe) } else { name == exe };
    if !same { return false; }
    #[cfg(windows)]
    unsafe {
        use win::*;
        const PROCESS_TERMINATE: u32 = 0x0001;
        let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if h.is_null() { return false; }
        let ok = TerminateProcess(h, 1) != 0;
        CloseHandle(h);
        ok
    }
    #[cfg(unix)]
    unsafe {
        let p = pid as libc::pid_t;
        if libc::getpgid(p) == p { libc::killpg(p, libc::SIGKILL); }
        libc::kill(p, libc::SIGKILL) == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn the_job_struct_has_the_windows_size() {
        assert_eq!(std::mem::size_of::<win::ExtendedLimit>(), if cfg!(target_pointer_width = "64") { 144 } else { 112 });
    }

    #[test]
    fn relative_paths_take_this_os_separator() {
        let n = native("tor/pluggable_transports/lyrebird");
        if cfg!(windows) { assert_eq!(n, "tor\\pluggable_transports\\lyrebird"); } else { assert_eq!(n, "tor/pluggable_transports/lyrebird"); }
    }

    // A leftover is ended only while its PID still runs the recorded program.
    #[cfg(target_os = "linux")]
    #[test]
    fn leftovers_are_ended_only_when_the_exe_matches() {
        let sleep = ["/usr/bin/sleep", "/bin/sleep"].into_iter().find(|p| std::path::Path::new(p).exists()).unwrap();
        let real = fs::canonicalize(sleep).unwrap().to_string_lossy().into_owned();
        let mut child = Command::new(sleep).arg("30").spawn().unwrap();
        assert_eq!(exe_of(child.id()).as_deref(), Some(real.as_str()));
        assert!(!end_leftover(child.id(), "/usr/bin/not-sleep"));
        assert!(child.try_wait().unwrap().is_none());
        assert!(end_leftover(child.id(), &real));
        let status = child.wait().unwrap();
        assert!(!status.success());
    }

    // The checked binary is what runs, in its own process group, and a deliberate kill ends it.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_pinned_child_runs_from_its_checked_descriptor() {
        let sleep = ["/usr/bin/sleep", "/bin/sleep"].into_iter().find(|p| std::path::Path::new(p).exists()).unwrap();
        let real = fs::canonicalize(sleep).unwrap().to_string_lossy().into_owned();
        let f = open_for_check(&real).unwrap();
        let mut child = pinned_command(&real, &f).arg("30").spawn().unwrap();
        drop(f);
        let pid = child.id();
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert_eq!(exe_of(pid).as_deref(), Some(real.as_str()));
        assert_eq!(unsafe { libc::getpgid(pid as libc::pid_t) }, pid as libc::pid_t);
        kill_child(child_token(&child));
        assert!(!child.wait().unwrap().success());
    }
}
