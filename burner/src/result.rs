//! the result disk is a raw tar written by the guest, so it's hostile input.
//! it's read by a separate burner process running as its own unprivileged user
//! with hard rlimits, one at a time, and only regular files and directories
//! come back. any cap hit or missing exit code makes the whole result invalid.

use std::collections::{BTreeSet, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Component, Path};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::config::Config;
use crate::sys;

pub const RESULT_SIZE: u64 = 256 << 20;
/// the most a clean tar can be: what the parser writes, headers included
pub const CLEAN_SIZE: u64 = RESULT_SIZE + (4 << 20);
pub const LOG_CAP: u64 = 16 << 20;
/// the most a guest's skipped counts are taken at: 1 TiB
const SKIPPED_MAX: u64 = 1 << 40;
/// protocol 3's err.txt: the 64K head and the newest 4 1M chunks
pub const ERR_CAP: u64 = (4 << 20) + (64 << 10);
const MEMBERS: u32 = 20_000;
const PARSE_TIMEOUT: Duration = Duration::from_secs(120);
pub const PARSE_ARG: &str = "__parse-result";

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Meta {
    pub rc: Option<i32>,
    pub problem: Option<String>,
    pub skipped: u64,
    pub fatal: bool,
    /// the guest reported a failure of its own (log capture, result write):
    /// the run fails even if the command succeeded
    #[serde(default)]
    pub guest_error: bool,
    /// the guest init's protocol number, from result/proto
    #[serde(default)]
    pub proto: Option<u32>,
    /// the guest stopped the job at its time limit and still wrote results
    #[serde(default)]
    pub timed_out: bool,
    /// what the guest couldn't set up before the command (input, job), from
    /// result/fail: the command never ran
    #[serde(default)]
    pub fail: Option<String>,
    /// how the command ended when it didn't exit: poweroff or reboot, from
    /// result/ended
    #[serde(default)]
    pub ended: Option<String>,
    /// `shared` when guest init couldn't keep its control state out of the
    /// job's reach (protocol 3 without a mount namespace), from result/ctl
    #[serde(default)]
    pub ctl: Option<String>,
    /// stderr's bytes past err.txt's cap, not kept (protocol 3, split)
    #[serde(default)]
    pub err_skipped: u64,
    /// the image has the burner-guest helper, from result/helper: an
    /// inspector VM can list its files (--report)
    #[serde(default)]
    pub helper: bool,
    /// stdout's and stderr's live views as head left them, the raw lines of
    /// result/live.out and result/live.err, read by [`crate::liveview::parse`]
    #[serde(default)]
    pub out_live: Option<String>,
    #[serde(default)]
    pub err_live: Option<String>,
    /// guest init couldn't put its reboot guard on the job's namespace, or
    /// the guest kernel lets a signal end the held call (result/reboot.off):
    /// a poweroff -f or reboot -f there may have let the job's next command
    /// run on another vcpu
    #[serde(default)]
    pub unguarded: bool,
    /// processes the guest kernel's oom killer killed, from result/oom
    #[serde(default)]
    pub oom_kills: u64,
}

/// reads exactly `left` bytes or fails: a member whose body runs past the end
/// of the disk would otherwise come out short and padded
struct Exact<R> {
    inner: R,
    left: u64,
}

impl<R: Read> Read for Exact<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.left == 0 {
            return Ok(0);
        }
        let want = buf.len().min(self.left.min(usize::MAX as u64) as usize);
        let n = self.inner.read(&mut buf[..want])?;
        if n == 0 {
            return Err(fatal("result cut off inside a file"));
        }
        self.left -= n as u64;
        Ok(n)
    }
}

#[cfg(target_os = "linux")]
const MEM_LIMIT: &[(sys::Resource, u64)] = &[(libc::RLIMIT_AS, 512 << 20)];
/// macOS refuses (EINVAL) any RLIMIT_AS or RLIMIT_DATA below what every process
/// already has reserved, so there the parser runs without a memory cap
#[cfg(target_os = "macos")]
const MEM_LIMIT: &[(sys::Resource, u64)] = &[];

/// what a parse reads: the raw disk a guest left, or a clean tar from the
/// far end of burner -H, which gets the same hostile treatment
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Layout {
    /// result/rc, result/log.txt, out/... and the rest of guest init's names
    Guest,
    /// what the parser makes of one: out/..., log.txt and rc, nothing else
    Clean,
    /// a clean tar from a far end that speaks remote protocol 2: err.txt too
    Clean2,
    /// the inspector VM's disk (--report): result/rc, result/proto and the
    /// file list, nothing else
    Inspect,
}

/// the inspector's file list, result/files, and its end line
pub const FILES_CAP: u64 = 32 << 20;
const FILES_END_CAP: u64 = 4096;
/// the exec listener's lines and end line, and what strays stopped
pub const PROCS_CAP: u64 = 8 << 20;
const STRAYS_CAP: u64 = 64 << 10;

/// where a parse writes what it read: the stdout log, the stderr log, and
/// the clean tar (with err.txt in it when `tar_err`)
pub struct Sinks<'a> {
    pub log: &'a Path,
    pub err: &'a Path,
    pub tar: Option<&'a Path>,
    pub tar_err: bool,
    /// the guest's records for the report (run/report.rs), one json line
    pub report: &'a Path,
}

/// parent side: parse the already-open result disk in a limited child, write the
/// logs and (optionally) a clean tar. as root on linux the child runs as
/// the parser uid of the VM that ran as `vm_uid`
pub fn parse(raw: File, out: &Sinks, cfg: &Config, vm_uid: u32) -> Meta {
    parse_vm(raw, out, cfg, vm_uid, Layout::Guest)
}

/// the inspector VM's disk (--report), its file list to the report's fd.
/// the inspector runs as the job's uid, so its parser is the job's parser uid
pub fn parse_inspect(raw: File, out: &Sinks, cfg: &Config, vm_uid: u32) -> Meta {
    parse_vm(raw, out, cfg, vm_uid, Layout::Inspect)
}

fn parse_vm(raw: File, out: &Sinks, cfg: &Config, vm_uid: u32, layout: Layout) -> Meta {
    #[cfg(target_os = "linux")]
    let ids = match sys::is_root() {
        true => match cfg.helper_uid(vm_uid, crate::config::Helper::Parser) {
            Some(u) => Some((u, u)),
            None => {
                return unreadable(Err(io::Error::other(
                    "the VM's uid is outside jail.uid_base's range",
                )));
            }
        },
        false => None,
    };
    #[cfg(not(target_os = "linux"))]
    let ids = {
        let _ = vm_uid;
        None
    };
    unreadable(parse_inner(raw, out, &cfg.paths.state, layout, ids))
}

/// burner -H: a result tar from the far end, parsed again here before it
/// reaches your tar -x, as you, under the same limits. `dir` is private to
/// you. `v2`: the far end speaks remote protocol 2, and may send err.txt
pub fn recheck(tar: File, out: &Sinks, dir: &Path, v2: bool) -> Meta {
    let layout = if v2 { Layout::Clean2 } else { Layout::Clean };
    unreadable(parse_inner(tar, out, dir, layout, None))
}

fn unreadable(r: io::Result<Meta>) -> Meta {
    match r {
        Ok(m) => m,
        Err(e) => Meta {
            problem: Some(format!("result unreadable ({e})")),
            fatal: true,
            ..Meta::default()
        },
    }
}

/// `ids` is who the child runs as: a uid of its own per VM as root on
/// linux, None to stay the caller (burner -H's client, which is never root,
/// and macOS, which has nobody else to be)
fn parse_inner(
    raw: File,
    sinks: &Sinks,
    state: &Path,
    layout: Layout,
    ids: Option<(u32, u32)>,
) -> io::Result<Meta> {
    let (log, tar_out) = (sinks.log, sinks.tar);
    let cap = match layout {
        Layout::Guest | Layout::Inspect => RESULT_SIZE,
        Layout::Clean | Layout::Clean2 => CLEAN_SIZE,
    };
    if raw.metadata()?.len() > cap {
        return Err(io::Error::other("result disk larger than expected"));
    }
    // one parser at a time keeps the host-side memory budget to one rlimit
    let deadline = Instant::now() + PARSE_TIMEOUT;
    let _lock = sys::Lock::exclusive_until(&state.join("parse.lock"), deadline)?;
    let new = || {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .clone()
    };
    let logf = new().open(log)?;
    let errf = new().open(sinks.err)?;
    let repf = new().open(sinks.report)?;
    let tarf = match tar_out {
        Some(p) => new().open(p)?,
        None => OpenOptions::new().write(true).open("/dev/null")?,
    };
    // staged above 10 so moving them to 3, 4 and 5 in the child can't clobber each other
    let log_fd = sys::dup_above(logf.as_raw_fd(), 10)?;
    let tar_fd = sys::dup_above(tarf.as_raw_fd(), 10)?;
    let err_fd = sys::dup_above(errf.as_raw_fd(), 10)?;
    let rep_fd = sys::dup_above(repf.as_raw_fd(), 10)?;
    let (l, t, e) = (log_fd.as_raw_fd(), tar_fd.as_raw_fd(), err_fd.as_raw_fd());
    let r = rep_fd.as_raw_fd();
    // the running binary itself, not its path: an upgrade while VMs run replaces
    // the file, and the old path would then point at nothing
    let mut cmd = Command::new(sys::self_exe());
    cmd.arg(PARSE_ARG)
        .arg(match (tar_out.is_some(), layout, sinks.tar_err) {
            (false, Layout::Guest, _) => "0",
            (true, Layout::Guest, false) => "1",
            (true, Layout::Guest, true) => "1e",
            (_, Layout::Clean, _) => "2",
            (_, Layout::Clean2, _) => "2e",
            (_, Layout::Inspect, _) => "3",
        })
        .stdin(Stdio::from(raw))
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .env_clear()
        .current_dir("/");
    // a session of its own, so a ctrl-c or ctrl-z meant for burner can't kill
    // or stop it half way through
    sys::own_session(&mut cmd);
    // on macOS burner runs as you and has no other user to switch to: the
    // parser is still its own process under the same rlimits
    if let Some((uid, gid)) = ids {
        cmd.uid(uid).gid(gid);
    }
    // the sandbox only holds the parser to the fds it has, so it gets no others
    #[cfg(target_os = "macos")]
    let fds = sys::open_fds()?;
    // SAFETY: dup2, fcntl, close and setrlimit only, all async-signal-safe
    unsafe {
        cmd.pre_exec(move || {
            sys::dup_to(l, 3)?;
            sys::dup_to(t, 4)?;
            sys::dup_to(e, 5)?;
            sys::dup_to(r, 6)?;
            #[cfg(target_os = "macos")]
            sys::close_strays(&fds, &[3, 4, 5, 6]);
            sys::limit_child(MEM_LIMIT)?;
            sys::limit_child(&[
                (libc::RLIMIT_CPU, 30),
                (libc::RLIMIT_FSIZE, RESULT_SIZE + (8 << 20)),
                (libc::RLIMIT_CORE, 0),
                (libc::RLIMIT_NOFILE, 16),
                (libc::RLIMIT_NPROC, 0),
            ])
        });
    }
    let mut child = sys::spawn(&mut cmd)?;
    drop((logf, tarf, errf, repf, log_fd, tar_fd, err_fd, rep_fd));
    let status = loop {
        if let Some(s) = child.try_wait()? {
            break s;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::other("parser timed out"));
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let mut out = String::new();
    if let Some(mut so) = child.stdout.take() {
        so.by_ref().take(64 << 10).read_to_string(&mut out)?;
    }
    if !status.success() {
        return Err(io::Error::other("parser failed"));
    }
    accept_meta(&out)
}

/// the parser's answer, taken as hostile as the guest bytes it read: rc in
/// range, problem short and without controls, fail and ended one word each
pub fn accept_meta(out: &str) -> io::Result<Meta> {
    let mut meta: Meta =
        serde_json::from_str(out).map_err(|_| io::Error::other("parser gave no answer"))?;
    meta.rc = meta.rc.filter(|rc| (0..=255).contains(rc));
    meta.problem = meta.problem.map(|p| {
        p.chars()
            .take(300)
            .map(|c| if c.is_control() { '?' } else { c })
            .collect()
    });
    let word = |f: String| {
        f.chars()
            .filter(char::is_ascii_lowercase)
            .take(16)
            .collect()
    };
    meta.fail = meta.fail.map(word);
    meta.ended = meta.ended.map(word);
    meta.ctl = meta.ctl.map(word);
    let line = |l: String| l.chars().take(32).collect();
    meta.out_live = meta.out_live.map(line);
    meta.err_live = meta.err_live.map(line);
    // the guest's counts of what it didn't keep: never more than a VM can
    // write in its time, so no sum with them can overflow
    meta.skipped = meta.skipped.min(SKIPPED_MAX);
    meta.err_skipped = meta.err_skipped.min(SKIPPED_MAX);
    if meta.rc.is_none() && !meta.fatal {
        meta.fatal = true;
        meta.problem
            .get_or_insert_with(|| "the VM gave no exit code".into());
    }
    if meta.fatal {
        meta.rc = None;
    }
    Ok(meta)
}

/// child side: fd 0 the raw tar, fd 3 the log, fd 4 the clean tar, fd 5
/// stderr's log, fd 6 the report's records. refuses to run as root or with anything else wired to those
/// fds. `mode` is 0 (no tar out), 1 (a guest's disk), 1e (and err.txt in the
/// tar), 2 (a clean tar from burner -H's far end) or 2e (one that may have
/// err.txt)
pub fn child_main(mode: &str) -> ExitCode {
    let (emit, layout, tar_err) = match mode {
        "0" => (false, Layout::Guest, false),
        "1" => (true, Layout::Guest, false),
        "1e" => (true, Layout::Guest, true),
        "2" => (true, Layout::Clean, false),
        "2e" => (true, Layout::Clean2, true),
        "3" => (false, Layout::Inspect, false),
        _ => return ExitCode::from(2),
    };
    // SAFETY: geteuid has no preconditions
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("burner: {PARSE_ARG} is internal and never runs as root");
        return ExitCode::from(2);
    }
    // the file type of an fd: regular or char device, None for anything else
    let kind = |fd: i32| -> Option<(libc::mode_t, u64)> {
        // SAFETY: zeroed stat is a valid out-parameter; fstat on any int is safe
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd, &mut st) } != 0 {
            return None;
        }
        let k = st.st_mode & libc::S_IFMT;
        (k == libc::S_IFREG || k == libc::S_IFCHR).then_some((k, st.st_size as u64))
    };
    let (src_kind, tar_kind) = (kind(0), kind(4));
    let src_len = match (src_kind, kind(3), tar_kind, kind(5), kind(6)) {
        (
            Some((libc::S_IFREG, len)),
            Some((libc::S_IFREG, _)),
            Some(_),
            Some((libc::S_IFREG, _)),
            Some((libc::S_IFREG, _)),
        ) => len,
        _ => {
            eprintln!("burner: {PARSE_ARG} is internal, run by burner run");
            return ExitCode::from(2);
        }
    };
    let tar_is_null = tar_kind.is_some_and(|(k, _)| k == libc::S_IFCHR);
    if tar_is_null && emit {
        return ExitCode::from(2);
    }
    // everything that needs more than the fds themselves happens before the
    // sandbox goes on: the checks above, and the keys every HashSet is seeded from
    let _ = std::collections::hash_map::RandomState::new();
    if let Err(e) = confine() {
        eprintln!("burner: {e}");
        return ExitCode::from(2);
    }
    // SAFETY: checked above that these are open files we were handed
    let (src, logf, tarf, errf, repf) = unsafe {
        (
            File::from_raw_fd(0),
            File::from_raw_fd(3),
            OwnedFd::from_raw_fd(4),
            File::from_raw_fd(5),
            File::from_raw_fd(6),
        )
    };
    let tarf = File::from(tarf);
    let mut meta = Meta::default();
    let mut out = emit.then(|| {
        tar::Builder::new(Capped {
            f: tarf,
            cap: RESULT_SIZE + (4 << 20),
            n: 0,
        })
    });
    let mut src = src;
    let logs = Logs {
        log: logf,
        err: errf,
        tar_err,
    };
    let mut guest = Guest::default();
    if let Err(e) = prescan(&mut src, src_len)
        .and_then(|()| walk_guest(src, logs, out.as_mut(), &mut meta, layout, &mut guest))
    {
        meta.problem = Some(e.to_string());
        meta.guest_error = false;
        meta.fatal = true;
    }
    let report = guest.report();
    if !report.is_empty() {
        let mut repf = repf;
        let _ = serde_json::to_writer(&mut repf, &report);
    }
    if let Some(b) = out
        && b.into_inner().is_err()
    {
        meta.problem
            .get_or_insert_with(|| "result too large to return".into());
        meta.fatal = true;
    }
    println!("{}", serde_json::to_string(&meta).unwrap_or_default());
    ExitCode::SUCCESS
}

/// what the parser child gives up before it reads a byte the guest wrote.
/// no user of its own to run as on macOS, so a sandbox with no rights past
/// the fds it was handed keeps a parser bug away from your files and the
/// net. on linux it's a user of its own as root (parse_inner) and under a
/// syscall allowlist either way, the -H client's recheck included
fn confine() -> Result<(), String> {
    #[cfg(target_os = "macos")]
    crate::macnet::sandbox::apply(crate::macnet::sandbox::NOTHING).map_err(|e| e.to_string())?;
    #[cfg(target_os = "linux")]
    crate::seccomp::install(&mut parser_filter(std::process::id()))
        .map_err(|e| format!("the parser's syscall filter: {e}"))?;
    Ok(())
}

/// linux: the parser's syscalls, all of them. it reads and seeks the tar on
/// fd 0, writes its answer to 1, the log to 3, the clean tar to 4, stderr's
/// log to 5 and the report's records to 6, and closes what it was handed.
/// anything else kills it, and the run reads a parser that failed: the
/// result is invalid
#[cfg(target_os = "linux")]
pub fn parser_filter(pid: u32) -> Vec<libc::sock_filter> {
    use crate::seccomp::{BASE, Filter};
    Filter::new()
        .plain(BASE)
        .arg_in(libc::SYS_read, 0, &[0])
        .arg_in(libc::SYS_lseek, 0, &[0])
        .arg_in(libc::SYS_write, 0, &[1, 2, 3, 4, 5, 6])
        .arg_in(libc::SYS_writev, 0, &[1])
        .arg_in(libc::SYS_close, 0, &[0, 1, 3, 4, 5, 6])
        // a debug build's std asks F_GETFD of an fd before it closes it
        .arg_in(libc::SYS_fcntl, 1, &[libc::F_GETFD as u32])
        .arg_in(libc::SYS_tgkill, 0, &[pid])
        .no_exec_memory()
        .build()
}

fn fatal(msg: &str) -> io::Error {
    io::Error::other(msg.to_string())
}

/// a first pass over the raw headers before the tar crate sees them: only the
/// entry types busybox tar writes, small long-name and pax records, a bounded
/// number of headers, and every size in range. the crate would otherwise load
/// extension records and sparse maps before any of burner's limits apply
pub fn prescan(src: &mut (impl Read + Seek), len: u64) -> io::Result<()> {
    // a guest's disk is never over RESULT_SIZE, a clean tar never over this
    let len = len.min(CLEAN_SIZE);
    let (mut off, mut headers) = (0u64, 0u32);
    let mut h = [0u8; 512];
    while off + 512 <= len {
        src.seek(SeekFrom::Start(off))?;
        src.read_exact(&mut h)?;
        if h.iter().all(|&b| b == 0) {
            break; // end of archive
        }
        headers += 1;
        if headers > MEMBERS * 3 {
            return Err(fatal("result has too many headers"));
        }
        let size = octal(&h[124..136]).ok_or_else(|| fatal("result header has a bad size"))?;
        let max = match h[156] {
            b'0' | 0 | b'7' => RESULT_SIZE,
            b'1' | b'2' | b'3' | b'4' | b'5' | b'6' => 0,
            b'L' | b'K' => 4096,
            b'x' => 64 << 10,
            t => {
                return Err(fatal(&format!(
                    "result has a tar entry of type {:?}",
                    t as char
                )));
            }
        };
        if size > max {
            return Err(fatal("result has an oversized tar header"));
        }
        // a pax record can override the next member's size, which would make this
        // pass and the tar crate disagree about where members start
        if h[156] == b'x' {
            let mut rec = vec![0u8; size as usize];
            src.read_exact(&mut rec)?;
            if rec
                .split(|&b| b == b'\n')
                .any(|l| l.windows(6).any(|w| w == b" size="))
            {
                return Err(fatal("result has a pax size override"));
            }
        }
        off = size
            .div_ceil(512)
            .checked_mul(512)
            .and_then(|b| off.checked_add(512 + b))
            .filter(|o| *o <= len)
            .ok_or_else(|| fatal("result tar runs past the end of the disk"))?;
    }
    src.seek(SeekFrom::Start(0))?;
    Ok(())
}

/// a tar size field: octal digits, padded with spaces or NULs. base-256 sizes
/// are only needed past 8G and get refused
fn octal(f: &[u8]) -> Option<u64> {
    let s = std::str::from_utf8(f)
        .ok()?
        .trim_matches(|c| c == ' ' || c == '\0');
    if s.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(s, 8).ok()
}

/// the parse's logs: stdout's, stderr's, and whether err.txt goes in the
/// clean tar too
pub struct Logs<L, E> {
    pub log: L,
    pub err: E,
    pub tar_err: bool,
}

pub fn walk<W: Write>(
    src: impl Read,
    logf: impl Write,
    out: Option<&mut tar::Builder<W>>,
    meta: &mut Meta,
) -> io::Result<()> {
    let logs = Logs {
        log: logf,
        err: io::sink(),
        tar_err: false,
    };
    walk_layout(src, logs, out, meta, Layout::Guest)
}

/// a clean tar's names as the guest's: rc and log.txt are what result/rc
/// and result/log.txt became, out/... stays, and err.txt from a far end that
/// speaks remote protocol 2. anything else isn't one
fn from_clean(name: &str, dir: bool, v2: bool) -> Option<String> {
    match name {
        "rc" | "log.txt" if !dir => Some(format!("result/{name}")),
        "err.txt" if !dir && v2 => Some("result/err.txt".into()),
        n if n == "out" || n.starts_with("out/") => Some(n.to_string()),
        _ => None,
    }
}

/// what the walk keeps of guest init's records for the report
#[derive(Default)]
struct Guest {
    services: Option<Vec<u8>>,
    services_cut: bool,
    t0: Option<f64>,
    procs: Option<Vec<u8>>,
    procs_end: Option<Vec<u8>>,
    strays: Option<Vec<u8>>,
    user: Option<String>,
    files: Option<Vec<u8>>,
    files_end: Option<Vec<u8>>,
    files_unread: Option<Vec<u8>>,
}

impl Guest {
    fn report(&self) -> crate::run::report::GuestReport {
        use crate::run::{records, report};
        let mut r = match &self.services {
            Some(s) => report::services(s, self.t0, self.services_cut),
            None => report::GuestReport {
                services_cut: self.services_cut,
                ..Default::default()
            },
        };
        // exec events only when the listener ran (--report): its end line or
        // its lines are there
        if self.procs.is_some() || self.procs_end.is_some() {
            let uid = if self.user.as_deref() == Some("burner") {
                1000
            } else {
                0
            };
            r.processes = Some(records::processes(
                self.procs.as_deref().unwrap_or_default(),
                self.procs_end.as_deref(),
                self.strays.as_deref(),
                &r,
                uid,
            ));
        }
        if self.files.is_some() || self.files_end.is_some() {
            r.files = Some(records::files_in(
                self.files.as_deref().unwrap_or_default(),
                self.files_end.as_deref(),
                self.files_unread.as_deref(),
            ));
        }
        r
    }
}

/// a member's body, up to `cap`; `cut` says whether it was longer
fn read_capped(e: &mut impl Read, size: u64, cap: u64) -> io::Result<(Vec<u8>, bool)> {
    let mut buf = Vec::new();
    Exact {
        inner: e,
        left: size,
    }
    .take(cap)
    .read_to_end(&mut buf)?;
    Ok((buf, size > cap))
}

/// the only names an inspector's disk has
fn inspect_name(name: &str, dir: bool) -> bool {
    match name {
        "result" => dir,
        "result/rc"
        | "result/proto"
        | "result/files"
        | "result/files.end"
        | "result/files.unread" => !dir,
        _ => false,
    }
}

pub fn walk_layout<W: Write>(
    src: impl Read,
    logs: Logs<impl Write, impl Write>,
    out: Option<&mut tar::Builder<W>>,
    meta: &mut Meta,
    layout: Layout,
) -> io::Result<()> {
    walk_guest(src, logs, out, meta, layout, &mut Guest::default())
}

fn walk_guest<W: Write>(
    src: impl Read,
    logs: Logs<impl Write, impl Write>,
    mut out: Option<&mut tar::Builder<W>>,
    meta: &mut Meta,
    layout: Layout,
    guest: &mut Guest,
) -> io::Result<()> {
    let Logs {
        log: mut logf,
        err: mut errf,
        tar_err,
    } = logs;
    let mut ar = tar::Archive::new(BufReader::with_capacity(1 << 16, src));
    let (mut count, mut total, mut logged, mut erred) = (0u32, 0u64, 0u64, 0u64);
    let (mut seen, mut files) = (BTreeSet::new(), HashSet::new());
    for e in ar
        .entries()
        .map_err(|e| fatal(&format!("result unreadable ({e})")))?
    {
        let mut e = e.map_err(|e| fatal(&format!("result unreadable ({e})")))?;
        count += 1;
        if count > MEMBERS {
            return Err(fatal("result has too many entries"));
        }
        let kind = e.header().entry_type();
        if !(kind.is_file() || kind.is_dir()) {
            continue;
        }
        let Some(mut name) = clean_name(&e.path()?) else {
            meta.problem = Some("result had unsafe entries, dropped".into());
            meta.guest_error = false;
            continue;
        };
        if layout == Layout::Inspect && !inspect_name(&name, kind.is_dir()) {
            return Err(fatal("result has an entry burner doesn't write"));
        }
        if matches!(layout, Layout::Clean | Layout::Clean2) {
            name = from_clean(&name, kind.is_dir(), layout == Layout::Clean2)
                .ok_or_else(|| fatal("result has an entry burner doesn't write"))?;
        }
        // twice the same path, or a file where another entry needs a directory,
        // can't be unpacked as one tree: not a result burner hands back
        if !seen.insert(name.clone()) {
            return Err(fatal(&format!("result has {name} twice")));
        }
        // every name is in `seen`, so what sits under a file is found there
        // too: no set of every prefix of every name
        let under = format!("{name}/");
        let has_child = seen
            .range::<str, _>((
                std::ops::Bound::Included(under.as_str()),
                std::ops::Bound::Unbounded,
            ))
            .next()
            .is_some_and(|n| n.starts_with(&under));
        if name
            .match_indices('/')
            .any(|(i, _)| files.contains(&name[..i]))
            || (kind.is_file() && has_child)
        {
            return Err(fatal(&format!(
                "result has {name} both as a file and a directory"
            )));
        }
        if kind.is_file() {
            files.insert(name.clone());
        }
        let mtime = e.header().mtime().unwrap_or(0).min(1 << 33);
        if kind.is_dir() {
            if let Some(b) = out.as_deref_mut()
                && (name == "out" || name.starts_with("out/"))
            {
                let mut h = header(tar::EntryType::Directory, 0o755, 0, mtime);
                b.append_data(&mut h, &name, io::empty())?;
            }
            continue;
        }
        let size = e.size();
        total = total
            .checked_add(size)
            .filter(|t| *t <= RESULT_SIZE)
            .ok_or_else(|| fatal("result over the size cap"))?;
        match name.as_str() {
            "result/rc" if size <= 8 => meta.rc = read_small(&mut e)?.trim().parse().ok(),
            "result/proto" if size <= 8 => meta.proto = read_small(&mut e)?.trim().parse().ok(),
            "result/timed_out" => meta.timed_out = true,
            "result/fail" if size <= 16 => meta.fail = Some(read_small(&mut e)?.trim().to_string()),
            "result/ended" if size <= 16 => {
                meta.ended = Some(read_small(&mut e)?.trim().to_string())
            }
            "result/ctl" if size <= 16 => meta.ctl = Some(read_small(&mut e)?.trim().to_string()),
            "result/log_skipped" if size <= 20 => {
                meta.skipped = read_small(&mut e)?.trim().parse().unwrap_or(0)
            }
            "result/err_skipped" if size <= 20 => {
                meta.err_skipped = read_small(&mut e)?.trim().parse().unwrap_or(0)
            }
            // the report's records: only a guest's disk has them
            "result/t0" if size <= 32 && layout == Layout::Guest => {
                guest.t0 = crate::run::report::t0_of(&read_small(&mut e)?)
            }
            "result/services_cut" if layout == Layout::Guest => guest.services_cut = true,
            "result/live.out" if size <= 32 && layout == Layout::Guest => {
                meta.out_live = Some(read_lossy(&mut e)?)
            }
            "result/live.err" if size <= 32 && layout == Layout::Guest => {
                meta.err_live = Some(read_lossy(&mut e)?)
            }
            "result/reboot.off" if layout == Layout::Guest => meta.unguarded = true,
            "result/oom" if size <= 20 && layout == Layout::Guest => {
                meta.oom_kills = read_small(&mut e)?.trim().parse().unwrap_or(0)
            }
            "result/helper" if size <= 8 && layout == Layout::Guest => {
                meta.helper = read_small(&mut e)?.trim() == "yes"
            }
            "result/user" if size <= 16 && layout == Layout::Guest => {
                guest.user = Some(read_small(&mut e)?.trim().to_string())
            }
            "result/procs" if layout == Layout::Guest => {
                guest.procs = Some(read_capped(&mut e, size, PROCS_CAP)?.0)
            }
            "result/procs.end" if layout == Layout::Guest => {
                guest.procs_end = Some(read_capped(&mut e, size, 4096)?.0)
            }
            "result/strays" if layout == Layout::Guest => {
                // a list cut here ends in a line no row reads as: incomplete
                let (mut b, cut) = read_capped(&mut e, size, STRAYS_CAP)?;
                if cut {
                    b.extend_from_slice(b"\nMORE\n");
                }
                guest.strays = Some(b)
            }
            // the file list is only ever the inspector's: a job's own disk
            // can't carry one
            "result/files" if layout == Layout::Inspect => {
                guest.files = Some(read_capped(&mut e, size, FILES_CAP)?.0)
            }
            "result/files.end" if layout == Layout::Inspect => {
                guest.files_end = Some(read_capped(&mut e, size, FILES_END_CAP)?.0)
            }
            // the image's scratch dirs, which the list can't see
            "result/files.unread" if layout == Layout::Inspect => {
                guest.files_unread = Some(read_capped(&mut e, size, FILES_END_CAP)?.0)
            }
            "result/services" if layout == Layout::Guest => {
                let cap = crate::run::report::SERVICES_CAP;
                let mut buf = Vec::new();
                Exact {
                    inner: &mut e,
                    left: size,
                }
                .take(cap)
                .read_to_end(&mut buf)?;
                guest.services_cut |= size > cap;
                guest.services = Some(buf);
            }
            "result/err.txt" => {
                erred = erred
                    .checked_add(size)
                    .filter(|l| *l <= ERR_CAP)
                    .ok_or_else(|| fatal("stderr over the cap"))?;
                let mut buf = Vec::with_capacity(size as usize);
                Exact {
                    inner: &mut e,
                    left: size,
                }
                .read_to_end(&mut buf)?;
                errf.write_all(&buf)?;
                if let Some(b) = out.as_deref_mut().filter(|_| tar_err) {
                    let mut h = header(tar::EntryType::Regular, 0o644, size, mtime);
                    b.append_data(&mut h, "err.txt", buf.as_slice())?;
                }
            }
            "result/error" if size <= 1000 => {
                let said = read_small(&mut e)?.trim().to_string();
                // burner's own note on the result stays what it was
                if meta.problem.is_none() {
                    meta.problem = Some(said);
                    meta.guest_error = true;
                }
            }
            "result/log.txt" => {
                logged = logged
                    .checked_add(size)
                    .filter(|l| *l <= LOG_CAP)
                    .ok_or_else(|| fatal("log over the cap"))?;
                let mut buf = Vec::with_capacity(size as usize);
                Exact {
                    inner: &mut e,
                    left: size,
                }
                .read_to_end(&mut buf)?;
                logf.write_all(&buf)?;
                if let Some(b) = out.as_deref_mut() {
                    let mut h = header(tar::EntryType::Regular, 0o644, size, mtime);
                    b.append_data(&mut h, "log.txt", buf.as_slice())?;
                }
            }
            n if n.starts_with("out/") => {
                if let Some(b) = out.as_deref_mut() {
                    let mode = if e.header().mode().unwrap_or(0) & 0o111 != 0 {
                        0o755
                    } else {
                        0o644
                    };
                    let mut h = header(tar::EntryType::Regular, mode, size, mtime);
                    b.append_data(
                        &mut h,
                        n,
                        Exact {
                            inner: &mut e,
                            left: size,
                        },
                    )?;
                }
            }
            _ => {}
        }
        if name == "result/rc"
            && let (Some(b), Some(rc)) = (out.as_deref_mut(), meta.rc)
        {
            let body = format!("{rc}\n");
            let mut h = header(tar::EntryType::Regular, 0o644, body.len() as u64, mtime);
            b.append_data(&mut h, "rc", body.as_bytes())?;
        }
    }
    errf.flush()?;
    logf.flush()
}

/// read_small for a line that's parsed strictly after: bytes that aren't
/// utf-8 make it unreadable there, not the whole result
fn read_lossy(e: &mut impl Read) -> io::Result<String> {
    let mut b = Vec::new();
    e.take(1024).read_to_end(&mut b)?;
    Ok(String::from_utf8_lossy(&b).into_owned())
}

fn read_small(e: &mut impl Read) -> io::Result<String> {
    let mut s = String::new();
    e.take(1024).read_to_string(&mut s)?;
    Ok(s)
}

fn header(kind: tar::EntryType, mode: u32, size: u64, mtime: u64) -> tar::Header {
    let mut h = tar::Header::new_gnu();
    h.set_entry_type(kind);
    h.set_mode(mode);
    h.set_size(size);
    h.set_mtime(mtime);
    h
}

/// a relative path made only of normal parts, or None
fn clean_name(p: &Path) -> Option<String> {
    let mut parts = Vec::new();
    for c in p.components() {
        match c {
            Component::Normal(s) => parts.push(s.to_str()?),
            Component::CurDir => {}
            _ => return None,
        }
    }
    let name = parts.join("/");
    (!name.is_empty() && name.len() <= 1024).then_some(name)
}

struct Capped {
    f: File,
    cap: u64,
    n: u64,
}

impl Write for Capped {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.n += b.len() as u64;
        if self.n > self.cap {
            return Err(io::Error::other("output cap"));
        }
        self.f.write(b)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.f.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(
            clean_name(Path::new("out/a/b.txt")).as_deref(),
            Some("out/a/b.txt")
        );
        assert_eq!(
            clean_name(Path::new("./result/rc")).as_deref(),
            Some("result/rc")
        );
        assert_eq!(clean_name(Path::new("../x")), None);
        assert_eq!(clean_name(Path::new("out/../../x")), None);
        assert_eq!(clean_name(Path::new("/etc/passwd")), None);
        assert_eq!(clean_name(Path::new(".")), None);
    }

    fn tar_of(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        for (name, body) in entries {
            let mut h = tar::Header::new_ustar();
            h.set_size(body.len() as u64);
            h.set_mode(0o644);
            b.append_data(&mut h, name, *body).unwrap();
        }
        b.into_inner().unwrap()
    }

    #[test]
    fn parser_answers() {
        let m = accept_meta(r#"{"rc":300,"problem":"a\u001b]0;x\u0007b","skipped":0,"fatal":false,"fail":"in put\n"}"#).unwrap();
        // an rc out of range is no rc, and no rc is fatal
        assert_eq!((m.rc, m.fatal), (None, true));
        assert_eq!(m.problem.as_deref(), Some("a?]0;x?b"));
        assert_eq!(m.fail.as_deref(), Some("input"));
        let m = accept_meta(r#"{"rc":3,"problem":null,"skipped":0,"fatal":true}"#).unwrap();
        assert_eq!(m.rc, None);
        assert!(accept_meta("not json").is_err());
        let m = accept_meta(r#"{"rc":0,"problem":null,"skipped":18446744073709551615,"fatal":false,"err_skipped":18446744073709551615}"#).unwrap();
        assert_eq!((m.skipped, m.err_skipped), (SKIPPED_MAX, SKIPPED_MAX));
    }

    fn walk_bytes(bytes: &[u8]) -> io::Result<Meta> {
        let mut meta = Meta::default();
        let mut src = io::Cursor::new(bytes);
        prescan(&mut src, bytes.len() as u64)?;
        walk(
            src,
            io::sink(),
            None::<&mut tar::Builder<Vec<u8>>>,
            &mut meta,
        )?;
        Ok(meta)
    }

    #[test]
    fn a_dropped_entry_note_is_not_the_guests_error() {
        let mut b = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_ustar();
        h.set_size(4);
        h.set_mode(0o644);
        b.append_data(&mut h, "result/error", &b"boom"[..]).unwrap();
        // a name the tar crate won't write: set by hand
        let mut h = tar::Header::new_ustar();
        h.as_old_mut().name[..4].copy_from_slice(b"../x");
        h.set_size(1);
        h.set_mode(0o644);
        h.set_cksum();
        b.append(&h, &b"y"[..]).unwrap();
        let m = walk_bytes(&b.into_inner().unwrap()).unwrap();
        assert_eq!(
            m.problem.as_deref(),
            Some("result had unsafe entries, dropped")
        );
        assert!(!m.guest_error);
    }

    #[cfg(target_os = "linux")]
    fn peak_kib() -> u64 {
        let s = std::fs::read_to_string("/proc/self/status").unwrap();
        let l = s.lines().find(|l| l.starts_with("VmHWM:")).unwrap();
        l.split_whitespace().nth(1).unwrap().parse().unwrap()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn deep_names_cost_no_memory_per_level() {
        let deep = "a/".repeat(500);
        let names: Vec<String> = (0..2000).map(|i| format!("out/u{i}/{deep}f")).collect();
        let entries: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), &b""[..])).collect();
        let tar = tar_of(&entries);
        let before = peak_kib();
        walk_bytes(&tar).unwrap();
        let grew = peak_kib().saturating_sub(before);
        assert!(grew < 100 << 10, "{grew} KiB");
    }

    #[test]
    fn result_trees() {
        let ok = walk_bytes(&tar_of(&[("result/rc", b"3\n"), ("out/a/b", b"x")])).unwrap();
        assert_eq!(ok.rc, Some(3));
        assert!(walk_bytes(&tar_of(&[("out/a", b"x"), ("out/a/b", b"y")])).is_err());
        assert!(walk_bytes(&tar_of(&[("out/a/b", b"y"), ("out/a", b"x")])).is_err());
        assert!(walk_bytes(&tar_of(&[("out/a", b"x"), ("out/a", b"y")])).is_err());
        let err = walk_bytes(&tar_of(&[("result/rc", b"0\n"), ("result/error", b"boom")])).unwrap();
        assert!(err.guest_error);
        let fail = walk_bytes(&tar_of(&[
            ("result/rc", b"125\n"),
            ("result/fail", b"input\n"),
        ]))
        .unwrap();
        assert_eq!((fail.rc, fail.fail.as_deref()), (Some(125), Some("input")));
        assert_eq!((ok.fail, ok.ended), (None, None));
        let off = walk_bytes(&tar_of(&[
            ("result/rc", b"125\n"),
            ("result/ended", b"poweroff\n"),
        ]))
        .unwrap();
        assert_eq!(
            (off.rc, off.ended.as_deref()),
            (Some(125), Some("poweroff"))
        );
        let big = walk_bytes(&tar_of(&[("result/ended", &[b'a'; 17])])).unwrap();
        assert_eq!(big.ended, None);
        let ctl = walk_bytes(&tar_of(&[
            ("result/rc", b"0\n"),
            ("result/ctl", b"shared\n"),
        ]))
        .unwrap();
        assert_eq!(ctl.ctl.as_deref(), Some("shared"));
        let big = walk_bytes(&tar_of(&[("result/ctl", &[b'a'; 17])])).unwrap();
        assert_eq!(big.ctl, None);
        // a reboot(2) the guard couldn't hold
        let ug = walk_bytes(&tar_of(&[
            ("result/rc", b"125\n"),
            ("result/ended", b"reboot\n"),
            ("result/reboot.off", b"unguarded\n"),
        ]))
        .unwrap();
        assert!(ug.unguarded && !ok.unguarded && !off.unguarded);
        // the guest's oom kills, a count or nothing
        let oom = |b: &[u8]| {
            walk_bytes(&tar_of(&[("result/rc", b"137\n"), ("result/oom", b)]))
                .unwrap()
                .oom_kills
        };
        assert_eq!(oom(b"2\n"), 2);
        assert_eq!(oom(b"lots\n"), 0);
        assert_eq!(oom(&[b'9'; 21]), 0);
        assert_eq!(ok.oom_kills, 0);
        // a poweroff -f that killed both captures, stderr's after its live
        // view failed: the helper's states are all that says so
        let cut = walk_bytes(&tar_of(&[
            ("result/rc", b"125\n"),
            ("result/ended", b"poweroff\n"),
            ("result/helper", b"yes\n"),
            ("result/error", b"stderr capture failed\n"),
            ("result/live.out", b"complete\n"),
            ("result/live.err", b"failed 3\n"),
            ("result/err.txt", b"err"),
        ]))
        .unwrap();
        assert!(cut.guest_error && cut.helper);
        assert_eq!(cut.out_live.as_deref(), Some("complete\n"));
        assert_eq!(cut.err_live.as_deref(), Some("failed 3\n"));
        assert_eq!(cut.problem.as_deref(), Some("stderr capture failed"));
        assert!(off.out_live.is_none() && off.err_live.is_none());
        // one past its size, or not utf-8, is no state: it reads as open
        let odd = walk_bytes(&tar_of(&[
            ("result/rc", b"0\n"),
            ("result/live.out", &[b'x'; 33]),
            ("result/live.err", b"complete\xff\n"),
        ]))
        .unwrap();
        assert!(odd.out_live.is_none());
        assert_eq!(
            crate::liveview::parse(odd.err_live.as_deref().unwrap()).view,
            crate::liveview::View::Open
        );
        let m = accept_meta(
            r#"{"rc":0,"problem":null,"skipped":0,"fatal":false,"ctl":"sha red\u001b"}"#,
        )
        .unwrap();
        assert_eq!(m.ctl.as_deref(), Some("shared"));
    }

    fn with_type(t: tar::EntryType, size: u64) -> Vec<u8> {
        let mut h = tar::Header::new_gnu();
        h.set_path("out/x").unwrap();
        h.set_entry_type(t);
        h.set_size(size);
        h.set_cksum();
        let mut v = h.as_bytes().to_vec();
        v.resize(512 + size.div_ceil(512) as usize * 512 + 1024, 0);
        v
    }

    #[test]
    fn prescan_types() {
        assert!(walk_bytes(&with_type(tar::EntryType::GNUSparse, 0)).is_err());
        assert!(walk_bytes(&with_type(tar::EntryType::XGlobalHeader, 10)).is_err());
        assert!(walk_bytes(&with_type(tar::EntryType::GNULongName, 100_000)).is_err());
        assert!(walk_bytes(&with_type(tar::EntryType::Regular, 10)).is_ok());
        // a long name, as busybox tar writes it
        let long = format!("out/{}", "d/".repeat(80) + "f");
        let mut b = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_gnu();
        h.set_size(1);
        b.append_data(&mut h, &long, &b"z"[..]).unwrap();
        assert!(walk_bytes(&b.into_inner().unwrap()).is_ok());
    }

    #[test]
    fn pax_size_override() {
        let mut b = tar::Builder::new(Vec::new());
        b.append_pax_extensions([("size", &b"5"[..])]).unwrap();
        let mut h = tar::Header::new_ustar();
        h.set_size(1);
        b.append_data(&mut h, "out/x", &b"z"[..]).unwrap();
        assert!(walk_bytes(&b.into_inner().unwrap()).is_err());
        // a pax record without a size (long names, mtimes) still passes
        let mut b = tar::Builder::new(Vec::new());
        b.append_pax_extensions([("mtime", &b"1700000000.5"[..])])
            .unwrap();
        let mut h = tar::Header::new_ustar();
        h.set_size(1);
        b.append_data(&mut h, "out/x", &b"z"[..]).unwrap();
        assert!(walk_bytes(&b.into_inner().unwrap()).is_ok());
    }

    fn walk_clean(bytes: &[u8]) -> io::Result<(Meta, Vec<u8>)> {
        let mut meta = Meta::default();
        let mut src = io::Cursor::new(bytes);
        prescan(&mut src, bytes.len() as u64)?;
        let mut b = tar::Builder::new(Vec::new());
        let logs = Logs {
            log: io::sink(),
            err: io::sink(),
            tar_err: false,
        };
        walk_layout(src, logs, Some(&mut b), &mut meta, Layout::Clean)?;
        Ok((meta, b.into_inner()?))
    }

    fn names_in(tar: &[u8]) -> Vec<String> {
        tar::Archive::new(tar)
            .entries()
            .unwrap()
            .map(|e| e.unwrap().path().unwrap().display().to_string())
            .collect()
    }

    #[test]
    fn clean_layout() {
        // what the parser writes from a guest's disk parses again to the same
        let mut b = tar::Builder::new(Vec::new());
        let mut meta = Meta::default();
        let guest = tar_of(&[
            ("out/a/b", b"x"),
            ("result/log.txt", b"log"),
            ("result/rc", b"3\n"),
        ]);
        walk(io::Cursor::new(&guest), io::sink(), Some(&mut b), &mut meta).unwrap();
        let clean = b.into_inner().unwrap();
        assert_eq!(names_in(&clean), ["out/a/b", "log.txt", "rc"]);
        let (m, again) = walk_clean(&clean).unwrap();
        assert_eq!(m.rc, Some(3));
        assert_eq!(names_in(&again), names_in(&clean));
        // the guest's names aren't clean ones, nor is anything else
        for bad in [
            &[("result/rc", &b"0\n"[..])][..],
            &[("etc/passwd", b"x")],
            &[("rc", b"0\n"), ("result/error", b"boom")],
        ] {
            assert!(walk_clean(&tar_of(bad)).is_err(), "{:?}", bad[0].0);
        }
        // every hostile shape the guest layout refuses, in the clean one
        assert!(walk_clean(&tar_of(&[("out/a", b"x"), ("out/a/b", b"y")])).is_err());
        assert!(walk_clean(&tar_of(&[("out/a", b"x"), ("out/a", b"y")])).is_err());
        assert!(walk_clean(&tar_of(&[("rc", b"1\n"), ("rc", b"0\n")])).is_err());
        let mut dots = walk_clean(&tar_of(&[("rc", b"0\n")])).unwrap();
        assert_eq!(dots.0.rc, Some(0));
        // a name the tar crate wouldn't write, put in the header by hand
        let mut b = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_ustar();
        h.as_old_mut().name[..11].copy_from_slice(b"out/../../x");
        h.set_size(1);
        h.set_mode(0o644);
        h.set_cksum();
        b.append(&h, &b"y"[..]).unwrap();
        let mut h = tar::Header::new_ustar();
        h.set_size(2);
        b.append_data(&mut h, "rc", &b"0\n"[..]).unwrap();
        dots = walk_clean(&b.into_inner().unwrap()).unwrap();
        assert_eq!(names_in(&dots.1), ["rc"], "unsafe names dropped");
        let full = tar_of(&[("log.txt", &[b'a'; 4000])]);
        assert!(walk_clean(&full[..512 + 1000]).is_err());
        let mut link = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::Symlink);
        h.set_size(0);
        link.append_link(&mut h, "out/l", "/etc/passwd").unwrap();
        let (_, t) = walk_clean(&link.into_inner().unwrap()).unwrap();
        assert!(names_in(&t).is_empty(), "links never come out");
        let (_, t) = walk_clean(&with_type(tar::EntryType::Char, 0)).unwrap();
        assert!(names_in(&t).is_empty(), "nor devices");
        assert!(walk_clean(&with_type(tar::EntryType::GNUSparse, 0)).is_err());
        let mut pax = tar::Builder::new(Vec::new());
        pax.append_pax_extensions([("size", &b"5"[..])]).unwrap();
        let mut h = tar::Header::new_ustar();
        h.set_size(1);
        pax.append_data(&mut h, "out/x", &b"z"[..]).unwrap();
        assert!(walk_clean(&pax.into_inner().unwrap()).is_err());
    }

    fn walk_logs(
        bytes: &[u8],
        layout: Layout,
        tar_err: bool,
    ) -> io::Result<(Meta, Vec<u8>, Vec<u8>)> {
        let mut meta = Meta::default();
        let mut src = io::Cursor::new(bytes);
        prescan(&mut src, bytes.len() as u64)?;
        let (mut err, mut b) = (Vec::new(), tar::Builder::new(Vec::new()));
        let logs = Logs {
            log: io::sink(),
            err: &mut err,
            tar_err,
        };
        walk_layout(src, logs, Some(&mut b), &mut meta, layout)?;
        Ok((meta, err, b.into_inner()?))
    }

    #[test]
    fn stderr_log() {
        let guest = tar_of(&[
            ("result/rc", b"0\n"),
            ("result/log.txt", b"out"),
            ("result/err.txt", b"err"),
            ("result/err_skipped", b"7\n"),
        ]);
        let (m, err, t) = walk_logs(&guest, Layout::Guest, true).unwrap();
        assert_eq!((err.as_slice(), m.err_skipped), (&b"err"[..], 7));
        assert_eq!(names_in(&t), ["rc", "log.txt", "err.txt"]);
        // not in the tar unless asked (a -H client on remote protocol 1)
        let (_, err, t) = walk_logs(&guest, Layout::Guest, false).unwrap();
        assert_eq!(err, b"err");
        assert_eq!(names_in(&t), ["rc", "log.txt"]);
        // a clean tar with err.txt is only remote protocol 2's
        let clean = tar_of(&[("log.txt", b"out"), ("err.txt", b"e"), ("rc", b"0\n")]);
        assert!(walk_logs(&clean, Layout::Clean, false).is_err());
        let (m, err, t) = walk_logs(&clean, Layout::Clean2, true).unwrap();
        assert_eq!((m.rc, err.as_slice()), (Some(0), &b"e"[..]));
        assert_eq!(names_in(&t), ["log.txt", "err.txt", "rc"]);
        // one byte over the cap fails the result
        let big = vec![b'e'; ERR_CAP as usize + 1];
        let over = tar_of(&[("result/rc", b"0\n"), ("result/err.txt", &big)]);
        assert!(walk_logs(&over, Layout::Guest, false).is_err());
        let at = vec![b'e'; ERR_CAP as usize];
        let fits = tar_of(&[("result/rc", b"0\n"), ("result/err.txt", &at)]);
        assert!(walk_logs(&fits, Layout::Guest, false).is_ok());
        let long = tar_of(&[("result/rc", b"0\n"), ("result/err_skipped", &[b'1'; 21])]);
        assert_eq!(
            walk_logs(&long, Layout::Guest, false)
                .unwrap()
                .0
                .err_skipped,
            0
        );
    }

    #[test]
    fn cut_off_body() {
        let full = tar_of(&[("result/log.txt", &[b'a'; 4000])]);
        // header plus part of the body: the member claims more than the disk has
        assert!(walk_bytes(&full[..512 + 1000]).is_err());
    }
}
