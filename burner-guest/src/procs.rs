//! `procs OUT`: the exec listener for --report. guest init starts it as root
//! before the job, in the VM's first pid namespace, and stops it with
//! SIGTERM after the job. it listens on the kernel's proc connector and
//! writes one line per exec and per exit of a listed process:
//!
//! - `X T PID PPID UID EXE ARG...` for an exec
//! - `Q PID CODE` when a listed process exits
//!
//! and at the end OUT.end with `END started=N listed=N not_listed=N lost=N
//! secs=S`. names and args are hex, so no byte the job picks can break a
//! line. none of it is trusted on the host: a root job can exec anything
//! with any argv, so this is only the guest's word

// the parsing and formatting below is plain code tested everywhere, the
// socket loop is linux only
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::ffi::OsString;
use std::process::ExitCode;
use std::time::Duration;

/// exec lines written at most; execs past it are only counted
pub const LISTED_MAX: usize = 20_000;
/// OUT stays under this
pub const FILE_MAX: u64 = 8 << 20;
/// raw cmdline bytes read per process
pub const CMDLINE_MAX: u64 = 1024;
/// longer exe paths than a page aren't something /proc gives, so they're
/// treated as unknown rather than cut
const EXE_MAX: usize = 4096;
/// flush after this many lines, and at least once a second
const FLUSH_LINES: usize = 64;

const PROC_EVENT_EXEC: u32 = 0x0000_0002;
const PROC_EVENT_EXIT: u32 = 0x8000_0000;
const CN_IDX_PROC: u32 = 1;
const CN_VAL_PROC: u32 = 1;
const PROC_CN_MCAST_LISTEN: u32 = 1;
const NLMSG_DONE: u16 = 3;

// the kernel's structs, as the connector sends and takes them. host order,
// which is little-endian on both arches burner ships

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct NlMsgHdr {
    len: u32,
    kind: u16,
    flags: u16,
    seq: u32,
    pid: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CbId {
    idx: u32,
    val: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CnMsg {
    id: CbId,
    seq: u32,
    ack: u32,
    len: u16,
    flags: u16,
}

/// the one message we send: nlmsghdr, cn_msg, then the op
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct ListenMsg {
    nl: NlMsgHdr,
    cn: CnMsg,
    op: u32,
}

const NL_LEN: usize = std::mem::size_of::<NlMsgHdr>();
const CN_LEN: usize = std::mem::size_of::<CnMsg>();
/// proc_event: what, cpu, timestamp_ns, then the union
const EV_HEAD: usize = 16;

/// the events this listener cares about
#[derive(Debug, PartialEq)]
pub enum Event {
    /// pid, monotonic ns
    Exec(i32, u64),
    /// pid, the raw wait status
    Exit(i32, u32),
}

/// lowercase hex of the bytes
pub fn hex(b: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push(D[(x >> 4) as usize] as char);
        s.push(D[(x & 15) as usize] as char);
    }
    s
}

/// seconds with exactly 3 decimals
pub fn secs(d: Duration) -> String {
    format!("{}.{:03}", d.as_secs(), d.subsec_millis())
}

/// the exit code a shell would show for a wait status: the code for a
/// normal exit, 128 + the signal for a kill
pub fn wait_code(status: u32) -> u32 {
    if status & 0x7f == 0 {
        status >> 8
    } else {
        128 + (status & 0x7f)
    }
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_ne_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

/// the events in one datagram. a datagram can hold more than one netlink
/// message, so it walks them by nlmsg_len. anything short, of another
/// connector, or a thread's (pid != tgid) is left out
pub fn parse(buf: &[u8]) -> Vec<Event> {
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(len) = u32_at(buf, at) {
        let len = len as usize;
        if len < NL_LEN || at + len > buf.len() {
            break;
        }
        if let Some(e) = parse_one(&buf[at..at + len]) {
            out.push(e);
        }
        // messages are 4-byte aligned
        at += (len + 3) & !3;
    }
    out
}

fn parse_one(m: &[u8]) -> Option<Event> {
    if u16_at(m, 4)? != NLMSG_DONE {
        return None;
    }
    let cn = NL_LEN;
    if u32_at(m, cn)? != CN_IDX_PROC || u32_at(m, cn + 4)? != CN_VAL_PROC {
        return None;
    }
    let data_len = u16_at(m, cn + 16)? as usize;
    let ev = m.get(cn + CN_LEN..cn + CN_LEN + data_len)?;
    let what = u32_at(ev, 0)?;
    let ts = u64_at(ev, 8)?;
    let pid = u32_at(ev, EV_HEAD)? as i32;
    let tgid = u32_at(ev, EV_HEAD + 4)? as i32;
    // a thread's exec or exit is the same process's, so only the leader's
    if pid != tgid {
        return None;
    }
    match what {
        PROC_EVENT_EXEC => Some(Event::Exec(pid, ts)),
        PROC_EVENT_EXIT => Some(Event::Exit(pid, u32_at(ev, EV_HEAD + 8)?)),
        _ => None,
    }
}

/// argv from /proc/PID/cmdline: split on NUL, where the NUL that ends the
/// last arg doesn't start another one
pub fn split_cmdline(b: &[u8]) -> Vec<&[u8]> {
    if b.is_empty() {
        return Vec::new();
    }
    let b = b.strip_suffix(&[0]).unwrap_or(b);
    b.split(|c| *c == 0).collect()
}

/// PPid and the real uid from /proc/PID/status
pub fn parse_status(b: &[u8]) -> (Option<i32>, Option<u32>) {
    let mut ppid = None;
    let mut uid = None;
    for l in b.split(|c| *c == b'\n') {
        let Ok(l) = std::str::from_utf8(l) else {
            continue;
        };
        if let Some(v) = l.strip_prefix("PPid:") {
            ppid = v.split_whitespace().next().and_then(|n| n.parse().ok());
        } else if let Some(v) = l.strip_prefix("Uid:") {
            uid = v.split_whitespace().next().and_then(|n| n.parse().ok());
        }
    }
    (ppid, uid)
}

/// NSpid from /proc/PID/status: its pid in each pid namespace from the one
/// the reader's /proc is for down to its own
pub fn parse_nspid(b: &[u8]) -> Vec<i32> {
    b.split(|c| *c == b'\n')
        .find_map(|l| l.strip_prefix(b"NSpid:"))
        .and_then(|v| std::str::from_utf8(v).ok())
        .map(|v| v.split_whitespace().map_while(|n| n.parse().ok()).collect())
        .unwrap_or_default()
}

/// with --job-ns: when the job's own pid namespace is there. it starts with
/// its pid 1's exec, before anything in it can run, and ends with that pid
/// 1's exit, which the kernel sends after it has stopped every process in
/// it, letting none in after. so no exec before or after can be the job's:
/// they're guest init's own, which one already gone when it's read can't be
/// told apart from
#[derive(Debug, Default)]
pub struct JobNs {
    /// pid 1 of the job's namespace, as this one numbers it
    init: Option<i32>,
    over: bool,
}

impl JobNs {
    /// an exec outside the listener's own namespace, with its NSpid. the
    /// first one one level down that is its namespace's pid 1 is the job's:
    /// guest init makes only that one, and a namespace the job makes is
    /// further down
    pub fn exec(&mut self, pid: i32, nspid: &[i32]) {
        if self.init.is_none() && !self.over && nspid == [pid, 1] {
            self.init = Some(pid);
        }
    }

    pub fn exit(&mut self, pid: i32) {
        if self.init == Some(pid) {
            self.over = true;
        }
    }

    pub fn over(&self) -> bool {
        self.over
    }

    /// the job's pid 1 has come: from its exec on, until it's over, an exec
    /// can be the job's
    pub fn seen(&self) -> bool {
        self.init.is_some()
    }
}

/// what /proc had on a process right after its exec
#[derive(Debug, Default, PartialEq)]
pub struct Exec {
    pub ppid: Option<i32>,
    pub uid: Option<u32>,
    pub exe: Option<Vec<u8>>,
    pub cmdline: Vec<u8>,
}

fn dash<T: ToString>(v: Option<T>) -> String {
    v.map_or_else(|| "-".to_string(), |v| v.to_string())
}

/// `X T PID PPID UID EXE ARG...\n`. an empty arg is `=`, so every field
/// has at least one character and a split on spaces gives them all back
pub fn x_line(t: Duration, pid: i32, e: &Exec) -> String {
    let mut s = format!(
        "X {} {pid} {} {} {}",
        secs(t),
        dash(e.ppid),
        dash(e.uid),
        e.exe.as_deref().map_or_else(|| "-".to_string(), hex)
    );
    for a in split_cmdline(&e.cmdline) {
        s.push(' ');
        if a.is_empty() {
            s.push('=');
        } else {
            s.push_str(&hex(a));
        }
    }
    s.push('\n');
    s
}

/// `Q PID CODE\n`
pub fn q_line(pid: i32, status: u32) -> String {
    format!("Q {pid} {}\n", wait_code(status))
}

/// the counts at the end
#[derive(Debug, Default, PartialEq)]
pub struct Counts {
    pub started: u64,
    pub listed: u64,
    pub not_listed: u64,
    pub lost: u64,
}

pub fn end_line(c: &Counts, d: Duration) -> String {
    format!(
        "END started={} listed={} not_listed={} lost={} secs={}\n",
        c.started,
        c.listed,
        c.not_listed,
        c.lost,
        secs(d)
    )
}

/// OUT with `.end` on it
fn end_path(out: &OsString) -> OsString {
    let mut p = out.clone();
    p.push(".end");
    p
}

fn usage() -> ExitCode {
    eprintln!("usage: burner-guest procs [--job-ns] OUT");
    ExitCode::from(2)
}

#[cfg(not(target_os = "linux"))]
pub fn main(_args: &[OsString]) -> ExitCode {
    eprintln!("burner-guest: linux only");
    ExitCode::from(2)
}

#[cfg(target_os = "linux")]
pub fn main(args: &[OsString]) -> ExitCode {
    // --job-ns: the job has a pid namespace of its own, and execs in this
    // one (guest init's own tools) aren't the job's
    let (job_ns, args) = match args {
        [f, rest @ ..] if f == "--job-ns" => (true, rest),
        a => (false, a),
    };
    let [out] = args else {
        return usage();
    };
    linux::run(out, job_ns)
}

#[cfg(target_os = "linux")]
pub(crate) mod linux {
    use super::*;
    use std::collections::HashSet;
    use std::ffi::OsStr;
    use std::fs::{File, OpenOptions};
    use std::io::{BufWriter, Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::OpenOptionsExt;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Instant;

    /// set by SIGTERM and SIGINT, read by the loop between polls
    static STOP: AtomicBool = AtomicBool::new(false);

    extern "C" fn on_signal(_: libc::c_int) {
        STOP.store(true, Ordering::Relaxed);
    }

    /// no SA_RESTART, so a signal wakes poll at once with EINTR. the poll
    /// timeout is the backstop for one that lands just before poll
    fn catch_signals() {
        // SAFETY: the handler only stores to an atomic, which is
        // async-signal-safe, and the sigaction struct is zeroed then filled
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = on_signal as *const () as libc::sighandler_t;
            libc::sigemptyset(&mut sa.sa_mask);
            libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
            libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
        }
    }

    /// create or truncate, 0600, and never through a symlink
    pub(crate) fn create(path: &OsStr) -> std::io::Result<File> {
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
    }

    pub(crate) fn write_end(out: &OsString, line: &str) {
        if let Ok(mut f) = create(&end_path(out)) {
            let _ = f.write_all(line.as_bytes());
        }
    }

    fn mono_ns() -> u64 {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: clock_gettime writes the timespec we own
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
        ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
    }

    fn nl_addr(pid: u32, groups: u32) -> libc::sockaddr_nl {
        // SAFETY: sockaddr_nl is plain data, all zero is valid
        let mut a: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        a.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        a.nl_pid = pid;
        a.nl_groups = groups;
        a
    }

    /// the connector socket, bound to the proc group and listening, or the
    /// word for the step that failed
    fn open_socket() -> Result<OwnedFd, &'static str> {
        // SAFETY: plain socket syscalls on an fd we own and structs that
        // outlive each call
        unsafe {
            let fd = libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
                libc::NETLINK_CONNECTOR,
            );
            if fd < 0 {
                return Err("socket");
            }
            let fd = OwnedFd::from_raw_fd(fd);
            // a big buffer so a burst of execs fits while we read /proc.
            // FORCE needs CAP_NET_ADMIN, the plain one is capped by rmem_max
            let size: libc::c_int = 4 << 20;
            let sp = &size as *const libc::c_int as *const libc::c_void;
            let sl = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            if libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUFFORCE,
                sp,
                sl,
            ) != 0
            {
                libc::setsockopt(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVBUF, sp, sl);
            }
            let me = libc::getpid() as u32;
            let addr = nl_addr(me, CN_IDX_PROC);
            let al = std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
            if libc::bind(
                fd.as_raw_fd(),
                &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
                al,
            ) != 0
            {
                return Err("bind");
            }
            let msg = ListenMsg {
                nl: NlMsgHdr {
                    len: std::mem::size_of::<ListenMsg>() as u32,
                    kind: NLMSG_DONE,
                    flags: 0,
                    seq: 0,
                    pid: me,
                },
                cn: CnMsg {
                    id: CbId {
                        idx: CN_IDX_PROC,
                        val: CN_VAL_PROC,
                    },
                    seq: 0,
                    ack: 0,
                    len: 4,
                    flags: 0,
                },
                op: PROC_CN_MCAST_LISTEN,
            };
            let kernel = nl_addr(0, 0);
            let n = libc::sendto(
                fd.as_raw_fd(),
                &msg as *const ListenMsg as *const libc::c_void,
                std::mem::size_of::<ListenMsg>(),
                0,
                &kernel as *const libc::sockaddr_nl as *const libc::sockaddr,
                al,
            );
            if n != std::mem::size_of::<ListenMsg>() as isize {
                return Err("listen");
            }
            Ok(fd)
        }
    }

    fn read_capped(path: &str, cap: u64) -> Option<Vec<u8>> {
        let mut v = Vec::new();
        File::open(path).ok()?.take(cap).read_to_end(&mut v).ok()?;
        Some(v)
    }

    /// what /proc still has on PID, and its NSpid. a process already gone
    /// gives what's left, down to nothing
    fn look(pid: i32) -> (Exec, Vec<i32>) {
        let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
            .ok()
            .map(|p| p.as_os_str().as_bytes().to_vec())
            .filter(|p| !p.is_empty() && p.len() <= EXE_MAX);
        let cmdline = read_capped(&format!("/proc/{pid}/cmdline"), CMDLINE_MAX).unwrap_or_default();
        let status = read_capped(&format!("/proc/{pid}/status"), 16 << 10).unwrap_or_default();
        let (ppid, uid) = parse_status(&status);
        let e = Exec {
            ppid,
            uid,
            exe,
            cmdline,
        };
        (e, parse_nspid(&status))
    }

    /// OUT, buffered, with the size cap and the flush rule
    struct Out {
        w: BufWriter<File>,
        bytes: u64,
        /// the size cap was hit or a write failed: nothing more is written
        full: bool,
        unflushed: usize,
        flushed_at: Instant,
    }

    impl Out {
        /// false when the line wasn't written
        fn line(&mut self, s: &str) -> bool {
            if self.full || self.bytes + s.len() as u64 > FILE_MAX {
                self.full = true;
                return false;
            }
            if self.w.write_all(s.as_bytes()).is_err() {
                self.full = true;
                return false;
            }
            self.bytes += s.len() as u64;
            self.unflushed += 1;
            if self.unflushed >= FLUSH_LINES {
                self.flush();
            }
            true
        }

        fn flush(&mut self) {
            let _ = self.w.flush();
            self.unflushed = 0;
            self.flushed_at = Instant::now();
        }

        /// the once a second part, called between polls
        fn tick(&mut self) {
            if self.unflushed > 0 && self.flushed_at.elapsed() >= Duration::from_secs(1) {
                self.flush();
            }
        }
    }

    struct State {
        out: Out,
        counts: Counts,
        /// pids with an X line, so only their exits get a Q line
        listed: HashSet<i32>,
        start_ns: u64,
        me: i32,
        /// with --job-ns: this pid namespace's link, whose execs are init's
        own_ns: Option<std::path::PathBuf>,
        job: JobNs,
    }

    impl State {
        fn event(&mut self, e: Event) {
            match e {
                Event::Exec(pid, _) | Event::Exit(pid, _) if pid == self.me => {}
                Event::Exec(..) if self.job.over() => {}
                Event::Exec(pid, _)
                    if self.own_ns.as_ref().is_some_and(|ns| {
                        std::fs::read_link(format!("/proc/{pid}/ns/pid")).is_ok_and(|l| l == *ns)
                    }) => {}
                Event::Exec(pid, ts) => {
                    // before the job's pid 1 has come, only to see if it's
                    // this one: nothing earlier is the job's
                    let mut seen = None;
                    if self.own_ns.is_some() && !self.job.seen() {
                        let (e, nspid) = look(pid);
                        self.job.exec(pid, &nspid);
                        if !self.job.seen() {
                            return;
                        }
                        seen = Some(e);
                    }
                    self.counts.started += 1;
                    if self.counts.listed >= LISTED_MAX as u64 || self.out.full {
                        self.counts.not_listed += 1;
                        return;
                    }
                    // the kernel stamps events with the monotonic clock, so
                    // T is when the exec happened, not when we got to it
                    let t = Duration::from_nanos(ts.saturating_sub(self.start_ns));
                    let e = seen.unwrap_or_else(|| look(pid).0);
                    let line = x_line(t, pid, &e);
                    if self.out.line(&line) {
                        self.counts.listed += 1;
                        if self.listed.len() < LISTED_MAX {
                            self.listed.insert(pid);
                        }
                    } else {
                        self.counts.not_listed += 1;
                    }
                }
                Event::Exit(pid, status) => {
                    self.job.exit(pid);
                    if self.listed.remove(&pid) {
                        self.out.line(&q_line(pid, status));
                    }
                }
            }
        }
    }

    /// reads until the socket is empty. `last`: the final pass after
    /// SIGTERM, which reads on until its deadline, then counts a loss: a
    /// process still making events can't hold the end up
    fn drain(fd: &OwnedFd, st: &mut State, buf: &mut [u8], last: Option<Instant>) {
        loop {
            match last {
                None if STOP.load(Ordering::Relaxed) => return,
                Some(until) if Instant::now() >= until => {
                    st.counts.lost += 1;
                    return;
                }
                _ => {}
            }
            let mut from = nl_addr(0, 0);
            let mut fl = std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
            // SAFETY: recvfrom into a buffer and address we own, sizes given
            let n = unsafe {
                libc::recvfrom(
                    fd.as_raw_fd(),
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                    libc::MSG_DONTWAIT,
                    &mut from as *mut libc::sockaddr_nl as *mut libc::sockaddr,
                    &mut fl,
                )
            };
            if n < 0 {
                let e = std::io::Error::last_os_error().raw_os_error();
                if e == Some(libc::EAGAIN) || e == Some(libc::EWOULDBLOCK) {
                    return;
                }
                if e != Some(libc::EINTR) {
                    // ENOBUFS: the kernel dropped events. counted, so a
                    // flood shows as lost and never as a clean list
                    st.counts.lost += 1;
                    return;
                }
                continue;
            }
            // only the kernel (port 0) speaks for the proc connector
            if from.nl_pid != 0 {
                continue;
            }
            for e in parse(&buf[..n as usize]) {
                st.event(e);
            }
        }
    }

    pub fn run(out: &OsString, job_ns: bool) -> ExitCode {
        let started = Instant::now();
        let start_ns = mono_ns();
        catch_signals();
        let file = match create(out) {
            Ok(f) => f,
            Err(e) => {
                eprintln!("burner-guest: {}: {e}", out.to_string_lossy());
                return ExitCode::from(1);
            }
        };
        let fd = match open_socket() {
            Ok(fd) => fd,
            Err(word) => {
                write_end(out, &format!("END error={word}\n"));
                return ExitCode::from(1);
            }
        };
        let mut st = State {
            out: Out {
                w: BufWriter::with_capacity(64 << 10, file),
                bytes: 0,
                full: false,
                unflushed: 0,
                flushed_at: Instant::now(),
            },
            counts: Counts::default(),
            listed: HashSet::new(),
            start_ns,
            // SAFETY: getpid can't fail
            me: unsafe { libc::getpid() },
            own_ns: job_ns
                .then(|| std::fs::read_link("/proc/self/ns/pid").ok())
                .flatten(),
            job: JobNs::default(),
        };
        let mut buf = vec![0u8; 16 << 10];
        // subscribed: guest init waits for this before it starts the job,
        // so no exec of the job's comes before the listener is there
        let ready = {
            let mut r = out.clone();
            r.push(".ready");
            r
        };
        if std::fs::write(&ready, b"ready\n").is_err() {
            write_end(out, "END error=ready\n");
            return ExitCode::from(1);
        }
        while !STOP.load(Ordering::Relaxed) {
            let mut p = libc::pollfd {
                fd: fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: one pollfd we own. 100ms keeps SIGTERM and the
            // once a second flush prompt
            let r = unsafe { libc::poll(&mut p, 1, 100) };
            if r > 0 {
                drain(&fd, &mut st, &mut buf, None);
            }
            st.out.tick();
        }
        // what the kernel queued before the job ended is still the job's:
        // read it all before the counts are final. drain stops at EAGAIN; a
        // socket that never goes quiet within 2s counts as lost
        let until = Instant::now() + std::time::Duration::from_secs(2);
        loop {
            let mut p = libc::pollfd {
                fd: fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: one pollfd we own
            if unsafe { libc::poll(&mut p, 1, 50) } <= 0 {
                break;
            }
            drain(&fd, &mut st, &mut buf, Some(until));
            if Instant::now() >= until {
                break;
            }
        }
        // the job's pid 1 never came, or its exec went by unread: what was
        // left out as before the job may have been the job's
        if st.own_ns.is_some() && !st.job.seen() {
            st.counts.lost += 1;
        }
        st.out.flush();
        write_end(out, &end_line(&st.counts, started.elapsed()));
        ExitCode::SUCCESS
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// a datagram as the kernel sends it, for one proc_event
    fn msg(what: u32, pid: i32, tgid: i32, extra: &[u32]) -> Vec<u8> {
        let mut ev = Vec::new();
        ev.extend_from_slice(&what.to_ne_bytes());
        ev.extend_from_slice(&0u32.to_ne_bytes());
        ev.extend_from_slice(&5_000_000_000u64.to_ne_bytes());
        ev.extend_from_slice(&(pid as u32).to_ne_bytes());
        ev.extend_from_slice(&(tgid as u32).to_ne_bytes());
        for x in extra {
            ev.extend_from_slice(&x.to_ne_bytes());
        }
        let mut m = Vec::new();
        let len = (NL_LEN + CN_LEN + ev.len()) as u32;
        m.extend_from_slice(&len.to_ne_bytes());
        m.extend_from_slice(&NLMSG_DONE.to_ne_bytes());
        m.extend_from_slice(&[0; 10]);
        m.extend_from_slice(&CN_IDX_PROC.to_ne_bytes());
        m.extend_from_slice(&CN_VAL_PROC.to_ne_bytes());
        m.extend_from_slice(&[0; 8]);
        m.extend_from_slice(&(ev.len() as u16).to_ne_bytes());
        m.extend_from_slice(&[0; 2]);
        m.extend_from_slice(&ev);
        m
    }

    #[test]
    fn struct_sizes() {
        assert_eq!(NL_LEN, 16);
        assert_eq!(CN_LEN, 20);
        assert_eq!(std::mem::size_of::<ListenMsg>(), 40);
    }

    #[test]
    fn events() {
        assert_eq!(
            parse(&msg(PROC_EVENT_EXEC, 42, 42, &[])),
            [Event::Exec(42, 5_000_000_000)]
        );
        assert_eq!(
            parse(&msg(PROC_EVENT_EXIT, 42, 42, &[256, 17, 1, 1])),
            [Event::Exit(42, 256)]
        );
        // a thread's
        assert_eq!(parse(&msg(PROC_EVENT_EXEC, 43, 42, &[])), []);
        assert_eq!(parse(&msg(PROC_EVENT_EXIT, 43, 42, &[0, 17])), []);
        // fork and others are ignored
        assert_eq!(parse(&msg(1, 42, 42, &[42, 42])), []);
        // two in one datagram
        let mut two = msg(PROC_EVENT_EXEC, 1, 1, &[]);
        two.extend(msg(PROC_EVENT_EXEC, 2, 2, &[]));
        assert_eq!(parse(&two).len(), 2);
        // short, cut or another connector's
        let m = msg(PROC_EVENT_EXEC, 42, 42, &[]);
        assert_eq!(parse(&m[..m.len() - 1]), []);
        assert_eq!(parse(&m[..10]), []);
        assert_eq!(parse(&[]), []);
        let mut other = m.clone();
        other[NL_LEN] = 9;
        assert_eq!(parse(&other), []);
        // an exit too short for its code
        assert_eq!(parse(&msg(PROC_EVENT_EXIT, 42, 42, &[])), []);
        // a zero length must not loop
        assert_eq!(parse(&[0; 64]), []);
    }

    #[test]
    fn wait_status() {
        assert_eq!(wait_code(0), 0);
        assert_eq!(wait_code(1 << 8), 1);
        assert_eq!(wait_code(255 << 8), 255);
        assert_eq!(wait_code(9), 137);
        assert_eq!(wait_code(15), 143);
        // core dumped: the 0x80 bit isn't part of the signal
        assert_eq!(wait_code(0x80 | 11), 139);
    }

    #[test]
    fn hex_and_secs() {
        assert_eq!(hex(b""), "");
        assert_eq!(hex(b"/bin/sh"), "2f62696e2f7368");
        assert_eq!(hex(&[0, 0x0a, 0xff]), "000aff");
        assert_eq!(secs(Duration::from_millis(12_345)), "12.345");
        assert_eq!(secs(Duration::from_micros(7_999)), "0.007");
        assert_eq!(secs(Duration::ZERO), "0.000");
    }

    #[test]
    fn cmdline() {
        assert_eq!(split_cmdline(b""), Vec::<&[u8]>::new());
        assert_eq!(split_cmdline(b"ls\0-l\0"), [&b"ls"[..], b"-l"]);
        assert_eq!(split_cmdline(b"ls\0-l"), [&b"ls"[..], b"-l"]);
        assert_eq!(split_cmdline(b"a\0\0"), [&b"a"[..], b""]);
        assert_eq!(split_cmdline(b"\0"), [&b""[..]]);
    }

    #[test]
    fn status() {
        let s = b"Name:\tsh\nUmask:\t0022\nState:\tS\nTgid:\t7\nPid:\t7\nPPid:\t1\n\
            Uid:\t1000\t0\t0\t0\nGid:\t1000\t1000\t1000\t1000\n";
        assert_eq!(parse_status(s), (Some(1), Some(1000)));
        assert_eq!(parse_status(b"Name:\tx\xff\n"), (None, None));
        assert_eq!(parse_status(b"PPid:\tzz\nUid:\n"), (None, None));
    }

    #[test]
    fn nspid() {
        let s = b"Name:\tsh\nPid:\t373\nPPid:\t370\nNSpid:\t373\t1\nNSpgid:\t373\t1\n";
        assert_eq!(parse_nspid(s), [373, 1]);
        assert_eq!(parse_nspid(b"NSpid:\t9\n"), [9]);
        assert_eq!(parse_nspid(b"Pid:\t9\n"), Vec::<i32>::new());
        assert_eq!(parse_nspid(b""), Vec::<i32>::new());
    }

    #[test]
    fn only_while_the_jobs_namespace_is_there_is_an_exec_its() {
        let mut j = JobNs::default();
        // guest init's own before it, one of them gone when it was read
        j.exec(370, &[370]);
        j.exec(371, &[]);
        assert!(!j.seen(), "nothing before the job's pid 1 is the job's");
        // the job's pid 1 (guest init's jobns), then what runs under it
        j.exec(373, &[373, 1]);
        assert!(j.seen());
        j.exec(380, &[380, 5]);
        // a namespace the job made: its pid 1 is further down, not the job's
        j.exec(390, &[390, 9, 1]);
        j.exit(390);
        j.exit(380);
        // one already gone when it was read has no NSpid to go by
        j.exec(395, &[]);
        assert!(j.seen() && !j.over(), "the job's namespace is still there");
        j.exit(373);
        assert!(j.over());
        // and stays over, whatever reuses the pids
        j.exec(400, &[400, 1]);
        j.exit(400);
        assert!(j.over());

        // its pid 1 never seen: never over, and the listener counts a loss
        let mut j = JobNs::default();
        j.exec(380, &[380, 5]);
        j.exec(395, &[]);
        j.exit(380);
        j.exit(395);
        assert!(!j.seen() && !j.over());
        // a pid 1 a level down that isn't the pid it says
        j.exec(12, &[13, 1]);
        j.exit(12);
        j.exit(13);
        assert!(!j.over());
    }

    #[test]
    fn lines() {
        let e = Exec {
            ppid: Some(1),
            uid: Some(0),
            exe: Some(b"/bin/busybox".to_vec()),
            cmdline: b"ls\0\0a b\0".to_vec(),
        };
        assert_eq!(
            x_line(Duration::from_millis(1_005), 7, &e),
            "X 1.005 7 1 0 2f62696e2f62757379626f78 6c73 = 612062\n"
        );
        assert_eq!(
            x_line(Duration::ZERO, 8, &Exec::default()),
            "X 0.000 8 - - -\n"
        );
        assert_eq!(q_line(7, 2 << 8), "Q 7 2\n");
        assert_eq!(q_line(7, 9), "Q 7 137\n");
        let c = Counts {
            started: 3,
            listed: 2,
            not_listed: 1,
            lost: 0,
        };
        assert_eq!(
            end_line(&c, Duration::from_millis(2_500)),
            "END started=3 listed=2 not_listed=1 lost=0 secs=2.500\n"
        );
        assert_eq!(end_path(&"/result/procs".into()), "/result/procs.end");
    }

    #[test]
    fn longest_line_fits() {
        // a full 1 KiB of empty args and a page-long exe still make a line
        // the host's 20 KiB line cap takes
        let e = Exec {
            ppid: Some(i32::MAX),
            uid: Some(u32::MAX),
            exe: Some(vec![b'a'; EXE_MAX]),
            cmdline: vec![0; CMDLINE_MAX as usize],
        };
        assert!(x_line(Duration::from_secs(99_999), i32::MAX, &e).len() < 20 << 10);
        let e = Exec {
            cmdline: vec![0xff; CMDLINE_MAX as usize],
            ..e
        };
        assert!(x_line(Duration::from_secs(99_999), i32::MAX, &e).len() < 20 << 10);
    }
}
