//! `procs OUT`: the exec listener for --report. guest init starts it as root
//! before the job, in the VM's first pid namespace, and stops it with
//! SIGTERM after the job. it listens on the kernel's proc connector and
//! writes one line per exec and per exit of a listed process:
//!
//! - `X T PID PPID UID EXE ARG...` for an exec
//! - `Q PID CODE` when a listed process exits
//! - `U PID N` when the last N X lines of PID since its last exit may not
//!   be of the exec they're for: the pid exited or exec'd again before
//!   /proc was read, or the kernel dropped events. the host shows those as
//!   unread
//!
//! and at the end OUT.end with `END started=N listed=N not_listed=N lost=N
//! secs=S`.
//!
//! with `--mark SOCK` it listens on unix socket SOCK too, and nothing before
//! guest init's first connection there counts: `procs-mark SOCK`, which guest
//! init runs once its own setup and the image's start hook are done and
//! before the job's first exec, returns when the listener has fed every event
//! queued before it.
//!
//! with `--end SOCK` too (unit mode, where the job shares guest init's pid
//! namespace) the count also ends at a mark of guest init's: `procs-end
//! SOCK`, which guest init starts before the job, so its own exec isn't
//! counted, connects at once, and on SIGUSR1 asks for the end and returns
//! once it's taken. the listener holds the start mark until it's connected.
//! the end is only taken once the shell that ran the job (the start mark's
//! sender's parent) has exited and every event queued before the ask has
//! been fed, so the job can't end its own count early. the count itself
//! ends at that shell's exit message in this socket's queue: no exec behind
//! it is counted. guest init waits for the end before its cleanup, so its
//! execs are always behind it. the queue isn't the order things happened
//! in, though: linux sends the exit after exit_notify has told the parent,
//! and the connector sends from each cpu on its own, so messages sent at
//! about the same time on two cpus can be queued either way round. a
//! background exec just after the shell returned can be counted, and one
//! from just before can be queued behind the exit and not be. docs/json.md
//! says so. an end that never comes is 1 lost.
//!
//! names and args are hex, so no byte the job picks can break a
//! line. none of it is trusted on the host: a root job can exec anything
//! with any argv, so this is only the guest's word

// the parsing and formatting below is plain code tested everywhere, the
// socket loop is linux only
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::collections::HashMap;
use std::ffi::OsString;
use std::io::{BufWriter, Write};
use std::process::ExitCode;
use std::time::{Duration, Instant};

/// exec lines written at most; execs past it are only counted
pub const LISTED_MAX: usize = 20_000;
/// OUT stays under this
pub const FILE_MAX: u64 = 8 << 20;
/// raw cmdline bytes read per process
pub const CMDLINE_MAX: u64 = 1024;
/// longer exe paths than a page aren't something /proc gives, so they're
/// treated as unknown rather than cut
const EXE_MAX: usize = 4096;
/// OUT room only U lines may take: there's at most one per X line
const U_ROOM: u64 = LISTED_MAX as u64 * "U 2147483647 20000\n".len() as u64;
/// flush after this many lines, and at least once a second
const FLUSH_LINES: usize = 64;

const PROC_EVENT_FORK: u32 = 0x0000_0001;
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
    /// pid, the raw wait status, monotonic ns
    Exit(i32, u32, u64),
    /// a new thread: its tid, the tgid it joined
    Thread(i32, i32),
    /// a thread that isn't its group's leader exited: tid, tgid
    ThreadExit(i32, i32),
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
/// message, so it walks them by nlmsg_len. anything short or of another
/// connector is left out, and of forks only the new threads are kept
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
    match what {
        // the child's tid and tgid come after the parent's
        PROC_EVENT_FORK => {
            let tid = u32_at(ev, EV_HEAD + 8)? as i32;
            let group = u32_at(ev, EV_HEAD + 12)? as i32;
            (tid != group).then_some(Event::Thread(tid, group))
        }
        // the kernel sends an exec after the other threads are gone, from
        // the one left as the leader
        PROC_EVENT_EXEC => (pid == tgid).then_some(Event::Exec(pid, ts)),
        // a leader's exit isn't its process's end while another thread
        // lives, so threads' exits are kept apart, not dropped
        PROC_EVENT_EXIT if pid == tgid => Some(Event::Exit(pid, u32_at(ev, EV_HEAD + 8)?, ts)),
        PROC_EVENT_EXIT => Some(Event::ThreadExit(pid, tgid)),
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

/// PPid, the real uid, and whether TracerPid says it's traced (or doesn't
/// say), from /proc/PID/status
pub fn parse_status(b: &[u8]) -> (Option<i32>, Option<u32>, bool) {
    let mut ppid = None;
    let mut uid = None;
    let mut traced = true;
    for l in b.split(|c| *c == b'\n') {
        let Ok(l) = std::str::from_utf8(l) else {
            continue;
        };
        if let Some(v) = l.strip_prefix("PPid:") {
            ppid = v.split_whitespace().next().and_then(|n| n.parse().ok());
        } else if let Some(v) = l.strip_prefix("Uid:") {
            uid = v.split_whitespace().next().and_then(|n| n.parse().ok());
        } else if let Some(v) = l.strip_prefix("TracerPid:") {
            traced = v.trim() != "0";
        }
    }
    (ppid, uid, traced)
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
/// its pid 1's exec, before anything in it can run. it ends when pid 1's
/// whole thread group is gone: the kernel stops every other process in the
/// namespace, letting none in after, before the last of those threads sends
/// its exit. the leader's exit alone isn't that, since another thread of pid
/// 1 can live on and start processes. so the threads are counted from the
/// fork and exit events, and the end is only taken when the last one's exit
/// comes and /proc agrees the group is gone. no exec before or after can be
/// the job's: they're guest init's own, which one already gone when it's
/// read can't be told apart from. where the end can't be shown it stays
/// open, every exec still counts, and the report is marked incomplete
#[derive(Debug, Default)]
pub struct JobNs {
    /// pid 1 of the job's namespace, as this one numbers it
    init: Option<i32>,
    /// its threads with no exit seen yet
    threads: std::collections::HashSet<i32>,
    over: bool,
}

impl JobNs {
    /// an exec outside the listener's own namespace, with its NSpid. the
    /// first one one level down that is its namespace's pid 1 is the job's:
    /// guest init makes only that one, and a namespace the job makes is
    /// further down. a later exec of that pid is one of its threads taking
    /// the leader's tid
    pub fn exec(&mut self, pid: i32, nspid: &[i32]) {
        if self.over {
            return;
        }
        match self.init {
            None if nspid == [pid, 1] => {
                self.init = Some(pid);
                self.threads.insert(pid);
            }
            // the thread that made the exec had another tid, which sends no
            // exit, so it stays counted and the end can't be taken: open,
            // never early
            Some(init) if init == pid => {
                self.threads.insert(pid);
            }
            _ => {}
        }
    }

    /// a new thread, tid in tgid's group
    pub fn thread(&mut self, tid: i32, tgid: i32) {
        if !self.over && self.init == Some(tgid) {
            self.threads.insert(tid);
        }
    }

    /// any thread's exit. true when it was the last thread of the job's pid
    /// 1 by the events: then /proc has to say the group is gone ([`Self::end`])
    pub fn exit(&mut self, tid: i32, tgid: i32) -> bool {
        if self.over || self.init != Some(tgid) {
            return false;
        }
        self.threads.remove(&tid) && self.threads.is_empty()
    }

    /// what /proc said ([`init_gone`]) after the last thread's exit. only a
    /// sure yes ends the namespace
    pub fn end(&mut self, gone: Option<bool>) {
        if gone == Some(true) {
            self.over = true;
        }
    }

    pub fn init(&self) -> Option<i32> {
        self.init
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

/// whether the job's pid 1 is gone, thread group and all, from its
/// /proc/PID/status as read now (or the read's errno): Some(true) once it's
/// been reaped (only a group with no thread left can be), its pid is
/// another process's, or it's a zombie with no thread left beside it. a
/// read that opened the file and then got ESRCH is one that raced the reap:
/// the pid had no task left by then. None when the read failed some other
/// way or the fields aren't there
pub fn init_gone(status: Result<&[u8], i32>, init: i32) -> Option<bool> {
    let b = match status {
        Ok(b) => b,
        Err(libc::ENOENT | libc::ESRCH) => return Some(true),
        Err(_) => return None,
    };
    let nspid = parse_nspid(b);
    if nspid.is_empty() {
        return None;
    }
    if nspid != [init, 1] {
        return Some(true);
    }
    let field = |name: &[u8]| {
        b.split(|c| *c == b'\n')
            .find_map(|l| l.strip_prefix(name))
            .and_then(|v| std::str::from_utf8(v).ok())
            .and_then(|v| v.split_whitespace().next().map(str::to_string))
    };
    let threads: u32 = field(b"Threads:")?.parse().ok()?;
    let state = field(b"State:")?;
    // a zombie leader with no other thread reads Threads 1, or 0 while its
    // parent reaps it (seen at a job's end). 2 or more is a thread still
    // running
    Some(threads <= 1 && (state == "Z" || state == "X"))
}

/// pids with an exec left out as guest init's, at most
pub const LEFT_OUT_MAX: usize = 65_536;

/// with --job-ns: execs left out as guest init's on /proc's word, by pid,
/// until that pid's next exit. the word is read when the listener gets to
/// the exec, which under a backlog is long after it, and by then the pid
/// can be another process's: a job process can exec and exit and its pid go
/// to one of guest init's. the first exit of a pid after its exec is that
/// process's own, so an exit stamped before the read means the read may
/// have been of another process, and the execs on that word count as lost.
/// one stamped after doesn't prove the read was of the exec's process:
/// linux (do_exit in 6.1) stamps and sends the exit event after
/// exit_notify, and by then the parent can have reaped it and the pid gone
/// to a new process. a read in that gap is of the new one, with an exit
/// stamped after it. docs/json.md says so; closing it needs the task tied
/// to the event, which the connector doesn't give
#[derive(Debug, Default)]
pub struct LeftOut {
    /// pid: the last read's monotonic ns, the execs left out on it
    by_pid: std::collections::HashMap<i32, (u64, u64)>,
}

impl LeftOut {
    /// an exec of PID left out on a read that was done by READ_NS. false
    /// when there's no room to hold it: then it can't be left out
    pub fn add(&mut self, pid: i32, read_ns: u64) -> bool {
        if self.by_pid.len() >= LEFT_OUT_MAX && !self.by_pid.contains_key(&pid) {
            return false;
        }
        let e = self.by_pid.entry(pid).or_insert((0, 0));
        e.0 = e.0.max(read_ns);
        e.1 += 1;
        true
    }

    /// PID's process exited at TS: how many of its left out execs were on
    /// a read that may not have been of it
    pub fn exit(&mut self, pid: i32, ts: u64) -> u64 {
        match self.by_pid.remove(&pid) {
            Some((read, n)) if ts <= read => n,
            _ => 0,
        }
    }

    /// the job's namespace is over: every process in it has exited, and
    /// with it every exit that could show one of its execs was misread
    pub fn clear(&mut self) {
        self.by_pid.clear();
    }
}

/// what /proc had on a process right after its exec
#[derive(Debug, Default, PartialEq)]
pub struct Exec {
    pub ppid: Option<i32>,
    pub uid: Option<u32>,
    pub exe: Option<Vec<u8>>,
    pub cmdline: Vec<u8>,
    /// a tracer was attached when status was read, last
    pub traced: bool,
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

/// `U PID N\n`
pub fn u_line(pid: i32, n: usize) -> String {
    format!("U {pid} {n}\n")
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

/// what the listener reads about a process. /proc on linux, a stand-in in
/// the tests, where the pid's occupant can change between exec and read
pub trait ProcView {
    /// whether PID's pid namespace, as read now, is the listener's own.
    /// false when it can't be read
    fn in_own_ns(&self, pid: i32) -> bool;
    /// what's there on PID now, and its NSpid, status read last. a process
    /// already gone gives what's left, down to nothing
    fn look(&self, pid: i32) -> (Exec, Vec<i32>);
    /// /proc/PID/status as read now, or the read's errno (0 for none)
    fn status(&self, pid: i32) -> Result<Vec<u8>, i32>;
    /// the monotonic clock the kernel stamps events with, in ns
    fn now_ns(&self) -> u64;
}

/// OUT, buffered, with the size cap and the flush rule
pub struct Out<W: Write> {
    w: BufWriter<W>,
    bytes: u64,
    /// no room left for X and Q lines, or a write failed
    full: bool,
    /// a write failed: nothing more is written
    broken: bool,
    unflushed: usize,
    flushed_at: Instant,
}

impl<W: Write> Out<W> {
    pub fn new(w: W) -> Self {
        Out {
            w: BufWriter::with_capacity(64 << 10, w),
            bytes: 0,
            full: false,
            broken: false,
            unflushed: 0,
            flushed_at: Instant::now(),
        }
    }

    /// an X or Q line, which leaves U_ROOM. false when it wasn't written
    fn line(&mut self, s: &str) -> bool {
        if self.full || self.bytes + s.len() as u64 + U_ROOM > FILE_MAX {
            self.full = true;
            return false;
        }
        self.write(s)
    }

    /// a U line, which may take U_ROOM
    fn u_line(&mut self, s: &str) -> bool {
        self.bytes + s.len() as u64 <= FILE_MAX && self.write(s)
    }

    fn write(&mut self, s: &str) -> bool {
        if self.broken {
            return false;
        }
        if self.w.write_all(s.as_bytes()).is_err() {
            self.full = true;
            self.broken = true;
            return false;
        }
        self.bytes += s.len() as u64;
        self.unflushed += 1;
        if self.unflushed >= FLUSH_LINES {
            self.flush();
        }
        true
    }

    pub fn flush(&mut self) {
        let _ = self.w.flush();
        self.unflushed = 0;
        self.flushed_at = Instant::now();
    }

    /// the once a second part, called between polls
    pub fn tick(&mut self) {
        if self.unflushed > 0 && self.flushed_at.elapsed() >= Duration::from_secs(1) {
            self.flush();
        }
    }
}

/// one X line's read
#[derive(Debug, Clone, Copy)]
struct Read {
    /// monotonic ns, taken after the last /proc read
    at: u64,
    traced: bool,
    /// written as unread, or a U line has covered it
    unread: bool,
}

/// the listener's state, fed one event at a time in its socket's queue order
pub struct State<W: Write, P: ProcView> {
    pub out: Out<W>,
    pub counts: Counts,
    /// pids with an X line, so only their exits get a Q line, with the read
    /// of each X line since the pid's last exit, oldest first
    listed: HashMap<i32, Vec<Read>>,
    /// when the kernel last said it dropped events. an exec from before
    /// then may have lost its exit, so /proc can't vouch for it
    overflow_ns: Option<u64>,
    start_ns: u64,
    me: i32,
    /// --job-ns: execs in the listener's own pid namespace are init's
    job_ns: bool,
    job: JobNs,
    left_out: LeftOut,
    /// --mark: None without it, else whether guest init's mark has come
    mark: Option<bool>,
    /// --end: None without it
    end: Option<EndMark>,
    proc: P,
}

/// guest init's end mark, unit mode's
#[derive(Debug, Default)]
struct EndMark {
    /// the shell that ran the job: the start mark's sender's parent
    wrapper: Option<i32>,
    /// its exit has been fed
    wrapper_gone: bool,
    taken: bool,
}

impl<W: Write, P: ProcView> State<W, P> {
    pub fn new(out: Out<W>, proc: P, me: i32, start_ns: u64, job_ns: bool) -> Self {
        State {
            out,
            counts: Counts::default(),
            listed: HashMap::new(),
            overflow_ns: None,
            start_ns,
            me,
            job_ns,
            job: JobNs::default(),
            left_out: LeftOut::default(),
            mark: None,
            end: None,
            proc,
        }
    }

    /// --end: the count ends at [`Self::take_end`], and is incomplete
    /// without it
    pub fn wait_for_end(&mut self) {
        self.end = Some(EndMark::default());
    }

    /// the shell that runs the job, from the start mark: the end waits
    /// for its exit
    pub fn wrapper(&mut self, pid: i32) {
        if let Some(e) = &mut self.end {
            e.wrapper = Some(pid);
        }
    }

    /// guest init asked for the end: whether it can be taken now. only
    /// once the job's shell has exited, by the events fed so far
    pub fn end_ready(&self) -> bool {
        self.end
            .as_ref()
            .is_some_and(|e| e.wrapper.is_some() && e.wrapper_gone && !e.taken)
    }

    /// the end, after [`Self::end_ready`]: guest init hears back. the
    /// count itself ended at the shell's exit (see [`Self::after_end`])
    pub fn take_end(&mut self) {
        if let Some(e) = &mut self.end {
            e.taken = true;
        }
    }

    /// unit mode's count ends at the job's shell's exit message: an exec
    /// queued behind it isn't counted. guest init's cleanup only starts
    /// once the end is taken, which waits for that exit to be read, so
    /// none of init's is ahead of it. a background process's exec right
    /// around the exit can be either side: the exit is sent after
    /// exit_notify, and messages from two cpus can be queued in either
    /// order (see the module's doc)
    fn after_end(&self) -> bool {
        self.end.as_ref().is_some_and(|e| e.wrapper_gone)
    }

    /// --mark: nothing counts until [`Self::mark`]
    pub fn wait_for_mark(&mut self) {
        self.mark = Some(false);
    }

    /// guest init's mark, once every event queued before it has been fed:
    /// what came before it was init's own setup, and the job starts after
    pub fn mark(&mut self) {
        if self.mark.is_some() {
            self.mark = Some(true);
        }
    }

    fn before_mark(&self) -> bool {
        self.mark == Some(false)
    }

    pub fn event(&mut self, e: Event) {
        if self.before_mark() {
            self.before_job(e);
            return;
        }
        if let (Event::Exit(pid, ..), Some(end)) = (&e, &mut self.end)
            && end.wrapper == Some(*pid)
        {
            end.wrapper_gone = true;
        }
        match e {
            Event::Exec(pid, _) | Event::Exit(pid, ..) if pid == self.me => return,
            Event::Exec(pid, ts) => self.next_exec(pid, ts),
            _ => {}
        }
        match e {
            // past the end an exec of a listed pid can still take a line's
            // word back (above), and exits still go on as ever: they can
            // show a line from before the end was misread
            Event::Exec(..) if self.job.over() || self.after_end() => {}
            Event::Exec(pid, ts) if self.job_ns && self.proc.in_own_ns(pid) => {
                // before the job's pid 1 nothing is the job's anyway. after
                // it, the word is only good if the pid hadn't changed hands
                // by the read, which the pid's next exit shows. one whose
                // exit may have been dropped has nothing to show it
                let read = self.proc.now_ns();
                if self.job.seen() && (self.overflowed(ts) || !self.left_out.add(pid, read)) {
                    self.counts.lost += 1;
                }
            }
            Event::Exec(pid, ts) => {
                // before the job's pid 1 has come, only to see if it's
                // this one: nothing earlier is the job's
                let mut seen = None;
                if self.job_ns && !self.job.seen() {
                    let (e, nspid) = self.proc.look(pid);
                    let read = self.proc.now_ns();
                    self.job.exec(pid, &nspid);
                    if !self.job.seen() {
                        return;
                    }
                    seen = Some((e, read));
                } else {
                    self.job.exec(pid, &[]);
                }
                self.counts.started += 1;
                if self.counts.listed >= LISTED_MAX as u64 || self.out.full {
                    self.counts.not_listed += 1;
                    return;
                }
                // the kernel stamps events with the monotonic clock, so
                // T is when the exec happened, not when we got to it
                let t = Duration::from_nanos(ts.saturating_sub(self.start_ns));
                let (e, read) = seen.unwrap_or_else(|| {
                    let e = self.proc.look(pid).0;
                    (e, self.proc.now_ns())
                });
                // its exit may have been dropped, and the pid be another
                // process's by the read: shown as unread, never as that one.
                // its read is kept as the latest possible, so a U line's
                // count of the last lines still lines up with the host's
                let (e, read) = if self.overflowed(ts) {
                    (Exec::default(), u64::MAX)
                } else {
                    (e, read)
                };
                let line = x_line(t, pid, &e);
                if self.out.line(&line) {
                    self.counts.listed += 1;
                    if self.listed.len() < LISTED_MAX || self.listed.contains_key(&pid) {
                        self.listed.entry(pid).or_default().push(Read {
                            at: read,
                            traced: e.traced,
                            unread: read == u64::MAX,
                        });
                    }
                } else {
                    self.counts.not_listed += 1;
                }
            }
            Event::Exit(pid, status, ts) => {
                self.counts.lost += self.left_out.exit(pid, ts);
                self.job_exit(pid, pid);
                // the first exit of a pid after its exec is that process's
                // own, so a read at or after its stamp may have been of the
                // next one. the stamp comes after the pid can be free, so
                // one before it isn't proof (see LeftOut)
                let n = self.read_since(pid, ts);
                self.unread_last(pid, n);
                if self.listed.remove(&pid).is_some() {
                    self.out.line(&q_line(pid, status));
                }
            }
            Event::Thread(tid, tgid) => self.job.thread(tid, tgid),
            Event::ThreadExit(tid, tgid) => self.job_exit(tid, tgid),
        }
    }

    /// an event before guest init's mark. the job waits for the mark, so
    /// nothing before it is the job's and nothing is counted. with --job-ns
    /// the job's pid 1 comes before it: that's still looked for and its
    /// threads followed, as without a mark
    fn before_job(&mut self, e: Event) {
        match e {
            Event::Exec(pid, _) if pid == self.me => {}
            Event::Exec(pid, _) if self.job_ns && !self.job.seen() => {
                if !self.proc.in_own_ns(pid) {
                    let nspid = self.proc.look(pid).1;
                    self.job.exec(pid, &nspid);
                }
            }
            Event::Exec(pid, _) => self.job.exec(pid, &[]),
            Event::Exit(pid, ..) => self.job_exit(pid, pid),
            Event::Thread(tid, tgid) => self.job.thread(tid, tgid),
            Event::ThreadExit(tid, tgid) => self.job_exit(tid, tgid),
        }
    }

    /// the kernel said it dropped events: counted, and execs from before
    /// now can't be vouched for by /proc. by the time an exit is dropped the
    /// kernel has the error waiting, and a read gets it before any event
    /// still queued, so an exec whose exit went is one from before this.
    /// a line already out may be one too: its read can have come after a
    /// dropped exit or exec of its pid, the one just read as much as any.
    /// which can't be told, so every line whose pid has no exit yet is
    /// unread
    pub fn overflow(&mut self) {
        // what was dropped was queued before this read, and so before the
        // job had started
        if self.before_mark() {
            return;
        }
        self.counts.lost += 1;
        self.overflow_ns = Some(self.proc.now_ns());
        let mut open: Vec<(i32, usize)> = self.listed.iter().map(|(&p, r)| (p, r.len())).collect();
        open.sort_unstable();
        for (pid, n) in open {
            self.unread_last(pid, n);
        }
    }

    /// an exec of PID at TS. the kernel shows a new program in /proc before
    /// it stamps the exec, so a read of the one before it that ended at or
    /// after TS may have been of this one. and one traced when it was read
    /// may have been read while this one sat in the tracer's exec stop,
    /// which can last any time before the stamp
    fn next_exec(&mut self, pid: i32, ts: u64) {
        let mut n = self.read_since(pid, ts);
        let last = self.listed.get(&pid).and_then(|r| r.last());
        if last.is_some_and(|r| r.traced && !r.unread) {
            n = n.max(1);
        }
        self.unread_last(pid, n);
    }

    /// how many of PID's last lines were read at or after TS. reads only go
    /// up, so those are the last ones. ones already unread don't stop it
    fn read_since(&self, pid: i32, ts: u64) -> usize {
        self.listed.get(&pid).map_or(0, |reads| {
            reads
                .iter()
                .rev()
                .take_while(|r| r.unread || ts <= r.at)
                .count()
        })
    }

    /// a U line for PID's last N lines, unless they're all unread already.
    /// so each U line takes at least one X line's word back, and there are
    /// never more U lines than X lines
    fn unread_last(&mut self, pid: i32, n: usize) {
        let Some(reads) = self.listed.get_mut(&pid) else {
            return;
        };
        let mut at = reads.len() - n.min(reads.len());
        while reads.get(at).is_some_and(|r| r.unread) {
            at += 1;
        }
        if at == reads.len() {
            return;
        }
        for r in &mut reads[at..] {
            r.unread = true;
        }
        if !self.out.u_line(&u_line(pid, reads.len() - at)) {
            self.counts.lost += 1;
        }
    }

    fn overflowed(&self, ts: u64) -> bool {
        self.overflow_ns.is_some_and(|o| ts <= o)
    }

    /// the last thread of the job's pid 1 by the events: the end only
    /// if /proc says the group is gone too
    fn job_exit(&mut self, tid: i32, tgid: i32) {
        if !self.job.exit(tid, tgid) {
            return;
        }
        let Some(init) = self.job.init() else {
            return;
        };
        let status = self.proc.status(init);
        let gone = init_gone(status.as_deref().map_err(|e| *e), init);
        self.job.end(gone);
        if self.job.over() {
            self.left_out.clear();
        }
    }

    /// after the last event: the counts as they go in OUT.end
    pub fn finish(&mut self) -> &Counts {
        // the job's pid 1 never came, or its exec went by unread: what was
        // left out as before the job may have been the job's. or its end
        // was never shown: what came after may not all be guest init's
        if self.job_ns && !self.job.over() {
            self.counts.lost += 1;
        }
        // the mark never came: the job may have started without it
        if self.before_mark() {
            self.counts.lost += 1;
        }
        // the end mark never came: what ran after the job and what's
        // guest init's can't be told apart
        if self.end.as_ref().is_some_and(|e| !e.taken) {
            self.counts.lost += 1;
        }
        self.out.flush();
        &self.counts
    }
}

fn usage() -> ExitCode {
    eprintln!(
        "usage: burner-guest procs [--job-ns] [--mark SOCK [--end SOCK]] OUT\n       burner-guest procs-mark SOCK [DIR]\n       burner-guest procs-end SOCK"
    );
    ExitCode::from(2)
}

/// procs' arguments, in this order
#[derive(Debug, PartialEq)]
pub struct Args<'a> {
    /// the job has a pid namespace of its own, and execs in this one
    /// (guest init's own tools) aren't the job's
    pub job_ns: bool,
    pub mark: Option<&'a OsString>,
    /// only with --mark: the end waits for the job's shell, which the
    /// start mark shows
    pub end: Option<&'a OsString>,
    pub out: &'a OsString,
}

pub fn args(args: &[OsString]) -> Option<Args<'_>> {
    let mut rest = args;
    let mut flag = |name: &str, with_value: bool| -> Option<Option<&OsString>> {
        match rest {
            [f, v, more @ ..] if f == name && with_value => {
                rest = more;
                Some(Some(v))
            }
            [f, more @ ..] if f == name && !with_value => {
                rest = more;
                Some(None)
            }
            _ => None,
        }
    };
    let job_ns = flag("--job-ns", false).is_some();
    let mark = flag("--mark", true).flatten();
    let end = mark.and_then(|_| flag("--end", true).flatten());
    match rest {
        [out] if !out.to_string_lossy().starts_with("--") => Some(Args {
            job_ns,
            mark,
            end,
            out,
        }),
        _ => None,
    }
}

#[cfg(not(target_os = "linux"))]
pub fn main(_args: &[OsString]) -> ExitCode {
    eprintln!("burner-guest: linux only");
    ExitCode::from(2)
}

#[cfg(not(target_os = "linux"))]
pub fn mark_main(_args: &[OsString]) -> ExitCode {
    eprintln!("burner-guest: linux only");
    ExitCode::from(2)
}

#[cfg(not(target_os = "linux"))]
pub fn end_main(_args: &[OsString]) -> ExitCode {
    eprintln!("burner-guest: linux only");
    ExitCode::from(2)
}

#[cfg(target_os = "linux")]
pub fn main(args: &[OsString]) -> ExitCode {
    let Some(a) = self::args(args) else {
        return usage();
    };
    linux::run(&a)
}

/// `procs-mark SOCK [DIR]`: guest init's mark for a listener started with
/// --mark. it returns once the listener has had every event from before
/// it: 0 then, 1 when the listener isn't there or went. with DIR it also
/// unmounts DIR (lazily, in its mount namespace) once connected, so the
/// last of guest init's setup before the job isn't an exec of its own
#[cfg(target_os = "linux")]
pub fn mark_main(args: &[OsString]) -> ExitCode {
    use std::io::Read;
    use std::os::unix::ffi::OsStrExt;
    let (sock, dir) = match args {
        [sock] => (sock, None),
        [sock, dir] => (sock, Some(dir)),
        _ => return usage(),
    };
    let Ok(mut s) = std::os::unix::net::UnixStream::connect(sock) else {
        return ExitCode::from(1);
    };
    if let Some(d) = dir.and_then(|d| std::ffi::CString::new(d.as_bytes()).ok()) {
        // SAFETY: a path we own, as a C string. a failure leaves DIR
        // mounted, which guest init sees and deals with
        unsafe { libc::umount2(d.as_ptr(), libc::MNT_DETACH) };
    }
    let mut b = [0u8; 1];
    match s.read(&mut b) {
        Ok(1) => ExitCode::SUCCESS,
        _ => ExitCode::from(1),
    }
}

/// how long `procs-end` waits for the listener to take the end once asked
pub const END_WAIT: Duration = Duration::from_secs(5);

/// `procs-end SOCK`: guest init's end mark for a listener started with
/// --end. guest init starts it before the job, so its exec is before the
/// count. it connects at once and waits for SIGUSR1, then asks, and returns
/// 0 once the listener has taken the end, 1 when it didn't within
/// [`END_WAIT`] or isn't there. SIGUSR1 is held from before the connect,
/// and the listener won't let the job start until it's connected
#[cfg(target_os = "linux")]
pub fn end_main(args: &[OsString]) -> ExitCode {
    use std::io::Read;
    let [sock] = args else {
        return usage();
    };
    // SAFETY: a signal set we own, and this process's own mask
    let set = unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGUSR1);
        libc::sigprocmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        set
    };
    let Ok(mut s) = std::os::unix::net::UnixStream::connect(sock) else {
        return ExitCode::from(1);
    };
    let mut sig = 0;
    // SAFETY: waits on the set above, which is blocked
    if unsafe { libc::sigwait(&set, &mut sig) } != 0 {
        return ExitCode::from(1);
    }
    let mut b = [0u8; 1];
    if s.write_all(b"e").is_err() || s.set_read_timeout(Some(END_WAIT)).is_err() {
        return ExitCode::from(1);
    }
    match s.read(&mut b) {
        Ok(1) if b[0] == b'1' => ExitCode::SUCCESS,
        _ => ExitCode::from(1),
    }
}

#[cfg(target_os = "linux")]
pub(crate) mod linux {
    use super::*;
    use std::ffi::OsStr;
    use std::fs::{File, OpenOptions};
    use std::io::Read;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::atomic::{AtomicBool, Ordering};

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

    fn read_capped(path: &str, cap: u64) -> std::io::Result<Vec<u8>> {
        let mut v = Vec::new();
        File::open(path)?.take(cap).read_to_end(&mut v)?;
        Ok(v)
    }

    /// /proc as the listener sees it
    pub(crate) struct Proc {
        /// with --job-ns: this pid namespace's link, whose execs are init's
        own_ns: Option<std::path::PathBuf>,
    }

    impl ProcView for Proc {
        fn in_own_ns(&self, pid: i32) -> bool {
            self.own_ns.as_ref().is_some_and(|ns| {
                std::fs::read_link(format!("/proc/{pid}/ns/pid")).is_ok_and(|l| l == *ns)
            })
        }

        fn look(&self, pid: i32) -> (Exec, Vec<i32>) {
            let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
                .ok()
                .map(|p| p.as_os_str().as_bytes().to_vec())
                .filter(|p| !p.is_empty() && p.len() <= EXE_MAX);
            let cmdline =
                read_capped(&format!("/proc/{pid}/cmdline"), CMDLINE_MAX).unwrap_or_default();
            let status = read_capped(&format!("/proc/{pid}/status"), 16 << 10).unwrap_or_default();
            let (ppid, uid, traced) = parse_status(&status);
            let e = Exec {
                ppid,
                uid,
                exe,
                cmdline,
                traced,
            };
            (e, parse_nspid(&status))
        }

        fn status(&self, pid: i32) -> Result<Vec<u8>, i32> {
            read_capped(&format!("/proc/{pid}/status"), 16 << 10)
                .map_err(|e| e.raw_os_error().unwrap_or(0))
        }

        fn now_ns(&self) -> u64 {
            mono_ns()
        }
    }

    type St = State<File, Proc>;

    /// reads until the socket is empty, and says whether it got there.
    /// `last`: the final pass after SIGTERM, which reads on until its
    /// deadline, then counts a loss: a process still making events can't
    /// hold the end up
    fn drain(fd: &OwnedFd, st: &mut St, buf: &mut [u8], last: Option<Instant>) -> bool {
        loop {
            match last {
                None if STOP.load(Ordering::Relaxed) => return false,
                Some(until) if Instant::now() >= until => {
                    st.counts.lost += 1;
                    return false;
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
                    return true;
                }
                if e != Some(libc::EINTR) {
                    // ENOBUFS: the kernel dropped events. counted, so a
                    // flood shows as lost and never as a clean list
                    st.overflow();
                    return false;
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

    /// --end's channel to procs-end: its socket until it connects, then the
    /// connection, which says when guest init asks for the end
    enum EndChan {
        Listening(UnixListener, OsString),
        Connected(UnixStream),
        Asked(UnixStream),
        Gone,
    }

    impl EndChan {
        fn fd(&self) -> libc::c_int {
            match self {
                EndChan::Listening(l, _) => l.as_raw_fd(),
                EndChan::Connected(c) => c.as_raw_fd(),
                EndChan::Asked(_) | EndChan::Gone => -1,
            }
        }

        /// procs-end connected: the socket goes, so no one else can
        fn accept(&mut self) {
            if let EndChan::Listening(l, path) = self
                && let Ok((c, _)) = l.accept()
            {
                let _ = std::fs::remove_file(&*path);
                *self = match c.set_nonblocking(true) {
                    Ok(()) => EndChan::Connected(c),
                    Err(_) => EndChan::Gone,
                };
            }
        }

        /// the connection is readable: an ask, or procs-end gone
        fn read(&mut self) {
            let EndChan::Connected(c) = self else {
                return;
            };
            let mut b = [0u8; 1];
            match c.read(&mut b) {
                Ok(1) => {
                    let EndChan::Connected(c) = std::mem::replace(self, EndChan::Gone) else {
                        unreachable!()
                    };
                    *self = EndChan::Asked(c);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                _ => *self = EndChan::Gone,
            }
        }
    }

    /// the pid of the process on the other end of a unix connection
    fn peer_pid(c: &UnixStream) -> Option<i32> {
        // SAFETY: getsockopt into a ucred we own, with its size
        unsafe {
            let mut cred: libc::ucred = std::mem::zeroed();
            let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
            let r = libc::getsockopt(
                c.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                &mut cred as *mut libc::ucred as *mut libc::c_void,
                &mut len,
            );
            (r == 0 && cred.pid > 0).then_some(cred.pid)
        }
    }

    /// guest init's mark came: every event queued before it is fed first,
    /// then the count starts, then init hears back and starts the job. the
    /// socket goes, so only that first connection is ever the mark. with
    /// --end, procs-end has to be connected first (2s at most), so its exec
    /// is before the count, and the shell the mark came from is the one the
    /// end waits for
    fn take_mark(
        sock: &UnixListener,
        path: &OsStr,
        end: &mut EndChan,
        fd: &OwnedFd,
        st: &mut St,
        buf: &mut [u8],
    ) -> bool {
        let Ok((mut conn, _)) = sock.accept() else {
            return false;
        };
        let until = Instant::now() + Duration::from_secs(2);
        while matches!(end, EndChan::Listening(..)) && Instant::now() < until {
            let mut p = libc::pollfd {
                fd: end.fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: one pollfd we own
            if unsafe { libc::poll(&mut p, 1, 50) } > 0 {
                end.accept();
            }
            if STOP.load(Ordering::Relaxed) {
                return true;
            }
        }
        while !drain(fd, st, buf, None) {
            if STOP.load(Ordering::Relaxed) {
                return true;
            }
        }
        // procs-mark waits for the answer, so it's still there to read.
        // the job's shell is its parent
        if let Some(ppid) = peer_pid(&conn).and_then(|m| {
            let status = read_capped(&format!("/proc/{m}/status"), 16 << 10).ok()?;
            parse_status(&status).0
        }) && ppid > 1
        {
            st.wrapper(ppid);
        }
        st.mark();
        let _ = conn.write_all(b"1");
        let _ = std::fs::remove_file(path);
        true
    }

    /// guest init asked for the end: it's taken once every event queued
    /// before the ask has been fed and the job's shell has exited. one
    /// procs-end isn't there to hear about still ends the count, and is
    /// counted lost
    fn try_end(end: &mut EndChan, fd: &OwnedFd, st: &mut St, buf: &mut [u8]) {
        if !matches!(end, EndChan::Asked(_)) {
            return;
        }
        while !drain(fd, st, buf, None) {
            if STOP.load(Ordering::Relaxed) {
                return;
            }
        }
        if !st.end_ready() {
            return;
        }
        st.take_end();
        if let EndChan::Asked(mut c) = std::mem::replace(end, EndChan::Gone)
            && c.write_all(b"1").is_err()
        {
            st.counts.lost += 1;
        }
    }

    pub fn run(a: &Args) -> ExitCode {
        let (out, job_ns, mark) = (a.out, a.job_ns, a.mark);
        let started = Instant::now();
        let start_ns = mono_ns();
        catch_signals();
        // first in line for the cpu when an event wakes it, so a process
        // that execs and exits at once is still there when /proc is read:
        // on 1 vcpu it otherwise runs to its end before the listener does.
        // not a realtime class, which a flood of execs could starve the
        // VM with. it stays the guest's word: a job can renice itself or
        // go realtime, and then its quick execs show as lost
        // SAFETY: setpriority on this process only
        unsafe { libc::setpriority(libc::PRIO_PROCESS as _, 0, -20) };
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
        let proc = Proc {
            own_ns: job_ns
                .then(|| std::fs::read_link("/proc/self/ns/pid").ok())
                .flatten(),
        };
        // SAFETY: getpid can't fail
        let me = unsafe { libc::getpid() };
        // with --job-ns and no link to go by, nothing can be told apart
        // from init's: every exec counts, and the end is never shown
        let job_ns = job_ns && proc.own_ns.is_some();
        let mut st = State::new(Out::new(file), proc, me, start_ns, job_ns);
        let mut buf = vec![0u8; 16 << 10];
        // the marks' sockets, before ready, so they're there before the job
        let listen = |path: &OsString| {
            let _ = std::fs::remove_file(path);
            UnixListener::bind(path)
                .ok()
                .filter(|l| l.set_nonblocking(true).is_ok())
        };
        let mut sock = None;
        if let Some(path) = mark {
            let Some(l) = listen(path) else {
                write_end(out, "END error=mark\n");
                return ExitCode::from(1);
            };
            sock = Some(l);
            st.wait_for_mark();
        }
        let mut end = EndChan::Gone;
        if let Some(path) = a.end {
            let Some(l) = listen(path) else {
                write_end(out, "END error=mark\n");
                return ExitCode::from(1);
            };
            end = EndChan::Listening(l, path.clone());
            st.wait_for_end();
        }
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
            let mut p = [
                libc::pollfd {
                    fd: fd.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: sock.as_ref().map_or(-1, |s| s.as_raw_fd()),
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: end.fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            // SAFETY: three pollfds we own, -1 ones skipped. 100ms keeps
            // SIGTERM and the once a second flush prompt
            let r = unsafe { libc::poll(p.as_mut_ptr(), 3, 100) };
            if r > 0 && p[0].revents != 0 {
                drain(&fd, &mut st, &mut buf, None);
            }
            if r > 0 && p[2].revents != 0 {
                end.accept();
                end.read();
            }
            if r > 0
                && p[1].revents != 0
                && let (Some(s), Some(path)) = (&sock, mark)
                && take_mark(s, path, &mut end, &fd, &mut st, &mut buf)
            {
                sock = None;
            }
            try_end(&mut end, &fd, &mut st, &mut buf);
            st.out.tick();
        }
        if let EndChan::Listening(_, path) = &end {
            let _ = std::fs::remove_file(path);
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
        let counts = st.finish();
        write_end(out, &end_line(counts, started.elapsed()));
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
            [Event::Exit(42, 256, 5_000_000_000)]
        );
        // a thread's exit is kept apart, its exec can't be
        assert_eq!(parse(&msg(PROC_EVENT_EXEC, 43, 42, &[])), []);
        assert_eq!(
            parse(&msg(PROC_EVENT_EXIT, 43, 42, &[0, 17])),
            [Event::ThreadExit(43, 42)]
        );
        // a fork that makes a thread, from any thread of the group
        assert_eq!(
            parse(&msg(PROC_EVENT_FORK, 43, 42, &[44, 42])),
            [Event::Thread(44, 42)]
        );
        // a new process's fork, and other events, are ignored
        assert_eq!(parse(&msg(PROC_EVENT_FORK, 42, 42, &[45, 45])), []);
        assert_eq!(parse(&msg(PROC_EVENT_FORK, 42, 42, &[45])), []);
        assert_eq!(parse(&msg(0x0000_0004, 42, 42, &[0, 0])), []);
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
        assert_eq!(parse_status(s), (Some(1), Some(1000), true));
        let t = |s: &str| parse_status(format!("PPid:\t1\nTracerPid:\t{s}\n").as_bytes()).2;
        assert!(!t("0"));
        assert!(t("412"));
        assert!(t("x"));
        assert_eq!(parse_status(b"Name:\tx\xff\n"), (None, None, true));
        assert_eq!(parse_status(b"PPid:\tzz\nUid:\n"), (None, None, true));
    }

    #[test]
    fn nspid() {
        let s = b"Name:\tsh\nPid:\t373\nPPid:\t370\nNSpid:\t373\t1\nNSpgid:\t373\t1\n";
        assert_eq!(parse_nspid(s), [373, 1]);
        assert_eq!(parse_nspid(b"NSpid:\t9\n"), [9]);
        assert_eq!(parse_nspid(b"Pid:\t9\n"), Vec::<i32>::new());
        assert_eq!(parse_nspid(b""), Vec::<i32>::new());
    }

    /// the events in order, as the listener hands them to JobNs, with what
    /// /proc says after the last thread's exit
    fn feed(j: &mut JobNs, events: &[Event], proc_says: Option<bool>) {
        for e in events {
            let last = match *e {
                Event::Exec(pid, _) => {
                    j.exec(pid, &[]);
                    false
                }
                Event::Thread(tid, tgid) => {
                    j.thread(tid, tgid);
                    false
                }
                Event::Exit(pid, ..) => j.exit(pid, pid),
                Event::ThreadExit(tid, tgid) => j.exit(tid, tgid),
            };
            if last {
                j.end(proc_says);
            }
        }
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
        assert!(!j.exit(390, 390));
        assert!(!j.exit(380, 380));
        // one already gone when it was read has no NSpid to go by
        j.exec(395, &[]);
        assert!(j.seen() && !j.over(), "the job's namespace is still there");
        assert!(j.exit(373, 373), "its pid 1's only thread");
        j.end(Some(true));
        assert!(j.over());
        // and stays over, whatever reuses the pids
        j.exec(400, &[400, 1]);
        assert!(!j.exit(400, 400));
        j.thread(401, 373);
        assert!(!j.exit(401, 373));
        assert!(j.over());

        // its pid 1 never seen: never over, and the listener counts a loss
        let mut j = JobNs::default();
        j.exec(380, &[380, 5]);
        j.exec(395, &[]);
        assert!(!j.exit(380, 380));
        assert!(!j.exit(395, 395));
        assert!(!j.seen() && !j.over());
        // a pid 1 a level down that isn't the pid it says
        j.exec(12, &[13, 1]);
        assert!(!j.exit(12, 12));
        assert!(!j.exit(13, 13));
        assert!(!j.over());
    }

    #[test]
    fn the_jobs_pid_1_leader_exiting_isnt_its_end() {
        // pid 1 makes a thread, its leader exits, and the thread starts a
        // process that execs: that exec is the job's
        let mut j = JobNs::default();
        j.exec(373, &[373, 1]);
        feed(
            &mut j,
            &[Event::Thread(374, 373), Event::Exit(373, 0, 0)],
            Some(true),
        );
        assert!(!j.over(), "a thread of pid 1 is still there");
        feed(&mut j, &[Event::Exec(380, 0)], Some(true));
        assert!(!j.over(), "the thread's child's exec is the job's");
        // a thread that thread makes, and the first one going
        feed(
            &mut j,
            &[Event::Thread(375, 373), Event::ThreadExit(374, 373)],
            Some(true),
        );
        assert!(!j.over());
        // threads of other groups don't count
        feed(
            &mut j,
            &[Event::Thread(376, 380), Event::ThreadExit(376, 380)],
            Some(true),
        );
        assert!(!j.over());
        // the last one: over, if /proc agrees
        feed(&mut j, &[Event::ThreadExit(375, 373)], Some(true));
        assert!(j.over());

        // /proc says the group is still there, or can't say: never over,
        // so every exec still counts and the listener counts a loss
        for says in [Some(false), None] {
            let mut j = JobNs::default();
            j.exec(373, &[373, 1]);
            feed(&mut j, &[Event::Exit(373, 0, 0)], says);
            assert!(!j.over(), "{says:?}");
        }

        // a thread of pid 1 execs: its old tid sends no exit, so the end
        // can't be shown, whichever way round the leader's exit comes
        for leader_first in [true, false] {
            let mut j = JobNs::default();
            j.exec(373, &[373, 1]);
            j.thread(374, 373);
            let ev = if leader_first {
                [Event::Exit(373, 9, 0), Event::Exec(373, 0)]
            } else {
                [Event::Exec(373, 0), Event::Exit(373, 9, 0)]
            };
            feed(&mut j, &ev, Some(true));
            feed(&mut j, &[Event::Exit(373, 0, 0)], Some(true));
            assert!(!j.over(), "leader first: {leader_first}");
        }
    }

    #[test]
    fn whether_pid_1s_group_is_gone() {
        let st = |state: &str, threads: u32| {
            format!("Name:\tsh\nState:\t{state}\nTgid:\t373\nNSpid:\t373\t1\nThreads:\t{threads}\n")
        };
        let gone = |s: &str| init_gone(Ok(s.as_bytes()), 373);
        assert_eq!(gone(&st("S (sleeping)", 1)), Some(false));
        // its leader a zombie, another thread still running
        assert_eq!(gone(&st("Z (zombie)", 2)), Some(false));
        assert_eq!(gone(&st("Z (zombie)", 1)), Some(true));
        // as a VM showed it at pid 1's exit, its release under way
        assert_eq!(gone(&st("Z (zombie)", 0)), Some(true));
        assert_eq!(gone(&st("S (sleeping)", 0)), Some(false));
        assert_eq!(gone(&st("X (dead)", 1)), Some(true));
        // reaped, or the pid taken by another process since
        assert_eq!(init_gone(Err(libc::ENOENT), 373), Some(true));
        // read while its parent reaped it: the file opened, the task gone
        assert_eq!(init_gone(Err(libc::ESRCH), 373), Some(true));
        assert_eq!(gone("NSpid:\t373\nState:\tR\nThreads:\t1\n"), Some(true));
        assert_eq!(gone("NSpid:\t373\t4\nState:\tR\nThreads:\t1\n"), Some(true));
        // can't tell
        assert_eq!(init_gone(Err(libc::EACCES), 373), None);
        assert_eq!(init_gone(Err(0), 373), None);
        assert_eq!(gone(""), None);
        assert_eq!(gone("NSpid:\t373\t1\nState:\tZ\n"), None);
        assert_eq!(gone("NSpid:\t373\t1\nThreads:\t1\n"), None);
        assert_eq!(gone("NSpid:\t373\t1\nState:\tZ\nThreads:\tx\n"), None);
    }

    #[test]
    fn lines() {
        let e = Exec {
            ppid: Some(1),
            uid: Some(0),
            exe: Some(b"/bin/busybox".to_vec()),
            cmdline: b"ls\0\0a b\0".to_vec(),
            traced: false,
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
            traced: false,
        };
        assert!(x_line(Duration::from_secs(99_999), i32::MAX, &e).len() < 20 << 10);
        let e = Exec {
            cmdline: vec![0xff; CMDLINE_MAX as usize],
            ..e
        };
        assert!(x_line(Duration::from_secs(99_999), i32::MAX, &e).len() < 20 << 10);
    }

    /// /proc as the listener would find it, set by the test between events.
    /// pid: in the listener's own namespace, NSpid
    #[derive(Default)]
    struct FakeProc {
        procs: std::collections::HashMap<i32, (bool, Vec<i32>)>,
        /// what /proc/PID/exe says now
        exes: std::collections::HashMap<i32, Vec<u8>>,
        /// pids whose status has a TracerPid now
        traced: std::collections::HashSet<i32>,
        /// pids whose status read gets ESRCH: open, then the reap
        reaping: std::collections::HashSet<i32>,
        /// when the listener reads, monotonic ns
        now: u64,
    }

    impl ProcView for FakeProc {
        fn in_own_ns(&self, pid: i32) -> bool {
            self.procs.get(&pid).is_some_and(|p| p.0)
        }
        fn look(&self, pid: i32) -> (Exec, Vec<i32>) {
            let nspid = self
                .procs
                .get(&pid)
                .map(|p| p.1.clone())
                .unwrap_or_default();
            let e = Exec {
                exe: self.exes.get(&pid).cloned(),
                traced: self.traced.contains(&pid),
                ..Exec::default()
            };
            (e, nspid)
        }
        fn status(&self, pid: i32) -> Result<Vec<u8>, i32> {
            if self.reaping.contains(&pid) {
                return Err(libc::ESRCH);
            }
            let (_, nspid) = self.procs.get(&pid).ok_or(libc::ENOENT)?;
            let ns: Vec<String> = nspid.iter().map(|n| n.to_string()).collect();
            Ok(format!("State:\tS\nNSpid:\t{}\nThreads:\t1\n", ns.join("\t")).into_bytes())
        }
        fn now_ns(&self) -> u64 {
            self.now
        }
    }

    type Fed = State<Vec<u8>, FakeProc>;

    /// a --job-ns listener (pid 99) that has seen the job's pid 1, 373
    fn listener() -> Fed {
        let mut st = State::new(Out::new(Vec::new()), FakeProc::default(), 99, 0, true);
        st.proc.procs.insert(373, (false, vec![373, 1]));
        st.event(Event::Exec(373, 10));
        assert!(st.job.seen());
        st
    }

    /// the job's pid 1 goes at TS, and with it the namespace
    fn job_ends(st: &mut Fed, ts: u64) {
        st.proc.procs.remove(&373);
        st.event(Event::Exit(373, 0, ts));
        assert!(st.job.over());
    }

    /// what OUT has so far
    fn out(st: &mut Fed) -> String {
        st.out.flush();
        String::from_utf8(st.out.w.get_ref().clone()).unwrap()
    }

    fn x_lines(st: &mut Fed) -> usize {
        st.out.flush();
        st.out
            .w
            .get_ref()
            .split(|c| *c == b'\n')
            .filter(|l| l.starts_with(b"X "))
            .count()
    }

    #[test]
    fn a_job_exec_whose_pid_went_to_init_before_the_read_isnt_dropped() {
        // under a backlog: a job process, 380, execs at 20 and exits at 30.
        // by the time the listener gets to its exec (100) the pid is one of
        // guest init's processes
        let mut st = listener();
        st.proc.procs.insert(380, (true, vec![380]));
        st.proc.now = 100;
        st.event(Event::Exec(380, 20));
        st.event(Event::Exit(380, 0, 30));
        job_ends(&mut st, 40);
        let c = st.finish();
        assert_eq!((c.started, c.lost), (1, 1), "the exec can't be vouched for");

        // the same pid's exec read while it was still guest init's own: its
        // exit comes after the read, so the word holds
        let mut st = listener();
        st.proc.procs.insert(390, (true, vec![390]));
        st.proc.now = 100;
        st.event(Event::Exec(390, 50));
        st.event(Event::Exit(390, 0, 150));
        // one of init's still there at the end, with no exit at all
        st.proc.procs.insert(391, (true, vec![391]));
        st.event(Event::Exec(391, 60));
        job_ends(&mut st, 200);
        let c = st.finish();
        assert_eq!((c.started, c.lost), (1, 0));
        assert_eq!(x_lines(&mut st), 1);

        // an exit stamped the very ns of the read is taken as before it
        let mut st = listener();
        st.proc.procs.insert(380, (true, vec![380]));
        st.proc.now = 100;
        st.event(Event::Exec(380, 20));
        st.event(Event::Exit(380, 0, 100));
        job_ends(&mut st, 200);
        assert_eq!(st.finish().lost, 1);

        // a process that execs twice and exits between the two reads: both
        // execs were on its pid when they happened, the second read may not be
        let mut st = listener();
        st.proc.procs.insert(380, (true, vec![380]));
        st.proc.now = 100;
        st.event(Event::Exec(380, 20));
        st.proc.now = 300;
        st.event(Event::Exec(380, 25));
        st.event(Event::Exit(380, 0, 200));
        job_ends(&mut st, 400);
        assert_eq!(st.finish().lost, 2);
    }

    #[test]
    fn pid_1_read_mid_reap_ends_the_namespace() {
        // a docker run's end on the mac: pid 1's status opened, then ESRCH
        // as unshare reaped it. the end is taken, and guest init's execs
        // after it, gone by their read, aren't the job's
        let mut st = listener();
        st.proc.reaping.insert(373);
        st.event(Event::Exit(373, 0, 40));
        assert!(st.job.over());
        st.event(Event::Exec(400, 50));
        st.event(Event::Exit(400, 0, 51));
        let c = st.finish();
        assert_eq!((c.started, c.lost), (1, 0));
        // pid 1's own line, nothing after it
        assert_eq!(x_lines(&mut st), 1);
    }

    #[test]
    fn only_execs_left_out_in_the_jobs_window_are_held() {
        // before the job's pid 1: init's, whatever the pid does after
        let mut st = State::new(Out::new(Vec::new()), FakeProc::default(), 99, 0, true);
        st.proc.procs.insert(370, (true, vec![370]));
        st.proc.now = 100;
        st.event(Event::Exec(370, 5));
        st.event(Event::Exit(370, 0, 6));
        st.proc.procs.insert(373, (false, vec![373, 1]));
        st.event(Event::Exec(373, 10));
        // after its end: every process in the namespace has exited before
        // the end's event, so an exit after it is no job process's
        st.proc.procs.insert(380, (true, vec![380]));
        st.event(Event::Exec(380, 20));
        job_ends(&mut st, 30);
        st.event(Event::Exit(380, 0, 31));
        st.event(Event::Exec(381, 40));
        st.event(Event::Exit(381, 0, 41));
        let c = st.finish();
        assert_eq!((c.started, c.lost), (1, 0));

        // without --job-ns nothing is left out
        let mut st = State::new(Out::new(Vec::new()), FakeProc::default(), 99, 0, false);
        st.proc.procs.insert(380, (true, vec![380]));
        st.event(Event::Exec(380, 20));
        st.event(Event::Exit(380, 0, 30));
        let c = st.finish();
        assert_eq!((c.started, c.lost), (1, 0));
    }

    #[test]
    fn left_out() {
        let mut l = LeftOut::default();
        assert!(l.add(5, 100));
        assert_eq!(l.exit(5, 99), 1);
        // the exit took it: a second one is the next process's
        assert_eq!(l.exit(5, 99), 0);
        assert!(l.add(5, 100));
        assert_eq!(l.exit(5, 101), 0);
        assert!(l.add(5, 100));
        l.clear();
        assert_eq!(l.exit(5, 1), 0);
        // full: a new pid can't be held, one already held can
        for p in 0..LEFT_OUT_MAX as i32 {
            assert!(l.add(p, 10));
        }
        assert!(!l.add(-1, 10));
        assert!(l.add(7, 20));
        assert_eq!(l.exit(7, 15), 2);
        assert!(l.add(-1, 10));
    }

    #[test]
    fn a_counted_exec_read_after_its_pid_changed_hands_is_unread() {
        // a job process, 380, execs at 20 and exits at 30. by the read at
        // 100 its pid is a new process's, /bin/sh, still in the job's
        // namespace: counted, but its X line has sh's exe. the U line says
        // it may not be 380's own
        let sh = hex(b"/bin/sh");
        let mut st = listener();
        st.proc.procs.insert(380, (false, vec![380, 5]));
        st.proc.exes.insert(380, b"/bin/sh".to_vec());
        st.proc.now = 100;
        st.event(Event::Exec(380, 20));
        st.event(Event::Exit(380, 0, 30));
        assert_eq!(
            out(&mut st),
            format!("X 0.000 373 - - -\nX 0.000 380 - - {sh}\nU 380 1\nQ 380 0\n")
        );
        job_ends(&mut st, 40);
        assert_eq!((st.counts.started, st.counts.listed), (2, 2));

        // read while it was still its own: its exit comes after the read
        let mut st = listener();
        st.proc.procs.insert(380, (false, vec![380, 5]));
        st.proc.exes.insert(380, b"/bin/sh".to_vec());
        st.proc.now = 100;
        st.event(Event::Exec(380, 20));
        st.event(Event::Exit(380, 0, 150));
        assert!(!out(&mut st).contains("U "));

        // an exit stamped the very ns of the read is taken as before it
        let mut st = listener();
        st.proc.procs.insert(380, (false, vec![380, 5]));
        st.proc.now = 100;
        st.event(Event::Exec(380, 20));
        st.event(Event::Exit(380, 0, 100));
        assert!(out(&mut st).contains("\nU 380 1\nQ 380 0\n"));

        // one process that execs twice and exits between the two reads: the
        // first read came after the second exec, the second after the exit,
        // so each is unread once, when what shows it comes
        let mut st = listener();
        st.proc.procs.insert(380, (false, vec![380, 5]));
        st.proc.now = 100;
        st.event(Event::Exec(380, 20));
        st.proc.now = 300;
        st.event(Event::Exec(380, 25));
        st.event(Event::Exit(380, 0, 200));
        // and the next process on that pid starts again from nothing
        st.proc.now = 400;
        st.event(Event::Exec(380, 350));
        st.event(Event::Exit(380, 0, 500));
        let o = out(&mut st);
        assert!(
            o.contains("X 0.000 380 - - -\nU 380 1\nX 0.000 380 - - -\nU 380 1\nQ 380 0\n"),
            "{o}"
        );
        assert_eq!(o.matches("U ").count(), 2, "{o}");

        // without --job-ns the same
        let mut st = State::new(Out::new(Vec::new()), FakeProc::default(), 99, 0, false);
        st.proc.now = 100;
        st.event(Event::Exec(380, 20));
        st.event(Event::Exit(380, 0, 30));
        assert!(out(&mut st).ends_with("U 380 1\nQ 380 0\n"));
    }

    #[test]
    fn execs_from_before_a_drop_are_unread() {
        // the kernel dropped events by 500: an exec from before then may
        // have lost its exit, and its pid have gone to another process
        let mut st = listener();
        st.proc.exes.insert(380, b"/bin/sh".to_vec());
        st.proc.exes.insert(381, b"/bin/sh".to_vec());
        st.proc.now = 500;
        st.overflow();
        st.proc.now = 600;
        st.event(Event::Exec(380, 450));
        // one from after it is read as ever
        st.event(Event::Exec(381, 550));
        let o = out(&mut st);
        // the job's pid 1, still open at the drop, is unread too
        assert_eq!(
            o,
            format!(
                "X 0.000 373 - - -\nU 373 1\nX 0.000 380 - - -\nX 0.000 381 - - {}\n",
                hex(b"/bin/sh")
            )
        );
        assert_eq!(st.counts.lost, 1);
        // it was written unread, so its exit has nothing to add
        st.event(Event::Exit(380, 0, 700));
        assert!(out(&mut st).ends_with("X 0.000 381 - - 2f62696e2f7368\nQ 380 0\n"));

        // one left out as init's from before it can't be held either
        let mut st = listener();
        st.proc.procs.insert(390, (true, vec![390]));
        st.proc.now = 500;
        st.overflow();
        st.event(Event::Exec(390, 450));
        st.event(Event::Exit(390, 0, 900));
        assert_eq!(st.counts.lost, 2);
    }

    #[test]
    fn u_lines_have_room_past_the_cap() {
        let mut o = Out::new(Vec::new());
        let x = format!("X {}\n", "a".repeat(1000));
        while o.line(&x) {}
        assert!(o.full);
        assert!(o.bytes + x.len() as u64 + U_ROOM > FILE_MAX);
        assert!(!o.line("Q 1 0\n"));
        for _ in 0..LISTED_MAX {
            assert!(o.u_line(&u_line(i32::MAX, LISTED_MAX)));
        }
        assert!(o.bytes <= FILE_MAX);
    }

    #[test]
    fn a_read_after_the_same_pids_next_exec_is_unread() {
        // 380 execs a, then b, both before the listener reads a's exec at
        // 100: the read is b's, with no exit to show it. b's exec is
        // stamped before the read, so a's line is unread before b's
        let b = hex(b"/bin/b");
        let mut st = listener();
        st.proc.procs.insert(380, (false, vec![380, 5]));
        st.proc.exes.insert(380, b"/bin/b".to_vec());
        st.proc.now = 100;
        st.event(Event::Exec(380, 20));
        st.event(Event::Exec(380, 50));
        st.event(Event::Exit(380, 0, 200));
        assert_eq!(
            out(&mut st),
            format!(
                "X 0.000 373 - - -\nX 0.000 380 - - {b}\nU 380 1\nX 0.000 380 - - {b}\nQ 380 0\n"
            )
        );

        // the next exec stamped after the read: the read was of the first
        // one's program (sh -c exec'ing its command)
        let mut st = listener();
        st.proc.procs.insert(380, (false, vec![380, 5]));
        st.proc.now = 100;
        st.event(Event::Exec(380, 20));
        st.proc.now = 300;
        st.event(Event::Exec(380, 150));
        st.event(Event::Exit(380, 0, 400));
        assert!(!out(&mut st).contains("U "));

        // a, b and c before the first read: both earlier lines, once each,
        // and c's own exit after its read leaves it named
        let mut st = listener();
        st.proc.procs.insert(380, (false, vec![380, 5]));
        st.proc.now = 100;
        st.event(Event::Exec(380, 20));
        st.event(Event::Exec(380, 30));
        st.event(Event::Exec(380, 40));
        st.event(Event::Exit(380, 0, 200));
        let o = out(&mut st);
        assert!(o.ends_with("X 0.000 380 - - -\nU 380 1\nX 0.000 380 - - -\nU 380 1\nX 0.000 380 - - -\nQ 380 0\n"), "{o}");

        // a read that straddles the next exec: that exec is stamped before
        // the read's end, which is when the read is taken to be
        let mut st = listener();
        st.proc.procs.insert(380, (false, vec![380, 5]));
        st.proc.now = 100;
        st.event(Event::Exec(380, 20));
        st.event(Event::Exec(380, 100));
        assert!(out(&mut st).ends_with("U 380 1\nX 0.000 380 - - -\n"));

        // traced at the read: the next exec may have sat in its tracer's
        // exec stop, shown in /proc and not yet stamped, so the stamp after
        // the read doesn't clear it. an exit after the read does, as ever
        let mut st = listener();
        st.proc.procs.insert(380, (false, vec![380, 5]));
        st.proc.traced.insert(380);
        st.proc.now = 100;
        st.event(Event::Exec(380, 20));
        st.proc.now = 300;
        st.event(Event::Exec(380, 150));
        st.event(Event::Exit(380, 0, 400));
        let o = out(&mut st);
        assert!(
            o.ends_with("X 0.000 380 - - -\nU 380 1\nX 0.000 380 - - -\nQ 380 0\n"),
            "{o}"
        );

        // a next exec of a pid whose line went past the cap writes nothing
        let mut st = listener();
        st.counts.listed = LISTED_MAX as u64;
        st.proc.now = 100;
        st.event(Event::Exec(380, 20));
        st.event(Event::Exec(380, 50));
        assert!(!out(&mut st).contains("U "));
    }

    #[test]
    fn a_drop_makes_every_open_line_unread() {
        // 380's exec is received and read at 100, by when its exit at 90 had
        // been dropped and the pid gone to /bin/sh. the drop is reported
        // after the read: that line, and every other one still open, is
        // unread then. one whose exit came already isn't touched
        let mut st = listener();
        st.proc.exes.insert(370, b"/bin/x".to_vec());
        st.proc.now = 5;
        st.event(Event::Exec(370, 1));
        st.event(Event::Exec(371, 2));
        st.event(Event::Exit(371, 0, 10));
        st.proc.exes.insert(380, b"/bin/sh".to_vec());
        st.proc.now = 100;
        st.event(Event::Exec(380, 20));
        st.proc.now = 110;
        st.overflow();
        let o = out(&mut st);
        assert!(
            o.ends_with(&format!(
                "X 0.000 380 - - {}\nU 370 1\nU 373 1\nU 380 1\n",
                hex(b"/bin/sh")
            )),
            "{o}"
        );
        assert_eq!(o.matches("U 371").count(), 0, "{o}");
        // the next process on 380 exits: nothing more to say about it
        st.event(Event::Exit(380, 0, 300));
        assert!(out(&mut st).ends_with("U 380 1\nQ 380 0\n"));
        // a second drop with nothing new open writes nothing
        st.overflow();
        assert_eq!(out(&mut st).matches("U ").count(), 3);
        assert_eq!(st.counts.lost, 2);
    }

    /// guest init's setup exec chain on one pid, as debian-systemd's unit
    /// mode runs it: setsid, sh -c, exec unshare, exec sh burner-init
    /// jobns, each stamped before the read of the one before it, and the
    /// last read at 100 showing that sh
    fn init_chain(st: &mut Fed) {
        st.proc.exes.insert(420, b"/usr/bin/dash".to_vec());
        st.proc.now = 100;
        for ts in [62, 64, 66, 70] {
            st.event(Event::Exec(420, ts));
        }
        // and one of init's own gone before its read
        st.event(Event::Exec(413, 60));
    }

    #[test]
    fn nothing_before_guest_inits_mark_counts() {
        // unit mode (no --job-ns): init's chain before the mark is left
        // out whole, then the job's execs count as ever
        let mut st = State::new(Out::new(Vec::new()), FakeProc::default(), 99, 0, false);
        st.wait_for_mark();
        init_chain(&mut st);
        st.event(Event::Exit(413, 0, 101));
        st.overflow();
        st.mark();
        st.proc.exes.insert(500, b"/usr/bin/ls".to_vec());
        st.proc.now = 200;
        st.event(Event::Exec(500, 150));
        st.event(Event::Exit(500, 0, 300));
        let o = out(&mut st);
        assert_eq!(
            o,
            format!("X 0.000 500 - - {}\nQ 500 0\n", hex(b"/usr/bin/ls"))
        );
        let c = st.finish();
        assert_eq!((c.started, c.lost, c.listed), (1, 0, 1));

        // after the mark round 9's rule still holds for the job's own:
        // a then b before a's read, so a's line is unread
        let mut st = State::new(Out::new(Vec::new()), FakeProc::default(), 99, 0, false);
        st.wait_for_mark();
        init_chain(&mut st);
        st.mark();
        st.proc.now = 400;
        st.event(Event::Exec(500, 300));
        st.event(Event::Exec(500, 350));
        let o = out(&mut st);
        assert!(o.contains("U 500 1\n"), "{o}");
        st.event(Event::Exit(500, 0, 500));
        assert_eq!(st.finish().started, 2);

        // the mark never came: the job may have run without it
        let mut st = State::new(Out::new(Vec::new()), FakeProc::default(), 99, 0, false);
        st.wait_for_mark();
        init_chain(&mut st);
        assert_eq!(st.finish().lost, 1);
        assert_eq!(x_lines(&mut st), 0);

        // a mark without --mark does nothing
        let mut st = State::new(Out::new(Vec::new()), FakeProc::default(), 99, 0, false);
        st.mark();
        st.event(Event::Exec(500, 10));
        assert_eq!(st.counts.started, 1);
    }

    #[test]
    fn with_a_job_namespace_the_mark_comes_after_its_pid_1_and_the_start_hook() {
        // the job's pid 1, then the start hook's dockerd running a version
        // probe that exits before the listener reads it, then the mark
        let mut st = State::new(Out::new(Vec::new()), FakeProc::default(), 99, 0, true);
        st.wait_for_mark();
        st.proc.procs.insert(373, (false, vec![373, 1]));
        st.event(Event::Exec(373, 10));
        assert!(st.job.seen(), "pid 1 is still looked for before the mark");
        // guest init's own, and pid 1 making a thread
        st.proc.procs.insert(371, (true, vec![371]));
        st.event(Event::Exec(371, 11));
        st.event(Event::Thread(374, 373));
        st.event(Event::Exec(380, 20));
        st.event(Event::Exit(380, 0, 21));
        st.mark();
        st.proc.procs.insert(390, (false, vec![390, 9]));
        st.proc.exes.insert(390, b"/bin/sh".to_vec());
        st.proc.now = 60;
        st.event(Event::Exec(390, 50));
        st.event(Event::Exit(390, 0, 70));
        st.event(Event::ThreadExit(374, 373));
        job_ends(&mut st, 80);
        let c = st.finish();
        assert_eq!((c.started, c.lost), (1, 0));
        assert_eq!(
            out(&mut st),
            format!("X 0.000 390 - - {}\nQ 390 0\n", hex(b"/bin/sh"))
        );
    }

    #[test]
    fn unit_modes_count_ends_at_guest_inits_end_mark() {
        // unit mode: the start mark from procs-mark, whose parent is the
        // job's shell, 420. the job runs 500 and leaves 510 running, the
        // shell exits, guest init asks for the end, then its own cleanup
        // (600) and the background job's next exec (510 again)
        let start = |st: &mut Fed| {
            st.wait_for_mark();
            st.wait_for_end();
            init_chain(st);
            st.wrapper(420);
            st.mark();
            st.proc.exes.insert(500, b"/usr/bin/ls".to_vec());
            st.proc.exes.insert(510, b"/usr/bin/sleep".to_vec());
            st.proc.now = 200;
            st.event(Event::Exec(500, 150));
            st.event(Event::Exec(510, 160));
            st.event(Event::Exit(500, 0, 300));
        };
        let mut st = State::new(Out::new(Vec::new()), FakeProc::default(), 99, 0, false);
        start(&mut st);
        assert!(!st.end_ready(), "the job's shell is still there");
        st.event(Event::Exit(420, 0, 400));
        assert!(st.end_ready());
        st.take_end();
        st.proc.exes.insert(600, b"/usr/bin/cat".to_vec());
        st.proc.now = 600;
        st.event(Event::Exec(600, 500));
        st.event(Event::Exit(600, 0, 510));
        // 510's next exec after its read: still takes the line back
        st.event(Event::Exec(510, 150));
        let o = out(&mut st);
        assert_eq!(
            o,
            format!(
                "X 0.000 500 - - {}\nX 0.000 510 - - {}\nQ 500 0\nU 510 1\n",
                hex(b"/usr/bin/ls"),
                hex(b"/usr/bin/sleep")
            )
        );
        let c = st.finish();
        assert_eq!((c.started, c.listed, c.lost), (2, 2, 0));

        // the end never taken: incomplete
        let mut st = State::new(Out::new(Vec::new()), FakeProc::default(), 99, 0, false);
        start(&mut st);
        st.event(Event::Exit(420, 0, 400));
        st.event(Event::Exec(600, 500));
        let c = st.finish();
        assert_eq!((c.started, c.lost), (2, 1));

        // a background exec queued behind the shell's exit and ahead of
        // guest init's ask is past the end too, ask or not
        let mut st = State::new(Out::new(Vec::new()), FakeProc::default(), 99, 0, false);
        start(&mut st);
        st.event(Event::Exec(510, 390));
        st.event(Event::Exit(420, 0, 400));
        st.proc.exes.insert(520, b"/usr/bin/curl".to_vec());
        st.event(Event::Exec(520, 410));
        assert!(st.end_ready());
        st.take_end();
        let c = st.finish();
        assert_eq!((c.started, c.lost), (3, 0));

        // no wrapper from the start mark: never ready
        let mut st = State::new(Out::new(Vec::new()), FakeProc::default(), 99, 0, false);
        st.wait_for_mark();
        st.wait_for_end();
        st.mark();
        st.event(Event::Exit(420, 0, 400));
        assert!(!st.end_ready());

        // without --end there is no end mark, and nothing is lost for it
        let mut st = State::new(Out::new(Vec::new()), FakeProc::default(), 99, 0, false);
        st.wait_for_mark();
        st.wrapper(420);
        st.mark();
        st.event(Event::Exit(420, 0, 400));
        assert!(!st.end_ready());
        st.take_end();
        st.event(Event::Exec(600, 500));
        let c = st.finish();
        assert_eq!((c.started, c.lost), (1, 0));
    }

    #[test]
    fn procs_arguments() {
        let a = |v: &[&str]| {
            let v: Vec<OsString> = v.iter().map(OsString::from).collect();
            let s = |o: Option<&OsString>| o.map(|m| m.to_string_lossy().into_owned());
            args(&v).map(|a| {
                (
                    a.job_ns,
                    s(a.mark),
                    s(a.end),
                    a.out.to_string_lossy().into_owned(),
                )
            })
        };
        assert_eq!(a(&["/r/p"]), Some((false, None, None, "/r/p".into())));
        assert_eq!(
            a(&["--job-ns", "/r/p"]),
            Some((true, None, None, "/r/p".into()))
        );
        assert_eq!(
            a(&["--mark", "/r/s", "/r/p"]),
            Some((false, Some("/r/s".into()), None, "/r/p".into()))
        );
        assert_eq!(
            a(&["--job-ns", "--mark", "/r/s", "/r/p"]),
            Some((true, Some("/r/s".into()), None, "/r/p".into()))
        );
        assert_eq!(
            a(&["--mark", "/r/s", "--end", "/r/e", "/r/p"]),
            Some((
                false,
                Some("/r/s".into()),
                Some("/r/e".into()),
                "/r/p".into()
            ))
        );
        assert_eq!(a(&["--mark", "/r/p"]), None);
        assert_eq!(a(&["--job-ns"]), None);
        assert_eq!(a(&[]), None);
        assert_eq!(a(&["--mark", "/r/s", "--job-ns", "/r/p"]), None);
        // --end only with --mark, and after it
        assert_eq!(a(&["--end", "/r/e", "/r/p"]), None);
        assert_eq!(a(&["--end", "/r/e", "--mark", "/r/s", "/r/p"]), None);
    }
}
