use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::process::{Child, ChildStdout};
use std::time::{Duration, Instant};

use super::record::{self, Mark};
use super::{Deadline, Outcome, is_interrupted, signals};
use crate::cgroup;
use crate::config::Config;
use crate::frames::Fd2;
use crate::json::{self, Kind};
use crate::ledger;
use crate::liveview;
use crate::output::{Out, escape_controls};
use crate::result;
use crate::sys;

const SERIAL_CAP: u64 = 1 << 20;
const LIVE_BYTES: u64 = liveview::LIVE;
/// input the shell holds for a VM that isn't taking it; past this it's dropped
const TO_VM_CAP: usize = 16 << 20;
/// how long after guest init's end marker the VM gets to stop on its own
const END_GRACE: Duration = Duration::from_secs(5);
/// an image whose init should say it's ready but hasn't by then gets the
/// caller's keys anyway
const READY_WAIT: Duration = Duration::from_secs(60);
/// how long the vCPUs must all sit asleep, never scheduled, behind the
/// kernel's halt line. an idle guest's timers wake them every half second
const HALT_CHECK: Duration = Duration::from_millis(1500);
/// a halt line the vCPUs don't stop behind by then was the guest's own text
const HALT_GIVE_UP: Duration = Duration::from_secs(10);

/// copy the console between the BEGIN/END markers to `out`, byte for byte.
/// the markers are only presentation: the guest knows the token and can end its
/// own live output early, which hides nothing but its own output
#[allow(clippy::too_many_arguments)]
pub(super) fn stream(
    stdout: &mut ChildStdout,
    child: &mut Child,
    token: &str,
    deadline: Deadline,
    out: &Out,
    err: Option<&Out>,
    diag: &Out,
    cfg: &Config,
    id: &str,
) -> Live {
    let fd = stdout.as_raw_fd();
    let _ = sys::set_nonblocking(fd);
    let mut sp = match err {
        Some(_) => Splitter::split(token),
        None => Splitter::new(token),
    };
    // stdout bytes let out, burner's own count of what the console showed
    let out_shown = std::cell::Cell::new(0u64);
    let mut emit = |b: &[u8]| {
        out_shown.set(out_shown.get() + b.len() as u64);
        out.put(b, None)
    };
    let mut to_err = |b: &[u8]| {
        if let Some(e) = err {
            e.put(b, None);
        }
    };
    let mut capped = false;
    let outcome = 'run: {
        let mut raw_total = 0u64;
        let mut next_check = Instant::now();
        let mut chunk = vec![0u8; 65536];
        // a job with no pid namespace around it (debian-systemd) can halt the
        // guest kernel with reboot(2), and on x86 firecracker keeps running
        // after that. the kernel's halt line last on the console only counts
        // once the vCPUs have stopped too, as for a shell (relay). then the
        // VM is stopped here and the run ends with no result, not at the ttl
        let mut tail: Vec<u8> = Vec::new();
        let mut still: Option<(u64, Instant)> = None;
        loop {
            if deadline.passed() {
                break 'run Outcome::Timeout;
            }
            if is_interrupted() {
                break 'run Outcome::Interrupted;
            }
            if Instant::now() >= next_check {
                next_check = Instant::now() + Duration::from_secs(1);
                if cancelled(cfg, id) {
                    break 'run Outcome::Cancelled;
                }
            }
            // a newline is held back in case the guest's own one before ENDN comes
            // next. the guest prints that newline and the marker in one printf, so
            // 200ms of quiet means it's real: let it out, or a line reader waits on it
            let wait = if sp.holding() {
                Duration::from_millis(200)
            } else {
                Duration::from_secs(1)
            };
            if !sys::readable(fd, deadline.left().min(wait)) {
                sp.quiet(&mut emit);
                if matches!(child.try_wait(), Ok(Some(_))) {
                    break;
                }
                let halt_last = tail
                    .iter()
                    .rposition(|&c| c == b'[')
                    .is_some_and(|i| halt_match(&tail[i..]) == Halt::Whole);
                if halt_last {
                    match (vcpus_asleep(child.id()), still) {
                        (Some(r), Some((s, _))) if r == s => {}
                        (Some(r), _) => still = Some((r, Instant::now())),
                        (None, _) => still = None,
                    }
                    if still.is_some_and(|(_, at)| at.elapsed() >= HALT_CHECK) {
                        let _ = child.kill();
                        let _ = child.wait();
                        break;
                    }
                }
                continue;
            }
            let n = match stdout.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::Interrupted =>
                {
                    continue;
                }
                Err(_) => break,
            };
            tail.extend_from_slice(&chunk[..n]);
            tail.drain(..tail.len().saturating_sub(128));
            still = None;
            // the part of this read still under the console cap
            let take = n.min(SERIAL_CAP.saturating_sub(raw_total) as usize);
            raw_total += n as u64;
            if sp.feed_split(&chunk[..take], &mut emit, &mut to_err) {
                record::mark(Mark::Begun);
            }
            if raw_total >= SERIAL_CAP && sp.cap(&mut emit) {
                capped = true;
                let msg = "console over 1M, live output stopped";
                json::note_warning(Kind::Output, msg, false);
                diag.put(format!("burner: {msg}\n").as_bytes(), None);
            }
        }
        sp.finish(&mut emit);
        // a kill during boot ends the VM before the job, that's not worth the console tail
        if let Some(pre) = sp.before()
            && !kill_requested(cfg, id)
        {
            // the console lines are the guest's, they stay out of the json
            json::note_warning(Kind::Vmm, "VM ended before the job started", false);
            diag.put(
                b"burner: VM ended before the job started; last console lines:\n",
                None,
            );
            let tail = &pre[pre.len().saturating_sub(2000)..];
            diag.put(&escape_controls(tail), None);
            diag.put(b"\n", None);
        }
        Outcome::Done
    };
    Live {
        outcome,
        capped,
        stdout_shown: out_shown.get(),
        stderr_shown: sp.stderr_shown(),
        frames_cut: sp.frames_cut(),
        reach: sp.reach(),
    }
}

/// how the console went: how the VM ended, whether the console hit its cap
/// (then the live view stopped early), and the stdout and stderr bytes
/// shown live
pub(super) struct Live {
    pub(super) outcome: Outcome,
    pub(super) capped: bool,
    pub(super) stdout_shown: u64,
    pub(super) stderr_shown: u64,
    /// stderr frames the console cut, which never reached stderr
    pub(super) frames_cut: u64,
    /// the job's reach, from guest init's key line
    pub(super) reach: Option<Reach>,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum St {
    Pre,
    Body,
    Capped,
    Done,
}

/// a run's console, split: what's between BURNER-token-BEGIN and the END
/// marker goes out through `emit` byte for byte, the rest stays here. no
/// reads and no clock, so the same bytes give the same output however they're
/// cut up; stream does the waiting
pub(crate) struct Splitter {
    begin: Vec<u8>,
    end: Vec<u8>,
    /// END for output that didn't end in a newline: guest init added one
    end_n: Vec<u8>,
    st: St,
    /// before BEGIN, the console's last 8K or so
    pre: Vec<u8>,
    /// whether pre[0] starts a line, kept across trims
    pre_line: bool,
    pending: Vec<u8>,
    /// a newline held back in case ENDN comes next
    held_nl: bool,
    at_line_start: bool,
    /// protocol 3 without --merge-output: stderr's frames inside the body,
    /// once the key line before BEGIN gave their key
    fd2: Option<Fd2>,
    /// stderr comes in frames: their key is read off the console
    framed: bool,
    /// BURNER-token-KEY , the start of guest init's key line
    key_line: Vec<u8>,
    /// what the key line said of the job's reach
    reach: Option<Reach>,
    /// stderr bytes that came after END and were dropped
    late_stderr: u64,
}

/// what guest init's key line says of the job: in a pid and mount
/// namespace of its own, out of reach of init's processes and state, or
/// sharing them (debian-systemd's unit mode, or a namespace that couldn't
/// be had), where the key, the live view's state and how the run ended
/// are the guest's word
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reach {
    Own,
    Shared,
}

/// the key line's words: a key of 32 lowercase hex digits and the reach
fn key_words(rest: &[u8]) -> Option<(String, Reach)> {
    let s = std::str::from_utf8(rest).ok()?;
    let (key, reach) = s.split_once(' ')?;
    let reach = match reach {
        "own" => Reach::Own,
        "shared" => Reach::Shared,
        _ => return None,
    };
    (key.len() == 32
        && key
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
    .then(|| (key.to_string(), reach))
}

fn let_out(held: &mut bool, emit: &mut impl FnMut(&[u8])) {
    if *held {
        emit(b"\n");
        *held = false;
    }
}

impl Splitter {
    pub(crate) fn new(token: &str) -> Splitter {
        let end = format!("BURNER-{token}-END").into_bytes();
        Splitter {
            begin: format!("BURNER-{token}-BEGIN\n").into_bytes(),
            end_n: [end.as_slice(), b"N"].concat(),
            end,
            st: St::Pre,
            pre: Vec::new(),
            pre_line: true,
            pending: Vec::new(),
            held_nl: false,
            at_line_start: true,
            fd2: None,
            framed: false,
            key_line: format!("BURNER-{token}-KEY ").into_bytes(),
            reach: None,
            late_stderr: 0,
        }
    }

    /// a protocol 3 console whose stderr comes in frames. their key isn't
    /// the token, which the job can read on /proc/cmdline: guest init makes
    /// one and says it on the line before BEGIN, where nothing of the
    /// job's has run yet. with no key line no frame is read as one
    pub(crate) fn split(token: &str) -> Splitter {
        Splitter {
            framed: true,
            ..Splitter::new(token)
        }
    }

    /// split, with the frames' key given, not read off the console: the
    /// fuzz target and the tests of the frames themselves
    #[cfg(any(test, fuzzing))]
    pub(crate) fn split_keyed(token: &str, key: &str) -> Splitter {
        Splitter {
            fd2: Some(Fd2::new(key)),
            ..Splitter::new(token)
        }
    }

    /// stderr bytes let out so far
    pub(crate) fn stderr_shown(&self) -> u64 {
        self.fd2.as_ref().map_or(0, Fd2::shown) - self.late_stderr
    }

    /// stderr frames dropped because the console cut them
    pub(crate) fn frames_cut(&self) -> u64 {
        self.fd2.as_ref().map_or(0, Fd2::cut)
    }

    /// the job's reach as the key line said it, None without one
    pub(crate) fn reach(&self) -> Option<Reach> {
        self.reach
    }

    /// the last key line before BEGIN (at `end` in pre)
    fn read_key(&mut self, end: usize) {
        let pre = &self.pre[..end];
        let mut from = 0;
        let mut found = None;
        while let Some(off) = pre.get(from..).and_then(|h| {
            h.windows(self.key_line.len())
                .position(|w| w == self.key_line)
        }) {
            let i = from + off;
            from = i + 1;
            if (i == 0 && self.pre_line) || (i > 0 && pre[i - 1] == b'\n') {
                let rest = &pre[i + self.key_line.len()..];
                let line = &rest[..rest.iter().position(|&b| b == b'\n').unwrap_or(rest.len())];
                found = key_words(line);
            }
        }
        if let Some((key, reach)) = found {
            self.reach = Some(reach);
            if self.framed {
                self.fd2 = Some(Fd2::new(&key));
            }
        }
    }

    /// console bytes in, the job's output out. true when this call found BEGIN.
    /// the run uses feed_split; this is the one-stream view the console
    /// fuzz target drives
    #[cfg(any(test, fuzzing))]
    pub(crate) fn feed(&mut self, data: &[u8], emit: &mut impl FnMut(&[u8])) -> bool {
        self.feed_split(data, emit, &mut |_| {})
    }

    /// feed, with stderr's frames out through `err`
    pub(crate) fn feed_split(
        &mut self,
        data: &[u8],
        emit: &mut impl FnMut(&[u8]),
        err: &mut impl FnMut(&[u8]),
    ) -> bool {
        let mut began = false;
        match self.st {
            St::Pre => {
                self.pre.extend_from_slice(data);
                if let Some(i) = find_at_line_start(&self.pre, &self.begin, self.pre_line) {
                    began = true;
                    self.st = St::Body;
                    self.read_key(i);
                    let rest = self.pre.split_off(i + self.begin.len());
                    self.pre.truncate(i);
                    self.body(&rest, emit, err);
                } else {
                    let keep = 8192 + self.begin.len();
                    if self.pre.len() > keep {
                        let cut = self.pre.len() - keep;
                        self.pre_line = self.pre[cut - 1] == b'\n';
                        self.pre.drain(..cut);
                    }
                }
            }
            St::Body => self.body(data, emit, err),
            _ => {}
        }
        if self.st == St::Body {
            self.lines(emit);
        }
        began
    }

    /// body bytes onto pending, stderr's frames taken out. before a frame
    /// the stdout up to it goes out, a held newline too: init writes the
    /// newline it adds before ENDN after every frame, so one held when a
    /// frame starts is the job's
    fn body(&mut self, data: &[u8], emit: &mut impl FnMut(&[u8]), err: &mut impl FnMut(&[u8])) {
        let Some(mut f) = self.fd2.take() else {
            self.pending.extend_from_slice(data);
            return;
        };
        let mut pending = std::mem::take(&mut self.pending);
        // END can come in the middle of this read: what follows it, frames
        // included, is not the job's, however the console was cut
        let ended = std::cell::Cell::new(false);
        let late = std::cell::Cell::new(0u64);
        f.demux(
            data,
            &mut pending,
            &mut |p: &mut Vec<u8>| {
                self.pending = std::mem::take(p);
                if self.st == St::Body {
                    self.lines(emit);
                }
                if self.st == St::Body {
                    let_out(&mut self.held_nl, emit);
                    // a partial line before the frame isn't END's start
                    if !self.pending.is_empty() {
                        emit(&self.pending);
                        self.at_line_start = false;
                        self.pending.clear();
                    }
                } else {
                    ended.set(true);
                }
                *p = std::mem::take(&mut self.pending);
            },
            &mut |b: &[u8]| {
                if ended.get() {
                    late.set(late.get() + b.len() as u64);
                } else {
                    err(b);
                }
            },
        );
        self.late_stderr += late.get();
        self.pending = pending;
        self.fd2 = Some(f);
    }

    /// a held marker start goes back to stdout
    fn release_fd2(&mut self) {
        if let Some(f) = &mut self.fd2 {
            f.release(&mut self.pending);
        }
    }

    /// the whole lines in pending, and a partial one that can't be the end
    fn lines(&mut self, emit: &mut impl FnMut(&[u8])) {
        let Splitter {
            end,
            end_n,
            st,
            pending,
            held_nl,
            at_line_start,
            ..
        } = self;
        // scan with an offset and compact once, instead of draining per line
        let mut start = 0;
        loop {
            let Some(off) = pending[start..].iter().position(|&b| b == b'\n') else {
                let rest = &pending[start..];
                if !rest.is_empty() && !(*at_line_start && end_n.starts_with(rest)) {
                    let_out(held_nl, emit);
                    emit(rest);
                    *at_line_start = false;
                    start = pending.len();
                }
                break;
            };
            let line = &pending[start..start + off];
            start += off + 1;
            if *at_line_start && line == end.as_slice() {
                let_out(held_nl, emit);
                *st = St::Done;
                break;
            }
            if *at_line_start && line == end_n.as_slice() {
                *held_nl = false; // that newline was added by the guest init
                *st = St::Done;
                break;
            }
            let_out(held_nl, emit);
            emit(line);
            *held_nl = true;
            *at_line_start = true;
        }
        pending.drain(..start);
    }

    /// a newline is waiting to see whether ENDN comes next, or the start
    /// of what may be a stderr frame
    pub(crate) fn holding(&self) -> bool {
        self.held_nl || self.fd2.as_ref().is_some_and(Fd2::holding)
    }

    /// the console went quiet long enough that a held newline was the job's.
    /// a marker start stays held: a console write can stop in the middle
    /// of a frame, and the SYNC that says so comes with the next write,
    /// however long that takes
    pub(crate) fn quiet(&mut self, emit: &mut impl FnMut(&[u8])) {
        if self.st == St::Body {
            let_out(&mut self.held_nl, emit);
        }
    }

    /// the console went over its cap: what's held goes out and nothing after
    /// it. false when there was no output going
    pub(crate) fn cap(&mut self, emit: &mut impl FnMut(&[u8])) -> bool {
        if self.st != St::Body {
            return false;
        }
        self.release_fd2();
        let_out(&mut self.held_nl, emit);
        emit(&self.pending);
        self.pending.clear();
        self.st = St::Capped;
        true
    }

    /// the console ended without END: what's held goes out
    pub(crate) fn finish(&mut self, emit: &mut impl FnMut(&[u8])) {
        if self.st == St::Body {
            self.release_fd2();
            let_out(&mut self.held_nl, emit);
            emit(&self.pending);
            self.pending.clear();
        }
    }

    /// the console so far, while BEGIN hasn't come
    pub(crate) fn before(&self) -> Option<&[u8]> {
        (self.st == St::Pre).then_some(self.pre.as_slice())
    }
}

/// first `needle` that starts a line. `first_is_line` says whether hay[0] does
fn find_at_line_start(hay: &[u8], needle: &[u8], first_is_line: bool) -> Option<usize> {
    let mut from = 0;
    while let Some(off) = hay
        .get(from..)?
        .windows(needle.len())
        .position(|w| w == needle)
    {
        let i = from + off;
        if (i == 0 && first_is_line) || (i > 0 && hay[i - 1] == b'\n') {
            return Some(i);
        }
        from = i + 1;
    }
    None
}

/// what relay gets besides the VM itself
pub(super) struct ShellIo {
    /// an image whose guest init doesn't say when the shell is ready
    pub(super) legacy: bool,
    /// the job disk with the terminal size on it, see write_size
    pub(super) tty_rec: Option<File>,
    /// the size written there before the VM started
    pub(super) size: (u16, u16),
    /// ~. leaves. off for burner -H, where the client handles it
    pub(super) escape: bool,
}

/// how a shell session went
pub(super) struct Shell {
    pub(super) outcome: Outcome,
    /// what guest init said about the shell's end. None when it said nothing:
    /// the VM crashed or was reset under the shell
    pub(super) end: Option<Ended>,
    /// the terminal reset is queued last on it, to wait on before printing
    pub(super) screen: Out,
    /// when guest init said the shell was ready
    pub(super) ready: Option<Instant>,
    /// the signal count when the session was over: any signal past it stops
    /// every wait on the caller's terminal from there on
    pub(super) seen: usize,
}

/// `burner shell`: the caller's terminal goes raw and burner copies bytes both
/// ways. keystrokes go to the VM as they are; what the VM prints goes through a
/// filter so it can't set titles, the clipboard or anything else on the terminal.
///
/// keys typed while the VM boots wait: bytes sent before the guest has set up
/// its serial port are lost, and before the shell runs nothing in the guest
/// would act on ctrl-c. the terminal stays in the boot mode burner set (ctrl-c
/// still interrupts burner) until guest init says the shell is starting, and
/// the held keys go once the shell has drawn its prompt. an image whose init
/// doesn't say so (legacy) gets keys right away, as it used to
pub(super) fn relay(
    child: &mut Child,
    token: &str,
    deadline: Deadline,
    cfg: &Config,
    id: &str,
    io: ShellIo,
) -> Shell {
    let ShellIo {
        legacy,
        tty_rec,
        size: sent,
        escape: escapes,
    } = io;
    let screen = Out::new_screen();
    let failed = |screen: Out| {
        let seen = signals();
        screen.finish_reset();
        Shell {
            outcome: Outcome::Failed,
            end: None,
            screen,
            ready: None,
            seen,
        }
    };
    let (Some(vin), Some(mut vout)) = (child.stdin.take(), child.stdout.take()) else {
        return failed(screen);
    };
    let (vin_fd, vout_fd) = (vin.as_raw_fd(), vout.as_raw_fd());
    // blocking pipes would let a stuck VM freeze the loop that enforces the ttl
    if sys::set_nonblocking(vin_fd).is_err() || sys::set_nonblocking(vout_fd).is_err() {
        return failed(screen);
    }
    let mut vin = Some(vin);
    let started = Instant::now();
    // raw: keys reach the VM as bytes, ctrl-c too. open: held keys may go
    let (mut raw, mut open) = (legacy, legacy);
    if raw {
        let _ = sys::set_raw(0);
    }
    // when guest init said the shell starts, and when the guest last printed since
    let (mut ready_at, mut quiet_from): (Option<Instant>, Option<Instant>) = (None, None);
    let mut filter = crate::output::TermFilter::new(!crate::output::term_utf8());
    let mut escape = Escape::default();
    let mut end = Markers::new(token);
    let mut halt = HaltLine::default();
    // the vCPUs' run count while they've all been asleep, and since when
    let mut still: Option<(u64, Instant)> = None;
    let mut halted = false;
    // a resize goes to the guest through the job disk, see write_size. it
    // starts out set, for a resize between writing the disk and getting here
    let winch = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let _ = signal_hook::flag::register(signal_hook::consts::SIGWINCH, winch.clone());
    let (mut size, mut size_seq) = (sent, 0u64);
    let mut held_since: Option<Instant> = None;
    // when guest init's end marker came: the VM stops right after it
    let mut ended_at: Option<Instant> = None;
    let mut to_vm: Vec<u8> = Vec::new();
    let mut buf = vec![0u8; 16384];
    let mut next_check = Instant::now();
    let (mut stdin_open, mut console_open) = (true, true);
    let outcome = loop {
        if deadline.passed() {
            break Outcome::Timeout;
        }
        if is_interrupted() {
            break Outcome::Interrupted;
        }
        if Instant::now() >= next_check {
            next_check = Instant::now() + Duration::from_secs(1);
            if cancelled(cfg, id) {
                break Outcome::Cancelled;
            }
        }
        // the guest can print the marker itself (the token is on its kernel
        // command line). the session ends either way, rather than going on
        // with nothing shown
        if ended_at.is_some_and(|t| t.elapsed() >= END_GRACE) {
            break Outcome::Done;
        }
        // a guest kernel that stops without a reset (poweroff -f where the
        // shell has no pid namespace of its own) leaves firecracker running,
        // and firecracker has no way to tell: on x86 the guest can't power
        // off. its last line can be printed by anyone, so it's held back and
        // only counts once the vCPUs have stopped too. when that can't be
        // read, the line shows after HALT_GIVE_UP and the ttl ends the VM
        if let Some(t) = halt.whole_since {
            match (vcpus_asleep(child.id()), still) {
                (Some(r), Some((s, _))) if r == s => {}
                (Some(r), _) => still = Some((r, Instant::now())),
                (None, _) => still = None,
            }
            if still.is_some_and(|(_, at)| at.elapsed() >= HALT_CHECK) {
                halted = true;
                break Outcome::Done;
            }
            if t.elapsed() >= HALT_GIVE_UP {
                screen.put(&filter.feed(&halt.release()), None);
            }
        } else {
            still = None;
        }
        if winch.swap(false, std::sync::atomic::Ordering::Relaxed)
            && let Some(f) = &tty_rec
            && let Some(now) = sys::term_size(1)
            && size != now
        {
            // a failed write is tried again with the next look
            if write_size(f, size_seq + 1, now).is_ok() {
                size = now;
                size_seq += 1;
            } else {
                winch.store(true, std::sync::atomic::Ordering::Relaxed);
            }
        }
        if !raw && started.elapsed() >= READY_WAIT {
            let _ = sys::set_raw(0);
            (raw, open) = (true, true);
        }
        // the shell's prompt is out once the guest printed after ready and then
        // went quiet a moment. keys sent before the shell reads them are echoed
        // by the guest tty, and again by the shell
        if !open
            && ready_at.is_some_and(|t| match quiet_from {
                Some(q) => q.elapsed() >= Duration::from_millis(100),
                None => t.elapsed() >= Duration::from_millis(300),
            } || t.elapsed() >= Duration::from_secs(2))
        {
            open = true;
        }
        // stdin is always read, so ~. works even when the VM stops taking input
        let mut fds = Vec::new();
        if stdin_open {
            fds.push(0);
        }
        if console_open {
            fds.push(vout_fd);
        }
        let wait = if held_since.is_some() || halt.since.is_some() || (raw && !open) {
            30
        } else {
            200
        };
        let ready = sys::poll_read(&fds, deadline.left().min(Duration::from_millis(wait)));
        if ready.contains(&0) {
            match io::stdin().lock().read(&mut buf) {
                Ok(0) | Err(_) => stdin_open = false,
                Ok(n) => {
                    let mut keys = Vec::new();
                    escape.bracketed = screen.screen().is_some_and(|s| s.paste());
                    if !escapes {
                        keys.extend_from_slice(&buf[..n]);
                    } else if escape.feed(&buf[..n], &mut keys) {
                        break Outcome::Detached;
                    }
                    if console_open && ended_at.is_none() {
                        let room = TO_VM_CAP.saturating_sub(to_vm.len());
                        to_vm.extend_from_slice(&keys[..keys.len().min(room)]);
                    }
                }
            }
        }
        if let Some(w) = vin.as_mut()
            && open
            && !to_vm.is_empty()
        {
            match w.write(&to_vm) {
                Ok(n) => {
                    to_vm.drain(..n);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(_) => to_vm.clear(),
            }
        }
        // caller's input ended and everything is sent: the VM sees eof too
        if !stdin_open && to_vm.is_empty() {
            vin = None;
        }
        if ready.contains(&vout_fd) {
            match vout.read(&mut buf) {
                Ok(n) if n > 0 => {
                    let show = end.feed(&buf[..n]);
                    screen.put(&filter.feed(&halt.feed(&show)), None);
                    if end.ready && !raw {
                        let _ = sys::set_raw(0);
                        raw = true;
                    }
                    if end.ready {
                        if ready_at.is_some() && !show.is_empty() {
                            quiet_from = Some(Instant::now());
                        }
                        ready_at.get_or_insert_with(Instant::now);
                    }
                    held_since = end
                        .unshown()
                        .then(|| held_since.unwrap_or_else(Instant::now));
                    if end.ended.is_some() && ended_at.is_none() {
                        ended_at = Some(Instant::now());
                        to_vm.clear();
                    }
                }
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::Interrupted => {}
                // console gone: keep watching the deadline and kills until firecracker exits
                _ => console_open = false,
            }
        } else if matches!(child.try_wait(), Ok(Some(_))) {
            break child_outcome(child);
        }
        if held_since.is_some_and(|t| t.elapsed() >= end.hold()) {
            screen.put(&filter.feed(&halt.feed(&end.flush())), None);
            held_since = None;
        }
        if halt.whole_since.is_none() && halt.since.is_some_and(|t| t.elapsed() >= HALT_HOLD) {
            screen.put(&filter.feed(&halt.release()), None);
        }
    };
    // shutting down from here on
    let seen = signals();
    // what the guest printed is shown, unless it was the halt line of a guest
    // that did halt
    if !halted {
        screen.put(&filter.feed(&halt.release()), None);
    }
    // a kill that landed as the VM was exiting still counts as a kill
    let outcome = match outcome {
        Outcome::Done | Outcome::Failed if cancelled(cfg, id) => Outcome::Cancelled,
        o => o,
    };
    // output still queued goes out if the terminal takes it soon; a terminal
    // that has stopped reading would leave the reset stuck behind it
    screen.drain_or(Instant::now() + Duration::from_secs(2), || signals() > seen);
    screen.finish_reset();
    let end = if halted {
        Some(Ended::PowerOff)
    } else {
        end.ended
    };
    Shell {
        outcome,
        end,
        screen,
        ready: ready_at,
        seen,
    }
}

/// the caller's terminal size as the first line of a shell's job disk:
/// `burner-tty SEQ ROWS COLS SEQ`. guest init reads it every half second and
/// sets it on the console, which sends the shell's foreground job SIGWINCH.
/// SEQ twice: a line read while it was being written doesn't match itself
pub(super) fn write_size(f: &File, seq: u64, (rows, cols): (u16, u16)) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    f.write_all_at(
        format!("burner-tty {seq} {rows} {cols} {seq}\n").as_bytes(),
        0,
    )
}

/// how long the start of what could be a halt line waits for the rest
const HALT_HOLD: Duration = Duration::from_millis(30);

/// keeps the line the guest kernel prints when it stops for good off the
/// screen while it's the last thing on the console:
/// `[    1.389719] reboot: System halted` or `... reboot: Power down`.
/// the kernel doesn't know where the tty's cursor is, so it can come after
/// anything on a line (a full-screen app's last draw). it goes out as soon as
/// more comes after it, or by release
#[derive(Default)]
pub(crate) struct HaltLine {
    /// from the line's [ on
    held: Vec<u8>,
    /// what went out last was an ESC, so a [ now starts a CSI
    esc: bool,
    /// since when bytes are held, and since when they're a whole halt line
    since: Option<Instant>,
    whole_since: Option<Instant>,
}

#[derive(PartialEq, Debug)]
pub(crate) enum Halt {
    No,
    Start,
    Whole,
}

/// what bytes from a [ on, \r\n included, are of a halt line
pub(crate) fn halt_match(l: &[u8]) -> Halt {
    let Some(rest) = l.strip_prefix(b"[") else {
        return Halt::No;
    };
    let ts = rest
        .iter()
        .take_while(|b| b.is_ascii_digit() || b" .".contains(b))
        .count();
    let rest = &rest[ts..];
    if rest.is_empty() {
        return Halt::Start;
    }
    if ts == 0 {
        return Halt::No;
    }
    for m in [&b"] reboot: System halted"[..], b"] reboot: Power down"] {
        if rest.len() < m.len() && m.starts_with(rest) {
            return Halt::Start;
        }
        if let Some(after) = rest.strip_prefix(m) {
            return match after {
                b"" | b"\r" | b"\r\n" | b"\n" => Halt::Whole,
                _ => Halt::No,
            };
        }
    }
    Halt::No
}

impl HaltLine {
    /// what can go to the screen now
    pub(crate) fn feed(&mut self, b: &[u8]) -> Vec<u8> {
        if b.is_empty() {
            return Vec::new();
        }
        let mut buf = std::mem::take(&mut self.held);
        buf.extend_from_slice(b);
        // the last [ on the last line, its line break aside
        let body = buf.strip_suffix(b"\n").unwrap_or(&buf);
        let line = body.iter().rposition(|&c| c == b'\n').map_or(0, |i| i + 1);
        let from = body[line..]
            .iter()
            .rposition(|&c| c == b'[')
            .map(|i| line + i)
            .filter(|&i| {
                if i == 0 {
                    !self.esc
                } else {
                    buf[i - 1] != 0x1b
                }
            });
        let m = from.map_or(Halt::No, |i| halt_match(&buf[i..]));
        let Some(from) = from.filter(|_| m != Halt::No) else {
            (self.since, self.whole_since) = (None, None);
            self.esc = buf.last() == Some(&0x1b);
            return buf;
        };
        let now = Instant::now();
        if from > 0 || self.since.is_none() {
            self.since = Some(now);
        }
        self.whole_since = match m {
            Halt::Whole => Some(self.whole_since.filter(|_| from == 0).unwrap_or(now)),
            _ => None,
        };
        self.held = buf.split_off(from);
        if !buf.is_empty() {
            self.esc = buf.last() == Some(&0x1b);
        }
        buf
    }

    /// what's held goes out after all
    pub(crate) fn release(&mut self) -> Vec<u8> {
        (self.since, self.whole_since) = (None, None);
        let held = std::mem::take(&mut self.held);
        if !held.is_empty() {
            self.esc = false;
        }
        held
    }
}

/// how many times firecracker's vCPU threads have been scheduled, from
/// /proc/PID/task/*/schedstat, while every one of them is asleep. None when
/// one is running or waiting to (a busy host can leave a live vCPU
/// unscheduled), or when there's nothing to read. a halted guest's vCPUs
/// sleep and never run again
fn vcpus_asleep(pid: u32) -> Option<u64> {
    let mut total = None;
    for t in std::fs::read_dir(format!("/proc/{pid}/task"))
        .ok()?
        .flatten()
    {
        let p = t.path();
        if !std::fs::read_to_string(p.join("comm")).is_ok_and(|c| c.starts_with("fc_vcpu")) {
            continue;
        }
        // the state comes after the name, which can hold spaces and parens
        let stat = std::fs::read_to_string(p.join("stat")).ok()?;
        if stat.rsplit_once(')')?.1.split_whitespace().next()? != "S" {
            return None;
        }
        let runs = sched_runs(&std::fs::read_to_string(p.join("schedstat")).ok()?)?;
        total = Some(total.unwrap_or(0) + runs);
    }
    total
}

/// the run count from a schedstat line, `ns-on-cpu ns-waiting runs`. a
/// kernel with scheduler accounting off gives 0 0 0 for every thread, and a
/// count that never moves would look like a halt, so that's no count at all
fn sched_runs(line: &str) -> Option<u64> {
    let v: Vec<u64> = line
        .split_whitespace()
        .map(|n| n.parse().ok())
        .collect::<Option<_>>()?;
    match v.as_slice() {
        [0, 0, 0] => None,
        [_, _, runs] => Some(*runs),
        _ => None,
    }
}

/// watches the shell's console for guest init's markers and keeps them off the
/// caller's terminal: `BURNER-<token>-SHELL2;` first, the version of the
/// records that follow, `BURNER-<token>-READY` right before the shell starts,
/// and the end record `BURNER-<token>-END<status>;` after it, where status is
/// the shell's exit code, or p (powered off), r (rebooted), f (the shell
/// couldn't start) or l (it ended without an exit code). the end record only
/// counts once it's whole. images from before the version say so by sending
/// READY without it (version 1, `END<exit code>[p|r];`) or nothing at all (a
/// bare `END`). what comes after the end (the guest kernel's reboot line)
/// never shows either.
///
/// bytes that could be the start of a marker are held until it's clear. once
/// they have the whole `BURNER-<token>-`, they're held for as long as it takes
/// (only the guest knows the token, so it can only hide its own output). a
/// shorter start goes out after a moment, but is still matched: a record that
/// comes in with a gap inside it still counts
pub(crate) struct Markers {
    prefix: Vec<u8>,
    held: Vec<u8>,
    /// how many of the held bytes went out already
    shown: usize,
    /// the guest's record version: from SHELL, 1 for a READY without it,
    /// None for an image that says neither
    proto: Option<u32>,
    ready: bool,
    ended: Option<Ended>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Ended {
    Exit(u8),
    PowerOff,
    Reboot,
    /// the shell couldn't be started
    NoStart,
    /// the shell went away without an exit code
    Lost,
    /// an image built before the end record had a status
    Legacy,
}

/// a record so far
enum Record<T> {
    Done(T),
    Partial,
    Bad,
}

impl<T> Record<T> {
    fn map<U>(self, f: impl FnOnce(T) -> U) -> Record<U> {
        match self {
            Record::Done(t) => Record::Done(f(t)),
            Record::Partial => Record::Partial,
            Record::Bad => Record::Bad,
        }
    }
}

/// up to three digits, as a number up to 255, and the bytes after them
fn status_digits(p: &[u8]) -> Record<(u8, &[u8])> {
    let n = p.iter().take_while(|b| b.is_ascii_digit()).count();
    match (n, p.get(n)) {
        (0, None) => Record::Partial,
        (0, _) | (4.., _) => Record::Bad,
        // digits can go on up to three
        (_, None) => Record::Partial,
        _ => match std::str::from_utf8(&p[..n])
            .ok()
            .and_then(|s| s.parse().ok())
        {
            Some(rc) => Record::Done((rc, &p[n..])),
            None => Record::Bad,
        },
    }
}

/// what's after `SHELL`: the version and the bytes it took, `;` included
fn shell_record(p: &[u8]) -> Record<(u32, usize)> {
    match status_digits(p) {
        Record::Done((2, [b';', ..])) => Record::Done((2, 2)),
        Record::Done(_) | Record::Bad => Record::Bad,
        Record::Partial => Record::Partial,
    }
}

/// what's after `END`, read as the guest's version has it
fn end_record(proto: Option<u32>, p: &[u8]) -> Record<Ended> {
    let Some(proto) = proto else {
        return Record::Done(Ended::Legacy);
    };
    let (status, rest) = match (proto, p.first()) {
        (_, None) => return Record::Partial,
        (2, Some(b'p')) => (Ended::PowerOff, &p[1..]),
        (2, Some(b'r')) => (Ended::Reboot, &p[1..]),
        (2, Some(b'f')) => (Ended::NoStart, &p[1..]),
        (2, Some(b'l')) => (Ended::Lost, &p[1..]),
        _ => match status_digits(p) {
            Record::Done((rc, rest)) => match (proto, rest) {
                // version 1 put p or r after an exit code of 0
                (1, [b'p', rest @ ..]) => (Ended::PowerOff, rest),
                (1, [b'r', rest @ ..]) => (Ended::Reboot, rest),
                _ => (Ended::Exit(rc), rest),
            },
            Record::Partial => return Record::Partial,
            Record::Bad => return Record::Bad,
        },
    };
    match rest.first() {
        Some(b';') => Record::Done(status),
        None => Record::Partial,
        Some(_) => Record::Bad,
    }
}

impl Markers {
    pub(crate) fn new(token: &str) -> Markers {
        Markers {
            prefix: format!("BURNER-{token}-").into_bytes(),
            held: Vec::new(),
            shown: 0,
            proto: None,
            ready: false,
            ended: None,
        }
    }

    /// what can go to the screen now
    pub(crate) fn feed(&mut self, b: &[u8]) -> Vec<u8> {
        if self.ended.is_some() {
            return Vec::new();
        }
        let shown = std::mem::take(&mut self.shown);
        let mut buf = std::mem::take(&mut self.held);
        buf.extend_from_slice(b);
        let mut out = Vec::with_capacity(buf.len());
        let emit = |out: &mut Vec<u8>, from: usize, to: usize| {
            if to > shown {
                out.extend_from_slice(&buf[from.max(shown)..to]);
            }
        };
        let mut at = 0;
        loop {
            let Some(i) = buf[at..]
                .windows(self.prefix.len())
                .position(|w| w == self.prefix)
                .map(|i| at + i)
            else {
                // a cut-off start of the prefix waits
                let tail = &buf[at..];
                let keep = (1..self.prefix.len().min(tail.len() + 1))
                    .rev()
                    .find(|&k| tail.ends_with(&self.prefix[..k]))
                    .unwrap_or(0);
                let from = buf.len() - keep;
                emit(&mut out, at, from);
                self.held = buf[from..].to_vec();
                self.shown = shown.saturating_sub(from);
                return out;
            };
            emit(&mut out, at, i);
            let rest = &buf[i + self.prefix.len()..];
            if let Some(after) = rest.strip_prefix(b"READY") {
                self.ready = true;
                // an image from before SHELL2 says nothing else first
                self.proto.get_or_insert(1);
                at = buf.len() - after.len();
                continue;
            }
            let record = if let Some(p) = rest.strip_prefix(b"SHELL") {
                match shell_record(p) {
                    Record::Done((v, n)) => {
                        self.proto = Some(v);
                        at = i + self.prefix.len() + 5 + n;
                        continue;
                    }
                    r => r.map(|_| ()),
                }
            } else if let Some(p) = rest.strip_prefix(b"END") {
                match end_record(self.proto, p) {
                    Record::Done(e) => {
                        self.ended = Some(e);
                        return out;
                    }
                    r => r.map(|_| ()),
                }
            } else if [&b"READY"[..], b"END", b"SHELL"]
                .iter()
                .any(|m| m.starts_with(rest))
            {
                Record::Partial
            } else {
                Record::Bad
            };
            if matches!(record, Record::Partial) {
                self.held = buf[i..].to_vec();
                self.shown = shown.saturating_sub(i);
                return out;
            }
            // not a marker after all: the guest's own text
            emit(&mut out, i, i + 1);
            at = i + 1;
        }
    }

    /// how long held bytes wait for the rest of a marker. a short start ("B",
    /// "BURNER-") goes out after 30ms, so typing never lags
    pub(crate) fn hold(&self) -> Duration {
        if self.held.len() >= self.prefix.len() {
            Duration::MAX
        } else {
            Duration::from_millis(30)
        }
    }

    /// held bytes not shown yet
    fn unshown(&self) -> bool {
        self.held.len() > self.shown
    }

    /// nothing more came for a while: what's held goes out, and stays held
    /// in case the rest of a marker still comes
    fn flush(&mut self) -> Vec<u8> {
        let out = self.held[self.shown..].to_vec();
        self.shown = self.held.len();
        out
    }
}

/// ssh-style escape for burner shell: `~` right after enter (or at the start)
/// is held, `~.` leaves, `~~` sends one `~`, anything else goes through as is.
/// a way out when the guest hangs and ctrl-c only reaches the VM. a bracketed
/// paste (ESC[200~ .. ESC[201~, only while the guest has bracketed paste on at
/// the terminal) is pasted text, not keys, and goes through untouched
#[derive(Default)]
/// `~.` after enter leaves, `~~` is one ~, a bracketed paste is text
pub(crate) struct Escape {
    mid_line: bool,
    tilde: bool,
    /// the guest has bracketed paste on, as far as the terminal knows
    pub(crate) bracketed: bool,
    paste: bool,
    /// the last few bytes, to spot the paste brackets across reads
    recent: Vec<u8>,
    last: Option<Instant>,
}

/// a paste whose end bracket hasn't come after this long never will: a
/// terminal sends a paste in one go. the escape works again after it
const PASTE_IDLE: Duration = Duration::from_secs(1);

impl Escape {
    /// true when the caller asked to leave
    pub(crate) fn feed(&mut self, input: &[u8], out: &mut Vec<u8>) -> bool {
        self.feed_at(input, out, Instant::now())
    }

    pub(crate) fn feed_at(&mut self, input: &[u8], out: &mut Vec<u8>, now: Instant) -> bool {
        if self.paste
            && self
                .last
                .is_some_and(|t| now.duration_since(t) >= PASTE_IDLE)
        {
            self.paste = false;
            self.mid_line = true;
        }
        self.last = Some(now);
        for &b in input {
            if self.recent.len() == 6 {
                self.recent.remove(0);
            }
            self.recent.push(b);
            if self.paste {
                out.push(b);
                if self.recent.ends_with(b"\x1b[201~") {
                    self.paste = false;
                    self.mid_line = true;
                }
                continue;
            }
            if self.tilde {
                self.tilde = false;
                match b {
                    b'.' => return true,
                    b'~' => {
                        out.push(b'~');
                        self.mid_line = true;
                        continue;
                    }
                    _ => out.push(b'~'),
                }
            } else if b == b'~' && !self.mid_line {
                self.tilde = true;
                continue;
            }
            out.push(b);
            self.mid_line = !matches!(b, b'\r' | b'\n');
            self.paste = self.bracketed && self.recent.ends_with(b"\x1b[200~");
        }
        false
    }
}

fn child_outcome(child: &mut Child) -> Outcome {
    match child.wait() {
        Ok(s) if s.success() => Outcome::Done,
        _ => Outcome::Failed,
    }
}

fn cancelled(cfg: &Config, id: &str) -> bool {
    // unreadable counts as cancelled: nothing keeps running on a record nobody can read
    ledger::peek_strict(&cfg.paths.state, id).map_or(true, |v| v.is_none_or(|v| v.cancel))
}

/// only an entry that says so: an unreadable one doesn't turn a finished run into a kill
fn kill_requested(cfg: &Config, id: &str) -> bool {
    matches!(ledger::peek_strict(&cfg.paths.state, id), Ok(Some(v)) if v.cancel)
}

/// after the console closed: the VM must be gone before its result disk is read
pub(super) fn supervise(child: &mut Child, deadline: Deadline, cfg: &Config, id: &str) -> Outcome {
    let mut next_check = Instant::now();
    let status = loop {
        if let Ok(Some(st)) = child.try_wait() {
            break st;
        }
        let now = Instant::now();
        if deadline.passed() {
            return Outcome::Timeout;
        }
        if is_interrupted() {
            return Outcome::Interrupted;
        }
        if now >= next_check {
            next_check = now + Duration::from_secs(1);
            if cancelled(cfg, id) {
                return Outcome::Cancelled;
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    // burner kill sets cancel before it kills the cgroup, so a VM that died of a
    // kill always finds it here, even when the once a second check above missed it
    if kill_requested(cfg, id) {
        return Outcome::Cancelled;
    }
    // macOS: macnet may not have noticed the VMM go, see admin::net_last_line
    #[cfg(target_os = "macos")]
    cgroup::stop_net(id);
    let end = Instant::now() + Duration::from_secs(5);
    while cgroup::populated(id) && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(100));
    }
    if cgroup::populated(id) {
        super::admin::kill_cgroup(id);
        return Outcome::Timeout;
    }
    if status.success() {
        Outcome::Done
    } else {
        Outcome::Failed
    }
}

/// what the guest didn't stream live: the log from where `rest` says
pub(super) fn print_rest(
    meta: &result::Meta,
    log: &Path,
    rest: liveview::Rest,
    out: &Out,
    diag: &Out,
    until: Instant,
) {
    rest_of(meta.skipped, rest, log, out, diag, until, ("output", "16M"));
}

/// the same for stderr's err.txt
pub(super) fn print_rest_err(
    meta: &result::Meta,
    err: &Path,
    rest: liveview::Rest,
    out: &Out,
    diag: &Out,
    until: Instant,
) {
    rest_of(
        meta.err_skipped,
        rest,
        err,
        out,
        diag,
        until,
        ("stderr", "4M"),
    );
}

/// `rest.from` is a byte of the stream, and the kept copy starts at byte
/// `skipped` of it when that's past the live view
fn rest_of(
    skipped: u64,
    rest: liveview::Rest,
    log: &Path,
    out: &Out,
    diag: &Out,
    until: Instant,
    (what, last): (&str, &str),
) {
    let say = |msg: String| {
        json::note_warning(Kind::Output, &msg, false);
        diag.put(format!("burner: {msg}\n").as_bytes(), None);
    };
    let gap = || {
        if let Some(g) = rest.gap {
            say(g.say(what));
        }
        for n in &rest.notes {
            say(n.say(what));
        }
    };
    let Some(live) = rest.from else {
        gap();
        return;
    };
    let Ok(mut f) = File::open(log) else {
        gap();
        return;
    };
    let size = f.metadata().map(|m| m.len()).unwrap_or(0);
    let start = match skipped {
        0 => live,
        s if s <= live => live - s,
        s => {
            let first = if live == LIVE_BYTES {
                "64K".to_string()
            } else {
                format!("{live} bytes")
            };
            say(format!(
                "{what} was {} bytes; the {} bytes after the first {first} are not kept, showing the last {last}",
                s.saturating_add(size),
                s.saturating_sub(live)
            ));
            0
        }
    };
    if size > start && f.seek(SeekFrom::Start(start)).is_ok() {
        deliver_from(&mut f, out, until);
    }
    gap();
}

/// false when the file couldn't be read in full before the deadline
pub(super) fn deliver(path: &Path, out: &Out, until: Instant) -> bool {
    File::open(path).is_ok_and(|mut f| deliver_from(&mut f, out, until))
}

fn deliver_from(f: &mut File, out: &Out, until: Instant) -> bool {
    let want = f.metadata().map(|m| m.len()).unwrap_or(u64::MAX);
    let pos = f.stream_position().unwrap_or(0);
    let (mut sent, mut buf) = (0u64, vec![0u8; 1 << 20]);
    loop {
        if Instant::now() >= until || is_interrupted() {
            return false;
        }
        match f.read(&mut buf) {
            Ok(0) => return pos + sent == want,
            Ok(n) => {
                out.put(&buf[..n], Some(until));
                sent += n as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// what a current image's init has said before the shell starts
    fn v2(token: &str) -> Markers {
        let mut e = Markers::new(token);
        let shell = format!("BURNER-{token}-SHELL2;");
        assert_eq!(e.feed(shell.as_bytes()), b"".to_vec());
        assert_eq!(e.proto, Some(2));
        e
    }

    /// the splitter's output for `parts` fed in order, then the end of the console
    fn split(parts: &[&[u8]]) -> (Vec<u8>, usize) {
        let mut sp = Splitter::new("t0k");
        let (mut out, mut began) = (Vec::new(), 0);
        for p in parts {
            began += usize::from(sp.feed(p, &mut |b: &[u8]| out.extend_from_slice(b)));
        }
        sp.finish(&mut |b: &[u8]| out.extend_from_slice(b));
        (out, began)
    }

    #[test]
    fn run_console_markers() {
        let cases: [(&[u8], &[u8]); 8] = [
            (
                b"[ 0.1] boot\nBURNER-t0k-BEGIN\nhello\nworld\nBURNER-t0k-END\nafter\n",
                b"hello\nworld\n",
            ),
            // ENDN: guest init added the last newline, the job's output had none
            (
                b"BURNER-t0k-BEGIN\nno newline\nBURNER-t0k-ENDN\n",
                b"no newline",
            ),
            // only at the start of a line, and only this run's token
            (
                b"BURNER-t0k-BEGIN\nab BURNER-t0k-END\nBURNER-x-END\nBURNER-t0k-END\n",
                b"ab BURNER-t0k-END\nBURNER-x-END\n",
            ),
            (b"x BURNER-t0k-BEGIN\nhi\n", b""),
            // something that looks like the start of END and isn't
            (
                b"BURNER-t0k-BEGIN\nBURNER-t0k-EN\nBURNER-t0k-ENDx\nBURNER-t0k-END\n",
                b"BURNER-t0k-EN\nBURNER-t0k-ENDx\n",
            ),
            // the console ending without END lets everything out
            (
                b"BURNER-t0k-BEGIN\npartial\nBURNER-t0k-EN",
                b"partial\nBURNER-t0k-EN",
            ),
            (b"BURNER-t0k-BEGIN\n\r\n\x00\xff\n", b"\r\n\x00\xff\n"),
            (b"BURNER-t0k-BEGIN\nBURNER-t0k-END\n", b""),
        ];
        for (console, want) in cases {
            let (out, began) = split(&[console]);
            assert_eq!(out, want, "{:?}", String::from_utf8_lossy(console));
            assert_eq!(
                began,
                usize::from(console.starts_with(b"BURNER") || console.starts_with(b"["))
            );
            // the same however the reads cut it
            for i in 0..=console.len() {
                for j in i..=console.len() {
                    let (o, b) = split(&[&console[..i], &console[i..j], &console[j..]]);
                    assert_eq!((o.as_slice(), b), (want, began), "cut at {i}, {j}");
                }
            }
        }
    }

    /// a protocol 3 console through the splitter, cut into these reads:
    /// (stdout, stderr)
    fn split2(parts: &[&[u8]]) -> (Vec<u8>, Vec<u8>) {
        let mut sp = Splitter::split_keyed("t0k", "t0k");
        let (mut out, mut err) = (Vec::new(), Vec::new());
        for p in parts {
            sp.feed_split(p, &mut |b| out.extend_from_slice(b), &mut |b| {
                err.extend_from_slice(b)
            });
        }
        sp.finish(&mut |b| out.extend_from_slice(b));
        (out, err)
    }

    #[test]
    fn stderr_frames() {
        let cases: [(&[u8], &[u8], &[u8]); 10] = [
            (
                b"BURNER-t0k-BEGIN\nout\nBURNER-t0k-FD2:3:err\nmore\nBURNER-t0k-END\n",
                b"out\nmore\n",
                b"err\n",
            ),
            // anywhere in a line, and FD2N gets no newline
            (
                b"BURNER-t0k-BEGIN\nabBURNER-t0k-FD2N:1:e\ncd\nBURNER-t0k-END\n",
                b"abcd\n",
                b"e",
            ),
            // another token, or no colon, is stdout
            (
                b"BURNER-t0k-BEGIN\nBURNER-x-FD2:1:e\nBURNER-t0k-FD2x\nBURNER-t0k-END\n",
                b"BURNER-x-FD2:1:e\nBURNER-t0k-FD2x\n",
                b"",
            ),
            // a frame right before ENDN: stdout had no newline of its own
            (
                b"BURNER-t0k-BEGIN\nno nl\x1bBURNER-t0k-FD2:4:last\n\nBURNER-t0k-ENDN\n",
                b"no nl\x1b",
                b"last\n",
            ),
            (
                b"BURNER-t0k-BEGIN\nBURNER-t0k-FD2:1:a\nBURNER-t0k-FD2:1:b\nBURNER-t0k-END\n",
                b"",
                b"a\nb\n",
            ),
            // a frame's bytes are never searched for markers
            (
                b"BURNER-t0k-BEGIN\nBURNER-t0k-FD2:14:BURNER-t0k-END\nBURNER-t0k-END\n",
                b"",
                b"BURNER-t0k-END\n",
            ),
            // the console ending inside a marker start lets it out as stdout
            (
                b"BURNER-t0k-BEGIN\nx BURNER-t0k-FD",
                b"x BURNER-t0k-FD",
                b"",
            ),
            // and one before BEGIN is console noise
            (
                b"BURNER-t0k-FD2:3:pre\nBURNER-t0k-BEGIN\nBURNER-t0k-FD2:1:e\nBURNER-t0k-END\n",
                b"",
                b"e\n",
            ),
            // a frame the console cut, then the SYNC the next write puts
            // first: none of it in either stream, and the end marker is read
            (
                b"BURNER-t0k-BEGIN\nout\nBURNER-t0k-FD2:5:abBURNER-t0k-SYNC\nlast\nBURNER-t0k-END\n",
                b"out\nlast\n",
                b"",
            ),
            (
                b"BURNER-t0k-BEGIN\nout\nBURNER-tBURNER-t0k-SYNC\nBURNER-t0k-FD2:1:e\nBURNER-t0k-END\n",
                b"out\n",
                b"e\n",
            ),
        ];
        for (console, want, want_err) in cases {
            let label = String::from_utf8_lossy(console);
            assert_eq!(
                split2(&[console]),
                (want.to_vec(), want_err.to_vec()),
                "{label}"
            );
            for i in 0..=console.len() {
                for j in i..=console.len() {
                    let got = split2(&[&console[..i], &console[i..j], &console[j..]]);
                    assert_eq!(
                        got,
                        (want.to_vec(), want_err.to_vec()),
                        "{label} cut at {i}, {j}"
                    );
                }
            }
        }
        // merged (--merge-output, protocol 1): a frame is plain stdout
        let merged = b"BURNER-t0k-BEGIN\nBURNER-t0k-FD2:1:e\nBURNER-t0k-END\n";
        assert_eq!(split(&[merged]).0, b"BURNER-t0k-FD2:1:e\n");
        // a frame that says it's past 64K is a cut one, and its line goes
        let mut big = format!(
            "BURNER-t0k-BEGIN\nBURNER-t0k-FD2:{}:",
            crate::frames::FRAME_CAP + 1
        )
        .into_bytes();
        big.extend(std::iter::repeat_n(b'e', 100));
        big.extend_from_slice(b"\nok\nBURNER-t0k-END\n");
        let (o, e) = split2(&[&big]);
        assert_eq!((e.as_slice(), o.as_slice()), (&b""[..], &b"ok\n"[..]));
        // a marker start stays held through quiet: the SYNC of a cut frame
        // comes with the console's next write, and it's let out at the end
        let mut sp = Splitter::split_keyed("t0k", "t0k");
        let mut out = Vec::new();
        sp.feed_split(
            b"BURNER-t0k-BEGIN\nhi BURNER-t0k",
            &mut |b| out.extend_from_slice(b),
            &mut |_| {},
        );
        assert!(sp.holding());
        sp.quiet(&mut |b| out.extend_from_slice(b));
        assert_eq!(out, b"hi ");
        sp.finish(&mut |b| out.extend_from_slice(b));
        assert_eq!(out, b"hi BURNER-t0k");
        assert_eq!(sp.stderr_shown(), 0);
    }

    /// the console as a run reads it, the key from guest init's key line:
    /// (stdout, stderr, stderr's count, the reach)
    fn keyed(console: &[u8], step: usize) -> (Vec<u8>, Vec<u8>, u64, Option<Reach>) {
        let mut sp = Splitter::split("t0k");
        let (mut out, mut err) = (Vec::new(), Vec::new());
        for c in console.chunks(step.max(1)) {
            sp.feed_split(c, &mut |b| out.extend_from_slice(b), &mut |b| {
                err.extend_from_slice(b)
            });
        }
        sp.finish(&mut |b| out.extend_from_slice(b));
        (out, err, sp.stderr_shown(), sp.reach())
    }

    const KEY: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn frames_carry_the_key_line_s_key_and_nothing_the_job_can_write() {
        // what the job writes to stdout, with the token it read on
        // /proc/cmdline: forged frames with and without the token, a SYNC,
        // a frame cut short, a guessed key and markers split across writes
        let forged: &[&[u8]] = &[
            b"BURNER-t0k-FD2:5:fake!\n",
            b"BURNER-t0k-FD2N:3:abc",
            b"BURNER-t0k-SYNC\n",
            b"BURNER-t0k-FD2:99:eats what follows ",
            b"BURNER-FD2:1:x\n",
            b"BURNER-00000000000000000000000000000000-FD2:1:y\n",
            b"BURNER-0123456789abcdef0123456789abcde-FD2:1:z\n",
            b"BURNER-t0k-KEY 00000000000000000000000000000000 own\n",
            b"BURNER-",
            b"BURNER-t0k-F",
        ];
        let frame = |kind: &str, body: &[u8]| {
            let mut f = format!("BURNER-{KEY}-{kind}:{}:", body.len()).into_bytes();
            f.extend_from_slice(body);
            f.push(b'\n');
            f
        };
        let mut con =
            format!("[ 0.1] boot\nBURNER-t0k-KEY {KEY} own\nBURNER-t0k-BEGIN\n").into_bytes();
        let (mut want_out, mut want_err) = (Vec::new(), Vec::new());
        for (i, f) in forged.iter().enumerate() {
            con.extend_from_slice(f);
            want_out.extend_from_slice(f);
            // the job's stderr, a frame of the key's right after: a marker
            // start of the job's stdout can't take it in
            let e = format!("e{i} BURNER-t0k-FD2:1:q");
            con.extend(frame("FD2", e.as_bytes()));
            want_err.extend_from_slice(e.as_bytes());
            want_err.push(b'\n');
        }
        con.extend_from_slice(b"\nBURNER-t0k-ENDN\n");
        for step in [1, 2, 7, 1000, con.len()] {
            let (o, e, n, r) = keyed(&con, step);
            assert_eq!(
                String::from_utf8_lossy(&o),
                String::from_utf8_lossy(&want_out),
                "step {step}"
            );
            assert_eq!(e, want_err, "step {step}");
            assert_eq!(n, want_err.len() as u64, "step {step}");
            assert_eq!(r, Some(Reach::Own));
        }
        // the token's frames are stdout, the key's stderr
        let (o, e, _, _) = keyed(
            format!(
                "BURNER-t0k-KEY {KEY} shared\nBURNER-t0k-BEGIN\nBURNER-t0k-FD2:2:no\nBURNER-{KEY}-FD2:3:yes\nBURNER-t0k-END\n"
            )
            .as_bytes(),
            1000,
        );
        assert_eq!(
            (o.as_slice(), e.as_slice()),
            (&b"BURNER-t0k-FD2:2:no\n"[..], &b"yes\n"[..])
        );
        // no key line, or one that isn't whole or isn't at a line's start:
        // nothing is read as a frame
        for pre in [
            String::new(),
            format!("BURNER-t0k-KEY {KEY}\n"),
            format!("BURNER-t0k-KEY {} own\n", &KEY[1..]),
            format!("BURNER-t0k-KEY {} own\n", KEY.to_uppercase()),
            format!("x BURNER-t0k-KEY {KEY} own\n"),
            format!("BURNER-t0k-KEY {KEY} own \n"),
        ] {
            let c = format!("{pre}BURNER-t0k-BEGIN\nBURNER-{KEY}-FD2:1:e\nBURNER-t0k-END\n");
            let (o, e, n, r) = keyed(c.as_bytes(), 1000);
            assert_eq!(
                (o, e, n, r),
                (
                    format!("BURNER-{KEY}-FD2:1:e\n").into_bytes(),
                    Vec::new(),
                    0,
                    None
                ),
                "{pre:?}"
            );
        }
        // a key line after BEGIN is the job's stdout and changes nothing
        let c = format!(
            "BURNER-t0k-KEY {KEY} own\nBURNER-t0k-BEGIN\nBURNER-t0k-KEY {} shared\nBURNER-{KEY}-FD2:1:e\nBURNER-t0k-END\n",
            "f".repeat(32)
        );
        let (o, e, _, r) = keyed(c.as_bytes(), 3);
        assert_eq!(
            o,
            format!("BURNER-t0k-KEY {} shared\n", "f".repeat(32)).into_bytes()
        );
        assert_eq!((e.as_slice(), r), (&b"e\n"[..], Some(Reach::Own)));
        // merged output reads the reach too, and no frames
        let mut sp = Splitter::new("t0k");
        let mut out = Vec::new();
        sp.feed(
            format!("BURNER-t0k-KEY {KEY} shared\nBURNER-t0k-BEGIN\nBURNER-{KEY}-FD2:1:e\nBURNER-t0k-END\n").as_bytes(),
            &mut |b| out.extend_from_slice(b),
        );
        assert_eq!(
            (out, sp.reach()),
            (
                format!("BURNER-{KEY}-FD2:1:e\n").into_bytes(),
                Some(Reach::Shared)
            )
        );
    }

    #[test]
    fn run_console_holds_and_caps() {
        let mut sp = Splitter::new("t0k");
        let mut out = Vec::new();
        let mut put = |b: &[u8]| out.extend_from_slice(b);
        assert!(sp.before().is_some() && !sp.cap(&mut put));
        sp.feed(b"BURNER-t0k-BEGIN\nline\n", &mut put);
        // the newline waits: ENDN may come next
        assert!(sp.holding() && sp.before().is_none());
        sp.quiet(&mut put);
        assert!(!sp.holding());
        sp.feed(b"more", &mut put);
        assert!(sp.cap(&mut put));
        sp.feed(b" and more\nBURNER-t0k-END\n", &mut put);
        sp.finish(&mut put);
        assert_eq!(out, b"line\nmore");
        // the console before BEGIN stays here, its tail for the message
        let mut sp = Splitter::new("t0k");
        sp.feed(&vec![b'x'; 20_000], &mut |_: &[u8]| panic!("nothing out"));
        sp.feed(b"\nkernel panic\n", &mut |_: &[u8]| panic!("nothing out"));
        let pre = sp.before().unwrap();
        assert!(pre.len() < 9000 && pre.ends_with(b"kernel panic\n"));
    }

    #[test]
    fn shell_end_marker() {
        // the bare marker an image built before the end record sends
        let all = b"burner:~# exit\r\nBURNER-abc-END[ 10.66] reboot: Restarting system\r\n";
        let want = b"burner:~# exit\r\n".to_vec();
        for i in 0..=all.len() {
            let mut e = Markers::new("abc");
            let mut got = e.feed(&all[..i]);
            got.extend(e.feed(&all[i..]));
            assert_eq!(got, want, "split at {i}");
            assert_eq!(e.ended, Some(Ended::Legacy));
        }
        // a held "BUR" that turns out not to be the marker still shows
        let mut e = v2("abc");
        assert_eq!(e.feed(b"echo BUR"), b"echo ".to_vec());
        assert_eq!(e.hold(), Duration::from_millis(30));
        assert_eq!(e.flush(), b"BUR".to_vec());
        assert_eq!(e.feed(b"NING\r\n"), b"NING\r\n".to_vec());
        // another token's marker is just output
        let mut e = v2("abc");
        assert_eq!(
            e.feed(b"BURNER-xyz-END\r\n"),
            b"BURNER-xyz-END\r\n".to_vec()
        );
        assert!(e.ended.is_none());
    }

    #[test]
    fn size_record() {
        let path = std::env::temp_dir().join(format!("burner-tty-{}", std::process::id()));
        let f = File::create(&path).unwrap();
        write_size(&f, 0, (30, 100)).unwrap();
        write_size(&f, 12, (9, 7)).unwrap();
        let got = std::fs::read_to_string(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(got.lines().next(), Some("burner-tty 12 9 7 12"));
    }

    #[test]
    fn schedstat_lines() {
        assert_eq!(sched_runs("2187231 30210 42\n"), Some(42));
        // accounting off
        assert_eq!(sched_runs("0 0 0\n"), None);
        assert_eq!(sched_runs("12 0\n"), None);
    }

    #[test]
    fn halt_lines() {
        assert_eq!(
            halt_match(b"[    1.389719] reboot: System halted\r\n"),
            Halt::Whole
        );
        assert_eq!(halt_match(b"[ 12.5] reboot: Power down"), Halt::Whole);
        assert_eq!(halt_match(b"[ 12.5] reboot: Pow"), Halt::Start);
        assert_eq!(halt_match(b"[    1"), Halt::Start);
        assert_eq!(halt_match(b"[1]+  Done"), Halt::No);
        assert_eq!(halt_match(b"[] reboot: Power down"), Halt::No);
        assert_eq!(halt_match(b"reboot: System halted\r\n"), Halt::No);
        assert_eq!(halt_match(b"[1;1H"), Halt::No);
        assert_eq!(
            halt_match(b"[    1.0] reboot: Restarting system\r\n"),
            Halt::No
        );
        assert_eq!(halt_match(b"[    1.0] reboot: Power down\r\nx"), Halt::No);
    }

    #[test]
    fn halt_line_held_while_last() {
        let line = b"[    1.389719] reboot: System halted\r\n";
        let all = [&b"# poweroff -f\r\n"[..], line].concat();
        for i in 0..=all.len() {
            let mut h = HaltLine::default();
            let mut got = h.feed(&all[..i]);
            got.extend(h.feed(&all[i..]));
            assert_eq!(got, b"# poweroff -f\r\n".to_vec(), "split at {i}");
            assert!(h.whole_since.is_some(), "split at {i}");
            // more output: it wasn't the end, and it all shows
            got.extend(h.feed(b"# "));
            assert_eq!(got, [&all[..], b"# "].concat(), "split at {i}");
            assert!(h.since.is_none() && h.whole_since.is_none());
        }
        // after what a full-screen app drew last, with no line break
        let mut h = HaltLine::default();
        assert_eq!(
            h.feed(b"\x1b[24;1H- f 1/1\x1b[1;1H"),
            b"\x1b[24;1H- f 1/1\x1b[1;1H"
        );
        assert_eq!(h.feed(line), b"".to_vec());
        assert!(h.whole_since.is_some());
        // but never the [ of a CSI, even when the ESC came in an earlier read
        let mut h = HaltLine::default();
        assert_eq!(h.feed(b"x\x1b"), b"x\x1b".to_vec());
        assert_eq!(h.feed(b"[1"), b"[1".to_vec());
        assert_eq!(h.feed(b"\x1b[1"), b"\x1b[1".to_vec());
        assert!(h.since.is_none());
        // a start that goes nowhere is let out by release
        let mut h = HaltLine::default();
        assert_eq!(h.feed(b"x\n[ 1"), b"x\n".to_vec());
        assert!(h.since.is_some() && h.whole_since.is_none());
        assert_eq!(h.release(), b"[ 1".to_vec());
        assert_eq!(h.feed(b".0]"), b".0]".to_vec());
    }

    #[test]
    fn shell_ready_marker() {
        let all = b"\r\nburner: fresh VM.\r\n\r\nBURNER-abc-READYburner:~# ";
        for i in 0..=all.len() {
            let mut e = v2("abc");
            let mut got = e.feed(&all[..i]);
            got.extend(e.feed(&all[i..]));
            got.extend(e.flush());
            assert_eq!(
                got,
                b"\r\nburner: fresh VM.\r\n\r\nburner:~# ".to_vec(),
                "split at {i}"
            );
            assert!(e.ready && e.ended.is_none(), "split at {i}");
        }
        let mut e = v2("abc");
        assert_eq!(
            e.feed(b"BURNER-abc-READYx\r\nBURNER-abc-END0;"),
            b"x\r\n".to_vec()
        );
        assert!(e.ready && e.ended == Some(Ended::Exit(0)));
        let mut e = v2("abc");
        assert_eq!(e.feed(b"BURNER-abc-REA"), b"".to_vec());
        assert_eq!(e.feed(b"L"), b"BURNER-abc-REAL".to_vec());
        assert!(!e.ready);
    }

    #[test]
    fn shell_end_record_held_across_gaps() {
        // a gap of any length in the middle of the record: it's held, not let
        // out, once it has the whole token
        let mut e = v2("f72b08526ecfa370");
        assert_eq!(e.feed(b"$ BURNER-f72b08526ecfa370-E"), b"$ ".to_vec());
        assert_eq!(e.hold(), Duration::MAX);
        assert_eq!(e.feed(b"ND"), b"".to_vec());
        assert_eq!(e.feed(b"0"), b"".to_vec());
        assert_eq!(e.hold(), Duration::MAX);
        assert_eq!(e.feed(b";[ 3.05] reboot: Restarting system"), b"".to_vec());
        assert_eq!(e.ended, Some(Ended::Exit(0)));
        // before the token is whole it's let out after a moment, and still
        // counts when the rest comes
        let mut e = v2("f72b08526ecfa370");
        assert_eq!(e.feed(b"$ BURNER-f72b"), b"$ ".to_vec());
        assert_eq!(e.hold(), Duration::from_millis(30));
        assert_eq!(e.flush(), b"BURNER-f72b".to_vec());
        assert!(!e.unshown());
        assert_eq!(e.flush(), b"".to_vec());
        assert_eq!(e.feed(b"08526ecfa"), b"".to_vec());
        assert_eq!(e.flush(), b"08526ecfa".to_vec());
        assert_eq!(e.feed(b"370-END3;\r\n[ 1.0] reboot"), b"".to_vec());
        assert_eq!(e.ended, Some(Ended::Exit(3)));
        // and when it doesn't, nothing shows twice
        let mut e = v2("f72b08526ecfa370");
        assert_eq!(e.feed(b"BURNER-f72"), b"".to_vec());
        assert_eq!(e.flush(), b"BURNER-f72".to_vec());
        assert_eq!(e.feed(b"x BURNER-f"), b"x ".to_vec());
        assert_eq!(e.flush(), b"BURNER-f".to_vec());
        assert_eq!(e.feed(b"oo"), b"oo".to_vec());
        assert!(e.ended.is_none() && !e.unshown());
    }

    #[test]
    fn shell_end_record() {
        let all = b"exit 3\r\nBURNER-abc-END3;[ 1.0] reboot: Restarting system\r\n";
        for i in 0..=all.len() {
            let mut e = v2("abc");
            let mut got = e.feed(&all[..i]);
            got.extend(e.feed(&all[i..]));
            assert_eq!(got, b"exit 3\r\n".to_vec(), "split at {i}");
            assert_eq!(e.ended, Some(Ended::Exit(3)), "split at {i}");
        }
        let end = |s: &[u8]| {
            let mut e = v2("abc");
            let shown = e.feed(s);
            (e.ended, shown)
        };
        assert_eq!(end(b"BURNER-abc-END0;").0, Some(Ended::Exit(0)));
        assert_eq!(end(b"BURNER-abc-END255;").0, Some(Ended::Exit(255)));
        assert_eq!(end(b"BURNER-abc-ENDp;").0, Some(Ended::PowerOff));
        assert_eq!(end(b"BURNER-abc-ENDr;").0, Some(Ended::Reboot));
        assert_eq!(end(b"BURNER-abc-ENDf;").0, Some(Ended::NoStart));
        assert_eq!(end(b"BURNER-abc-ENDl;").0, Some(Ended::Lost));
        // only a whole, well formed record counts; anything else is text
        for bad in [
            &b"BURNER-abc-END[ 1.0] reboot\r\n"[..],
            b"BURNER-abc-END256;x",
            b"BURNER-abc-END1234;",
            b"BURNER-abc-END0p;",
            b"BURNER-abc-ENDx;",
            b"BURNER-abc-END;",
        ] {
            assert_eq!(end(bad), (None, bad.to_vec()), "{bad:?}");
        }
        // a record still coming in is held
        assert_eq!(end(b"BURNER-abc-END12"), (None, b"".to_vec()));
    }

    #[test]
    fn shell_record_versions() {
        let end = |e: &mut Markers, s: &[u8]| {
            let shown = e.feed(s);
            (e.ended, shown)
        };
        // the version comes in pieces like anything else
        let mut e = Markers::new("abc");
        assert_eq!(end(&mut e, b"hi BURNER-abc-SHE"), (None, b"hi ".to_vec()));
        assert_eq!(end(&mut e, b"LL2;x"), (None, b"x".to_vec()));
        assert_eq!(e.proto, Some(2));
        // one this burner doesn't know is just text
        let mut e = Markers::new("abc");
        assert_eq!(
            e.feed(b"BURNER-abc-SHELL3;"),
            b"BURNER-abc-SHELL3;".to_vec()
        );
        assert_eq!(e.proto, None);
        // version 1: READY with no version before it, the exit code and p or r
        for (rec, want) in [
            (&b"BURNER-abc-END3;"[..], Ended::Exit(3)),
            (b"BURNER-abc-END0p;", Ended::PowerOff),
            (b"BURNER-abc-END0r;", Ended::Reboot),
        ] {
            let mut e = Markers::new("abc");
            assert_eq!(e.feed(b"BURNER-abc-READY"), b"".to_vec());
            assert_eq!(e.proto, Some(1));
            assert_eq!(end(&mut e, rec), (Some(want), b"".to_vec()), "{rec:?}");
        }
        let mut e = Markers::new("abc");
        e.feed(b"BURNER-abc-READY");
        assert_eq!(end(&mut e, b"BURNER-abc-END0"), (None, b"".to_vec()));
        assert_eq!(end(&mut e, b"p"), (None, b"".to_vec()));
        assert_eq!(end(&mut e, b";"), (Some(Ended::PowerOff), b"".to_vec()));
        let mut e = Markers::new("abc");
        e.feed(b"BURNER-abc-READY");
        assert_eq!(end(&mut e, b"BURNER-abc-ENDf;").0, None);
        // the bare marker only from an image that said neither
        let mut e = v2("abc");
        assert_eq!(end(&mut e, b"BURNER-abc-END\r\n").0, None);
    }

    #[test]
    fn shell_escape() {
        let run = |chunks: &[&[u8]]| {
            let (mut e, mut out) = (Escape::default(), Vec::new());
            let left = chunks.iter().any(|c| e.feed(c, &mut out));
            (left, out)
        };
        assert_eq!(run(&[b"~."]), (true, vec![]));
        assert!(run(&[b"ls\r", b"~", b"."]).0);
        assert_eq!(run(&[b"a~."]), (false, b"a~.".to_vec()));
        assert_eq!(run(&[b"~~x"]), (false, b"~x".to_vec()));
        assert_eq!(run(&[b"~x"]), (false, b"~x".to_vec()));
        assert_eq!(run(&[b"\r~."]), (true, b"\r".to_vec()));
    }

    #[test]
    fn shell_escape_skips_bracketed_paste() {
        let run = |chunks: &[&[u8]]| {
            let mut e = Escape {
                bracketed: true,
                ..Escape::default()
            };
            let mut out = Vec::new();
            let left = chunks.iter().any(|c| e.feed(c, &mut out));
            (left, out)
        };
        let paste = b"\x1b[200~before\r~.after\r~~tilde\r\x1b[201~";
        assert_eq!(run(&[paste]), (false, paste.to_vec()));
        // brackets split across reads
        let (a, b) = paste.split_at(4);
        let (b, c) = b.split_at(b.len() - 3);
        assert_eq!(run(&[a, b, c]), (false, paste.to_vec()));
        // typed keys after the paste still get the escape, after enter
        assert!(run(&[paste, b"\r", b"~."]).0);
        assert!(!run(&[paste, b"~."]).0);
    }

    #[test]
    fn shell_escape_paste_brackets_only_when_on() {
        // the terminal wasn't asked for bracketed paste, so these are typed keys
        let (mut e, mut out) = (Escape::default(), Vec::new());
        assert!(e.feed(b"\x1b[200~\r~.", &mut out));
    }

    #[test]
    fn shell_escape_after_a_paste_that_never_ends() {
        let t = Instant::now();
        let mut e = Escape {
            bracketed: true,
            ..Escape::default()
        };
        let mut out = Vec::new();
        assert!(!e.feed_at(b"\x1b[200~half a paste\r", &mut out, t));
        assert!(!e.feed_at(b"~.", &mut out, t + Duration::from_millis(500)));
        assert!(!e.feed_at(b"\r~.", &mut out, t + Duration::from_millis(900)));
        // quiet for PASTE_IDLE: the paste is over, enter and ~. leave
        let later = t + Duration::from_millis(900) + PASTE_IDLE;
        assert!(!e.feed_at(b"~.", &mut out, later));
        assert!(e.feed_at(b"\r~.", &mut out, later));
    }

    #[test]
    fn markers() {
        assert_eq!(
            find_at_line_start(b"xBEGIN\nBEGIN\n", b"BEGIN\n", true),
            Some(7)
        );
        assert_eq!(find_at_line_start(b"BEGIN\n", b"BEGIN\n", true), Some(0));
        assert_eq!(find_at_line_start(b"noise BEGIN\n", b"BEGIN\n", true), None);
        // after a trim, the buffer's first byte may sit mid-line
        assert_eq!(find_at_line_start(b"BEGIN\n", b"BEGIN\n", false), None);
        assert_eq!(
            find_at_line_start(b"BEGIN\nBEGIN\n", b"BEGIN\n", false),
            Some(6)
        );
    }
}
