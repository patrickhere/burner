//! `head N FILE [--frames TOKEN]`: guest init's live view of the job's
//! stdout, or with --frames its stderr (protocol 3): the first N bytes of
//! stdin and never more, onto stdout (the console) and FILE. stdout and
//! stderr share the console, so each line goes out in one write, which a
//! tty keeps whole: the other stream's can only come between lines. a line
//! still open after 50ms of quiet, or past 4K, goes out as it is. FILE gets
//! the bytes as they go out
//!
//! stderr's go out as BURNER-TOKEN-FD2:LEN:LINE\n frames, LINE byte for
//! byte without its newline (a NUL too, never a newline: only the one at
//! the end of a line ends a piece) and LEN its length, and an open line as
//! an FD2N: frame, which says no newline follows, so a prompt or a progress
//! bar shows as it's written. the host puts the pieces back together. LEN
//! is how the host tells a frame cut short on the console: a newline before
//! LEN bytes, or anything but one after them, and it drops the frame
//!
//! `--sync FILE TOKEN`: both heads write the console under an flock on
//! FILE, and FILE isn't empty while a frame may be cut short there: it's
//! set before each frame and cleared once all of it went out. a console
//! write that takes part of a frame and fails, or a head killed in the
//! middle of one, leaves it set, and the next writer (the other head, or
//! guest init before its end marker) puts BURNER-TOKEN-SYNC\n out first.
//! the host drops the cut frame, and a marker start cut short right before
//! a SYNC, so neither stream gets a byte of it. a cut frame's bytes were
//! never the stream's as far as the host goes: stderr's count has whole
//! frames only, stdout's every byte the console took
//!
//! with `--rest DIR SIZE KEEP TOTAL` it goes on after the N bytes: the
//! rest of stdin into DIR/0, DIR/1, ... of SIZE bytes each, only the
//! newest KEEP kept, then "BYTES CHUNKS" in TOTAL, all it read and how many
//! chunks there were. guest init's capture runs it so nothing of its own
//! is exec'd while the job runs: in unit mode the job shares init's pid
//! namespace, and any exec there is counted as the job's. a chunk that
//! can't be written ends the chunks and the rest is read and dropped, so
//! the job never gets SIGPIPE. exit 1 when the head failed, 3 when only
//! the rest did
//!
//! `--error FILE MSG` puts MSG in FILE at the first failure of either, the
//! moment it happens: a shutdown that kills head mid-chunk leaves the
//! failure said, where an exit code after the whole stream would never come
//!
//! `--state FILE` is the live view's state, the one place guest init and
//! burner learn it from, replaced whole (written aside, then renamed) at
//! each change, so a kill at any point leaves one of these:
//! - `open`: written before the first read. the head file has no byte the
//!   console didn't get, so nothing of it is left to show
//! - `complete`: the head (N bytes, or all of a shorter stream) is out on
//!   the console and in the head file
//! - `failed B`: a console write failed with the stream's first B bytes
//!   out (stderr's in whole frames). said before anything else is done,
//!   the head file goes on
//! - `lost`: the head file couldn't be written, so what comes after it
//!   can't be put in its place
//!
//! ` end` follows once the stream is all read and the total written: a
//! state without it is a head killed before the end of its input

use std::fs::File;
use std::io::{self, Read, Write};
use std::process::ExitCode;

/// a piece's length at most, and how long an open line waits for more
const CHUNK: usize = 4096;
const QUIET_MS: i32 = 50;

/// what of `buf` can go out now: every whole line with its newline, and
/// an open one once it's CHUNK long, or when `flush`. what's left over
/// stays in `buf`
pub fn pieces(buf: &mut Vec<u8>, flush: bool) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let nl = buf.iter().position(|&b| b == b'\n');
        match nl {
            Some(i) if i < CHUNK => out.push(buf.drain(..=i).collect()),
            _ if buf.len() >= CHUNK || (flush && !buf.is_empty()) => {
                let n = buf.len().min(CHUNK);
                out.push(buf.drain(..n).collect());
            }
            _ => return out,
        }
    }
}

/// a piece as its frame: FD2: for a whole line, FD2N: for an open one,
/// with the line's length
fn frame_of(token: &str, piece: &[u8]) -> Vec<u8> {
    let (kind, body) = match piece.strip_suffix(b"\n") {
        Some(b) => ("FD2", b),
        None => ("FD2N", piece),
    };
    let mut f = format!("BURNER-{token}-{kind}:{}:", body.len()).into_bytes();
    f.extend_from_slice(body);
    f.push(b'\n');
    f
}

fn token_ok(t: &str) -> bool {
    !t.is_empty() && t.len() <= 64 && t.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// a key given as `-` is BURNER_KEY's: a process's argv is in reach of
/// every user in its pid namespace (/proc/PID/cmdline), its environment
/// only of its own uid and root
fn key_arg(t: &std::ffi::OsStr) -> Option<String> {
    let t = if t == "-" {
        std::env::var("BURNER_KEY").ok()?
    } else {
        t.to_str()?.to_string()
    };
    token_ok(&t).then_some(t)
}

#[cfg(unix)]
fn readable(ms: i32) -> bool {
    let mut p = libc::pollfd {
        fd: 0,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one pollfd on stdin
    unsafe { libc::poll(&mut p, 1, ms) > 0 }
}

/// a piece out, in one write as far as the console takes it (a tty write
/// keeps it whole), and what of it went out. `room` is the test builds'
/// console that takes so many bytes and then fails
fn send(out: &mut impl Write, f: &[u8], room: &mut Option<u64>) -> usize {
    let mut done = 0;
    while done < f.len() {
        let mut end = f.len();
        if let Some(r) = room {
            end = done + (f.len() - done).min(usize::try_from(*r).unwrap_or(usize::MAX));
            if end == done {
                return done;
            }
        }
        match out.write(&f[done..end]) {
            Ok(0) => return done,
            Ok(n) => {
                done += n;
                if let Some(r) = room {
                    *r -= n as u64;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return done,
        }
    }
    if out.flush().is_err() {
        return 0;
    }
    done
}

/// `--sync`: the flock both heads write the console under, and whether a
/// frame on it may be cut short
pub struct Sync {
    file: File,
    mark: Vec<u8>,
}

impl Sync {
    pub fn open(path: &std::path::Path, token: &str) -> Option<Sync> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
            .ok()?;
        Some(Sync {
            file,
            mark: format!("BURNER-{token}-SYNC\n").into_bytes(),
        })
    }

    fn lock(&self, how: i32) {
        // SAFETY: flock on an fd we own
        unsafe { libc::flock(std::os::fd::AsRawFd::as_raw_fd(&self.file), how) };
    }

    fn owed(&self) -> bool {
        self.file.metadata().map_or(true, |m| m.len() > 0)
    }

    fn set(&self, cut: bool) {
        let _ = self.file.set_len(u64::from(cut));
    }
}

/// test builds only: head SIGKILLs itself at `point` when
/// BURNER_HEAD_KILL_AT names it, for the tests of what each kill leaves
fn kill_point(point: &str) {
    #[cfg(debug_assertions)]
    if std::env::var_os("BURNER_HEAD_KILL_AT").is_some_and(|p| p == point) {
        // SAFETY: a signal to itself
        unsafe { libc::kill(libc::getpid(), libc::SIGKILL) };
    }
    #[cfg(not(debug_assertions))]
    let _ = point;
}

/// head's output: the console, until a write to it fails, and FILE
struct Head {
    frames: Option<String>,
    file: Option<File>,
    live: bool,
    /// the stream's bytes the console got: every byte for stdout, whole
    /// frames for stderr, since the host drops a cut one
    shown: u64,
    sync: Option<Sync>,
    room: Option<u64>,
}

impl Head {
    fn new(frames: Option<String>, file: Option<File>, sync: Option<Sync>) -> Head {
        Head {
            frames,
            file,
            live: true,
            shown: 0,
            sync,
            room: None,
        }
    }

    /// one piece out: the console first, then FILE, so FILE never has a
    /// byte the console didn't get while the view is open. a failure of
    /// either is in `marks` before the next step; the other goes on
    fn put(&mut self, out: &mut impl Write, piece: &[u8], marks: &mut Marks) {
        if self.live {
            if let Some(s) = &self.sync {
                s.lock(libc::LOCK_EX);
            }
            let whole = self.show(out, piece);
            if let Some(s) = &self.sync {
                s.lock(libc::LOCK_UN);
            }
            if !whole {
                self.live = false;
                kill_point("console-failed");
                marks.set(View::Failed(self.shown));
                marks.failed();
            }
        }
        if let Some(f) = &mut self.file
            && f.write_all(piece).is_err()
        {
            self.file = None;
            marks.set(View::Lost);
            marks.failed();
        }
    }

    /// the piece on the console, under the sync lock when there is one:
    /// what a cut frame left owed first, then a frame marked cut until all
    /// of it is out. false when the console didn't take all of it
    fn show(&mut self, out: &mut impl Write, piece: &[u8]) -> bool {
        if let Some(s) = &self.sync
            && s.owed()
        {
            if send(out, &s.mark, &mut self.room) < s.mark.len() {
                return false;
            }
            s.set(false);
        }
        let Some(t) = &self.frames else {
            let n = send(out, piece, &mut self.room);
            self.shown += n as u64;
            return n == piece.len();
        };
        let f = frame_of(t, piece);
        if let Some(s) = &self.sync {
            s.set(true);
        }
        if send(out, &f, &mut self.room) < f.len() {
            return false;
        }
        if let Some(s) = &self.sync {
            s.set(false);
        }
        self.shown += piece.len() as u64;
        true
    }

    fn ok(&self) -> bool {
        self.live && self.file.is_some()
    }
}

/// the live view's state, as `--state` says
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum View {
    Open,
    Complete,
    Failed(u64),
    Lost,
}

/// `--error` and `--state`: where a failure is said, and the live view's
/// state
pub struct Marks {
    pub error: Option<(std::path::PathBuf, String)>,
    pub state: Option<std::path::PathBuf>,
    pub view: View,
}

impl Default for Marks {
    fn default() -> Self {
        Marks {
            error: None,
            state: None,
            view: View::Open,
        }
    }
}

impl Marks {
    /// a failure, said once
    pub fn failed(&mut self) {
        if let Some((f, msg)) = self.error.take() {
            let _ = std::fs::write(f, format!("{msg}\n"));
        }
    }

    /// the view moves on: open to complete, anything to failed once, and
    /// anything to lost, which stays
    pub fn set(&mut self, v: View) {
        let next = match (self.view, v) {
            (View::Lost, _) => return,
            (_, View::Lost) => v,
            (View::Failed(_), _) => return,
            (_, View::Failed(_)) => v,
            (View::Open, View::Complete) => v,
            _ => return,
        };
        self.view = next;
        self.write(false);
    }

    /// the state file, whole: written aside and renamed over, so a kill
    /// leaves the old state or the new one. one that can't be written is
    /// a failure
    pub fn write(&mut self, end: bool) {
        let Some(path) = &self.state else { return };
        let mut line = match self.view {
            View::Open => "open".to_string(),
            View::Complete => "complete".to_string(),
            View::Failed(b) => format!("failed {b}"),
            View::Lost => "lost".to_string(),
        };
        if end {
            line.push_str(" end");
        }
        line.push('\n');
        let mut tmp = path.clone().into_os_string();
        tmp.push(".new");
        let tmp = std::path::PathBuf::from(tmp);
        if std::fs::write(&tmp, line)
            .and_then(|()| std::fs::rename(&tmp, path))
            .is_err()
        {
            self.failed();
        }
    }
}

/// `--rest`'s chunks
pub struct Rest {
    pub dir: std::path::PathBuf,
    pub size: u64,
    pub keep: u64,
    pub total: std::path::PathBuf,
}

/// the rest of `input` in chunks of `r.size` after the head's `read`
/// bytes, as [`Rest`] says, and the total in `r.total`. false when a chunk
/// or the total couldn't be written, said in `marks` before the input is
/// read to its end
pub fn rest(input: &mut impl Read, r: &Rest, read: u64, marks: &mut Marks) -> bool {
    let mut buf = vec![0u8; 64 << 10];
    let (mut total, mut n, mut ok) = (read, 0u64, true);
    'chunks: loop {
        let mut file: Option<File> = None;
        let mut got = 0u64;
        while got < r.size {
            let want = buf
                .len()
                .min(usize::try_from(r.size - got).unwrap_or(usize::MAX));
            let k = match input.read(&mut buf[..want]) {
                Ok(0) => break,
                Ok(k) => k,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    ok = false;
                    marks.failed();
                    break 'chunks;
                }
            };
            if file.is_none() {
                file = File::create(r.dir.join(n.to_string())).ok();
            }
            if !file
                .as_mut()
                .is_some_and(|f| f.write_all(&buf[..k]).is_ok())
            {
                ok = false;
                marks.failed();
                drain(input, &mut buf);
                break 'chunks;
            }
            if n == 0 && got == 0 {
                kill_point("mid-chunk");
            }
            got += k as u64;
        }
        if got == 0 {
            break;
        }
        if n >= r.keep {
            let _ = std::fs::remove_file(r.dir.join((n - r.keep).to_string()));
        }
        total += got;
        n += 1;
        if n == 1 {
            kill_point("chunk-done");
        }
        if got < r.size {
            break;
        }
    }
    let wrote = std::fs::write(&r.total, format!("{total} {n}\n")).is_ok();
    if !wrote {
        marks.failed();
    }
    wrote && ok
}

fn drain(input: &mut impl Read, buf: &mut [u8]) {
    loop {
        match input.read(buf) {
            Ok(0) => return,
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return,
        }
    }
}

pub fn head_main(args: &[std::ffi::OsString]) -> ExitCode {
    let usage = || {
        eprintln!(
            "usage: burner-guest head N FILE [--frames KEY] [--rest DIR SIZE KEEP TOTAL] [--error FILE MSG] [--state FILE] [--sync FILE KEY] (KEY - is $BURNER_KEY)"
        );
        ExitCode::from(2)
    };
    let [n, file, more @ ..] = args else {
        return usage();
    };
    let num = |a: &std::ffi::OsString| a.to_str().and_then(|n| n.parse::<u64>().ok());
    let (mut frames, mut rest_to, mut marks) = (None, None, Marks::default());
    let mut sync_to: Option<(std::path::PathBuf, String)> = None;
    let mut more = more;
    loop {
        match more {
            [] => break,
            [o, t, tail @ ..] if o == "--frames" && frames.is_none() => {
                let Some(t) = key_arg(t) else {
                    return usage();
                };
                frames = Some(t);
                more = tail;
            }
            [o, d, size, keep, total, tail @ ..] if o == "--rest" && rest_to.is_none() => {
                let (Some(size), Some(keep)) = (num(size).filter(|&s| s > 0), num(keep)) else {
                    return usage();
                };
                rest_to = Some(Rest {
                    dir: d.into(),
                    size,
                    keep,
                    total: total.into(),
                });
                more = tail;
            }
            [o, f, msg, tail @ ..] if o == "--error" && marks.error.is_none() => {
                let Some(msg) = msg.to_str() else {
                    return usage();
                };
                marks.error = Some((f.into(), msg.to_string()));
                more = tail;
            }
            [o, f, tail @ ..] if o == "--state" && marks.state.is_none() => {
                marks.state = Some(f.into());
                more = tail;
            }
            [o, f, t, tail @ ..] if o == "--sync" && sync_to.is_none() => {
                let Some(t) = key_arg(t) else {
                    return usage();
                };
                sync_to = Some((std::path::PathBuf::from(f), t));
                more = tail;
            }
            _ => return usage(),
        }
    }
    let Some(mut left) = num(n) else {
        return usage();
    };
    kill_point("start");
    marks.write(false);
    let sync = sync_to.and_then(|(f, t)| Sync::open(&f, &t));
    let mut h = Head::new(frames, File::create(file).ok(), sync);
    // test builds only: a console that takes so many bytes, then fails
    #[cfg(debug_assertions)]
    {
        h.room = std::env::var("BURNER_HEAD_CONSOLE_TAKES")
            .ok()
            .and_then(|n| n.parse().ok());
    }
    if h.file.is_none() {
        marks.set(View::Lost);
        marks.failed();
    }
    // fd 1 itself, not std's line buffer: one write(2) per piece
    // SAFETY: fd 1 is open for the life of the process, and ManuallyDrop
    // keeps it from being closed here
    let mut out =
        std::mem::ManuallyDrop::new(unsafe { <File as std::os::fd::FromRawFd>::from_raw_fd(1) });
    // and fd 0 itself: std's stdin reads ahead into its own buffer, and
    // what it took past N would go when this exits, not to the next reader
    // SAFETY: as fd 1
    let mut input =
        std::mem::ManuallyDrop::new(unsafe { <File as std::os::fd::FromRawFd>::from_raw_fd(0) });
    let (mut buf, mut chunk) = (Vec::new(), vec![0u8; CHUNK]);
    let mut read = 0u64;
    while left > 0 {
        if !buf.is_empty() && !readable(QUIET_MS) {
            for p in pieces(&mut buf, true) {
                h.put(&mut *out, &p, &mut marks);
            }
        }
        // never past N: what follows is the next reader's
        let want = chunk.len().min(usize::try_from(left).unwrap_or(usize::MAX));
        let got = match input.read(&mut chunk[..want]) {
            Ok(0) => break,
            Ok(got) => got,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => {
                h.live = false;
                marks.set(View::Failed(h.shown));
                marks.failed();
                break;
            }
        };
        left -= got as u64;
        read += got as u64;
        buf.extend_from_slice(&chunk[..got]);
        for p in pieces(&mut buf, false) {
            h.put(&mut *out, &p, &mut marks);
        }
    }
    for p in pieces(&mut buf, true) {
        h.put(&mut *out, &p, &mut marks);
    }
    kill_point("head-out");
    marks.set(View::Complete);
    let rest_ok = rest_to.is_none_or(|r| rest(&mut *input, &r, read, &mut marks));
    kill_point("total");
    marks.write(true);
    match (h.ok(), rest_ok) {
        (true, true) => ExitCode::SUCCESS,
        (false, _) => ExitCode::from(1),
        (true, false) => ExitCode::from(3),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framing() {
        let frames = |b: &mut Vec<u8>, flush| {
            pieces(b, flush)
                .iter()
                .map(|p| frame_of("t", p))
                .collect::<Vec<_>>()
        };
        let mut b = b"a\0b\nc".to_vec();
        assert_eq!(frames(&mut b, false), [b"BURNER-t-FD2:3:a\0b\n".to_vec()]);
        assert_eq!(b, b"c");
        assert_eq!(frames(&mut b, true), [b"BURNER-t-FD2N:1:c\n".to_vec()]);
        assert!(b.is_empty());
        let mut long = vec![b'x'; CHUNK + 10];
        long.push(b'\n');
        let f = frames(&mut long, false);
        assert_eq!(f.len(), 2);
        assert!(f[0].starts_with(b"BURNER-t-FD2N:4096:") && f[0].len() == CHUNK + 20);
        assert_eq!(f[1], b"BURNER-t-FD2:10:xxxxxxxxxx\n");
        assert_eq!(
            frames(&mut b"\n".to_vec(), false),
            [b"BURNER-t-FD2:0:\n".to_vec()]
        );
        assert!(!token_ok("a b") && token_ok("ab12"));
    }

    #[test]
    fn whole_lines_go_out_whole() {
        // what the job wrote in two reads, a line cut between them: the cut
        // line waits for its end, so nothing can land inside it
        let mut b = b"one\ntw".to_vec();
        assert_eq!(pieces(&mut b, false), [b"one\n".to_vec()]);
        b.extend_from_slice(b"o\nthree\nfo");
        assert_eq!(
            pieces(&mut b, false),
            [b"two\n".to_vec(), b"three\n".to_vec()]
        );
        assert_eq!(b, b"fo");
        // quiet, or the end: an open line goes as it is
        assert_eq!(pieces(&mut b, true), [b"fo".to_vec()]);
        assert!(pieces(&mut b, true).is_empty());
        // an open line past CHUNK goes in CHUNK pieces
        let mut long = vec![b'x'; CHUNK * 2 + 1];
        let p = pieces(&mut long, false);
        assert_eq!(p.len(), 2);
        assert!(p.iter().all(|p| p.len() == CHUNK));
        assert_eq!(long, b"x");
    }

    #[test]
    fn head_writes_the_file_as_the_console_gets_it() {
        struct Broken;
        impl Write for Broken {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let dir = std::env::temp_dir().join(format!("burner-head-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("head");
        // stderr's: frames on the console, the bytes in the file
        let mut h = Head::new(Some("t0k".into()), File::create(&path).ok(), None);
        let mut con = Vec::new();
        let mut m = Marks {
            state: Some(dir.join("state")),
            ..Default::default()
        };
        h.put(&mut con, b"err\n", &mut m);
        h.put(&mut con, b"open", &mut m);
        assert!(h.ok());
        assert_eq!(con, b"BURNER-t0k-FD2:3:err\nBURNER-t0k-FD2N:4:open\n");
        // the console goes: the file still gets everything, and the state
        // says where the console stopped, in the stream's bytes
        h.put(&mut Broken, b"more\n", &mut m);
        h.put(&mut con, b"last\n", &mut m);
        assert!(!h.ok());
        assert_eq!(m.view, View::Failed(8));
        assert_eq!(
            std::fs::read_to_string(dir.join("state")).unwrap(),
            "failed 8\n"
        );
        // it stays failed, and lost only takes over
        m.set(View::Complete);
        m.set(View::Failed(20));
        assert_eq!(m.view, View::Failed(8));
        m.write(true);
        assert_eq!(
            std::fs::read_to_string(dir.join("state")).unwrap(),
            "failed 8 end\n"
        );
        m.set(View::Lost);
        m.set(View::Failed(1));
        assert_eq!(
            std::fs::read_to_string(dir.join("state")).unwrap(),
            "lost\n"
        );
        assert_eq!(
            con.len(),
            "BURNER-t0k-FD2:3:err\nBURNER-t0k-FD2N:4:open\n".len()
        );
        drop(h);
        assert_eq!(std::fs::read(&path).unwrap(), b"err\nopenmore\nlast\n");
        // stdout's: the bytes as they are on both
        let mut h = Head::new(None, File::create(&path).ok(), None);
        let mut con = Vec::new();
        h.put(&mut con, b"out\n", &mut Marks::default());
        assert!(h.ok());
        drop(h);
        assert_eq!(con, b"out\n");
        assert_eq!(std::fs::read(&path).unwrap(), b"out\n");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// a console that takes `room` bytes and then fails, a write that
    /// takes part of what it got included
    struct Takes {
        got: Vec<u8>,
        room: usize,
    }
    impl Write for Takes {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            if self.room == 0 {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            let n = b.len().min(self.room).min(7);
            self.got.extend_from_slice(&b[..n]);
            self.room -= n;
            Ok(n)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_console_that_takes_part_and_fails_is_counted_as_it_went() {
        let dir = std::env::temp_dir().join(format!("burner-takes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let lines = b"one\ntwo two\nthree\n";
        // stdout: every byte the console took is shown, and the state
        // says where it stopped
        for room in [0, 2, 4, 9, 17, 100] {
            let mut con = Takes {
                got: Vec::new(),
                room,
            };
            let mut m = Marks {
                state: Some(dir.join("out")),
                ..Default::default()
            };
            let mut h = Head::new(None, None, None);
            for l in lines.split_inclusive(|&b| b == b'\n') {
                h.put(&mut con, l, &mut m);
            }
            let took = room.min(lines.len());
            assert_eq!((h.shown, con.got.len()), (took as u64, took), "room {room}");
            let want = if took < lines.len() {
                View::Failed(took as u64)
            } else {
                View::Open
            };
            assert_eq!(m.view, want, "room {room}");
        }
        // stderr: whole frames only, the cut one marked owed in the sync
        // file, and the other head puts SYNC out before its next piece
        let sync = dir.join("sync");
        for room in [0, 5, 20, 21, 22, 30, 1000] {
            let _ = std::fs::remove_file(&sync);
            let mut con = Takes {
                got: Vec::new(),
                room,
            };
            let mut m = Marks::default();
            let mut e = Head::new(Some("t0k".into()), None, Sync::open(&sync, "t0k"));
            for l in lines.split_inclusive(|&b| b == b'\n') {
                e.put(&mut con, l, &mut m);
            }
            let framed: Vec<Vec<u8>> = lines
                .split_inclusive(|&b| b == b'\n')
                .map(|l| frame_of("t0k", l))
                .collect();
            let mut whole = (0usize, 0u64);
            for (f, l) in framed.iter().zip(lines.split_inclusive(|&b| b == b'\n')) {
                if whole.0 + f.len() > con.got.len() {
                    break;
                }
                whole = (whole.0 + f.len(), whole.1 + l.len() as u64);
            }
            assert_eq!(e.shown, whole.1, "room {room}");
            let cut = con.got.len() < framed.concat().len();
            assert_eq!(
                std::fs::metadata(&sync).unwrap().len() > 0,
                cut,
                "room {room}"
            );
            let mut out = Vec::new();
            let mut o = Head::new(None, None, Sync::open(&sync, "t0k"));
            o.put(&mut out, b"next\n", &mut Marks::default());
            let want: &[u8] = if cut {
                b"BURNER-t0k-SYNC\nnext\n"
            } else {
                b"next\n"
            };
            assert_eq!(out, want, "room {room}");
            assert_eq!(std::fs::metadata(&sync).unwrap().len(), 0);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_chunk_that_cant_be_written_still_drains() {
        let dir = std::env::temp_dir().join(format!("burner-rest-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let r = Rest {
            dir: dir.join("none"),
            size: 100,
            keep: 2,
            total: dir.join("total"),
        };
        let mut input = io::Cursor::new(vec![b'x'; 1000]);
        let mut marks = Marks {
            error: Some((dir.join("error"), "log capture failed".into())),
            state: Some(dir.join("state")),
            view: View::Complete,
        };
        assert!(!rest(&mut input, &r, 10, &mut marks));
        assert_eq!(input.position(), 1000, "the rest is read to its end");
        assert_eq!(std::fs::read_to_string(&r.total).unwrap(), "10 0\n");
        // the chunks failing isn't the head failing
        assert_eq!(
            std::fs::read_to_string(dir.join("error")).unwrap(),
            "log capture failed\n"
        );
        assert!(!dir.join("state").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
