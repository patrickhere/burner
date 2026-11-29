//! `head N FILE [--frames TOKEN]`: guest init's live view of the job's
//! stdout, or with --frames its stderr (protocol 2): the first N bytes of
//! stdin and never more, onto stdout (the console) and FILE. stdout and
//! stderr share the console, so each line goes out in one write, which a
//! tty keeps whole: the other stream's can only come between lines. a line
//! still open after 50ms of quiet, or past 4K, goes out as it is. FILE gets
//! the bytes as they go out
//!
//! stderr's go out as BURNER-TOKEN-FD2:LINE\n frames, byte for byte (a NUL
//! too: only the newline ends a frame), and an open line as an FD2N: frame,
//! which says no newline follows, so a prompt or a progress bar shows as
//! it's written. the host puts the pieces back together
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
//! `--error FILE MSG` puts MSG in FILE at the first failure of either, and
//! `--partial FILE` makes FILE once the head has failed, both the moment
//! it happens: a shutdown that kills head mid-chunk leaves the failure
//! said, where an exit code after the whole stream would never come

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

/// a piece as its frame: FD2: for a whole line, FD2N: for an open one
fn frame_of(token: &str, piece: &[u8]) -> Vec<u8> {
    let (kind, body) = match piece.strip_suffix(b"\n") {
        Some(b) => ("FD2", b),
        None => ("FD2N", piece),
    };
    let mut f = format!("BURNER-{token}-{kind}:").into_bytes();
    f.extend_from_slice(body);
    f.push(b'\n');
    f
}

fn token_ok(t: &str) -> bool {
    !t.is_empty() && t.len() <= 64 && t.bytes().all(|b| b.is_ascii_alphanumeric())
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

/// one write per piece: a tty write keeps it whole
fn send(out: &mut impl Write, f: &[u8]) -> io::Result<()> {
    out.write_all(f)?;
    out.flush()
}

/// head's output: the console, until a write to it fails, and FILE
struct Head {
    frames: Option<String>,
    file: Option<File>,
    live: bool,
}

impl Head {
    /// one piece out: the console first, then FILE. false once either
    /// failed; the other goes on
    fn put(&mut self, out: &mut impl Write, piece: &[u8]) {
        if self.live {
            let w = match &self.frames {
                Some(t) => send(out, &frame_of(t, piece)),
                None => send(out, piece),
            };
            self.live = w.is_ok();
        }
        if let Some(f) = &mut self.file
            && f.write_all(piece).is_err()
        {
            self.file = None;
        }
    }

    fn ok(&self) -> bool {
        self.live && self.file.is_some()
    }
}

/// `--error` and `--partial`: where a failure is said, each once
#[derive(Default)]
pub struct Marks {
    pub error: Option<(std::path::PathBuf, String)>,
    pub partial: Option<std::path::PathBuf>,
}

impl Marks {
    /// a failure of the chunks or the total
    pub fn failed(&mut self) {
        if let Some((f, msg)) = self.error.take() {
            let _ = std::fs::write(f, format!("{msg}\n"));
        }
    }

    /// a failure of the head: the console or its file
    pub fn head_failed(&mut self) {
        self.failed();
        if let Some(f) = self.partial.take() {
            let _ = File::create(f);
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
            "usage: burner-guest head N FILE [--frames TOKEN] [--rest DIR SIZE KEEP TOTAL] [--error FILE MSG] [--partial FILE]"
        );
        ExitCode::from(2)
    };
    let [n, file, more @ ..] = args else {
        return usage();
    };
    let num = |a: &std::ffi::OsString| a.to_str().and_then(|n| n.parse::<u64>().ok());
    let (mut frames, mut rest_to, mut marks) = (None, None, Marks::default());
    let mut more = more;
    loop {
        match more {
            [] => break,
            [o, t, tail @ ..] if o == "--frames" && frames.is_none() => {
                let Some(t) = t.to_str().filter(|t| token_ok(t)) else {
                    return usage();
                };
                frames = Some(t.to_string());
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
            [o, f, tail @ ..] if o == "--partial" && marks.partial.is_none() => {
                marks.partial = Some(f.into());
                more = tail;
            }
            _ => return usage(),
        }
    }
    let Some(mut left) = num(n) else {
        return usage();
    };
    let mut h = Head {
        frames,
        file: File::create(file).ok(),
        live: true,
    };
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
    if !h.ok() {
        marks.head_failed();
    }
    while left > 0 {
        if !buf.is_empty() && !readable(QUIET_MS) {
            for p in pieces(&mut buf, true) {
                h.put(&mut *out, &p);
            }
        }
        if !h.ok() {
            marks.head_failed();
        }
        // never past N: what follows is the next reader's
        let want = chunk.len().min(usize::try_from(left).unwrap_or(usize::MAX));
        let got = match input.read(&mut chunk[..want]) {
            Ok(0) => break,
            Ok(got) => got,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => {
                h.live = false;
                break;
            }
        };
        left -= got as u64;
        read += got as u64;
        buf.extend_from_slice(&chunk[..got]);
        for p in pieces(&mut buf, false) {
            h.put(&mut *out, &p);
        }
    }
    for p in pieces(&mut buf, true) {
        h.put(&mut *out, &p);
    }
    if !h.ok() {
        marks.head_failed();
    }
    let rest_ok = rest_to.is_none_or(|r| rest(&mut *input, &r, read, &mut marks));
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
        assert_eq!(frames(&mut b, false), [b"BURNER-t-FD2:a\0b\n".to_vec()]);
        assert_eq!(b, b"c");
        assert_eq!(frames(&mut b, true), [b"BURNER-t-FD2N:c\n".to_vec()]);
        assert!(b.is_empty());
        let mut long = vec![b'x'; CHUNK + 10];
        long.push(b'\n');
        let f = frames(&mut long, false);
        assert_eq!(f.len(), 2);
        assert!(f[0].starts_with(b"BURNER-t-FD2N:") && f[0].len() == CHUNK + 15);
        assert_eq!(f[1], b"BURNER-t-FD2:xxxxxxxxxx\n");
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
        let mut h = Head {
            frames: Some("t0k".into()),
            file: File::create(&path).ok(),
            live: true,
        };
        let mut con = Vec::new();
        h.put(&mut con, b"err\n");
        h.put(&mut con, b"open");
        assert!(h.ok());
        assert_eq!(con, b"BURNER-t0k-FD2:err\nBURNER-t0k-FD2N:open\n");
        // the console goes: the file still gets everything, and it says so
        h.put(&mut Broken, b"more\n");
        h.put(&mut con, b"last\n");
        assert!(!h.ok());
        assert_eq!(
            con.len(),
            "BURNER-t0k-FD2:err\nBURNER-t0k-FD2N:open\n".len()
        );
        drop(h);
        assert_eq!(std::fs::read(&path).unwrap(), b"err\nopenmore\nlast\n");
        // stdout's: the bytes as they are on both
        let mut h = Head {
            frames: None,
            file: File::create(&path).ok(),
            live: true,
        };
        let mut con = Vec::new();
        h.put(&mut con, b"out\n");
        assert!(h.ok());
        drop(h);
        assert_eq!(con, b"out\n");
        assert_eq!(std::fs::read(&path).unwrap(), b"out\n");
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
            partial: Some(dir.join("partial")),
        };
        assert!(!rest(&mut input, &r, 10, &mut marks));
        assert_eq!(input.position(), 1000, "the rest is read to its end");
        assert_eq!(std::fs::read_to_string(&r.total).unwrap(), "10 0\n");
        // the chunks failing isn't the head failing
        assert_eq!(
            std::fs::read_to_string(dir.join("error")).unwrap(),
            "log capture failed\n"
        );
        assert!(!dir.join("partial").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
