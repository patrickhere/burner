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

pub fn head_main(args: &[std::ffi::OsString]) -> ExitCode {
    let usage = || {
        eprintln!("usage: burner-guest head N FILE [--frames TOKEN]");
        ExitCode::from(2)
    };
    let (n, file, frames) = match args {
        [n, f] => (n, f, None),
        [n, f, o, t] if o == "--frames" => (n, f, t.to_str().filter(|t| token_ok(t))),
        _ => return usage(),
    };
    let Some(mut left) = n.to_str().and_then(|n| n.parse::<u64>().ok()) else {
        return usage();
    };
    if args.len() == 4 && frames.is_none() {
        return usage();
    }
    let mut h = Head {
        frames: frames.map(str::to_string),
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
    while left > 0 {
        if !buf.is_empty() && !readable(QUIET_MS) {
            for p in pieces(&mut buf, true) {
                h.put(&mut *out, &p);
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
                break;
            }
        };
        left -= got as u64;
        buf.extend_from_slice(&chunk[..got]);
        for p in pieces(&mut buf, false) {
            h.put(&mut *out, &p);
        }
    }
    for p in pieces(&mut buf, true) {
        h.put(&mut *out, &p);
    }
    if h.ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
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
}
