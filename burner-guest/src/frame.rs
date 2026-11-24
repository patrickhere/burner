//! `frame TOKEN`: stderr's live view (protocol 2). stdin's bytes go out on
//! stdout as BURNER-TOKEN-FD2:LINE\n frames, one write each, byte for byte
//! (a NUL too: only the newline ends a frame). a line still open after 50ms
//! of quiet, or past 4K, goes out as an FD2N: frame, which says no newline
//! follows, so a prompt or a progress bar shows as it's written. the host
//! puts the pieces back together

use std::io::{self, Read, Write};
use std::process::ExitCode;

/// a frame's body at most, and how long an open line waits for more
const CHUNK: usize = 4096;
const QUIET_MS: i32 = 50;

/// the frames for `buf`: every whole line, and the rest when `flush`.
/// what's left over stays in `buf`
pub fn frames(token: &str, buf: &mut Vec<u8>, flush: bool) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let nl = buf.iter().position(|&b| b == b'\n');
        match nl {
            Some(i) if i < CHUNK => {
                let mut f = format!("BURNER-{token}-FD2:").into_bytes();
                f.extend_from_slice(&buf[..i]);
                f.push(b'\n');
                out.push(f);
                buf.drain(..=i);
            }
            _ if buf.len() >= CHUNK || (flush && !buf.is_empty()) => {
                let n = buf.len().min(CHUNK);
                let mut f = format!("BURNER-{token}-FD2N:").into_bytes();
                f.extend_from_slice(&buf[..n]);
                f.push(b'\n');
                out.push(f);
                buf.drain(..n);
            }
            _ => return out,
        }
    }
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

/// one write per frame: a tty write keeps it whole
fn send(out: &mut impl Write, f: &[u8]) -> io::Result<()> {
    out.write_all(f)?;
    out.flush()
}

/// the live view lost bytes: guest init's capture fails, and burner prints
/// all of err.txt instead of trusting the first 64K went out
fn failed() -> ExitCode {
    let _ = io::copy(&mut io::stdin().lock(), &mut io::sink());
    ExitCode::from(1)
}

pub fn main(args: &[std::ffi::OsString]) -> ExitCode {
    let Some(token) = args
        .first()
        .and_then(|t| t.to_str())
        .filter(|t| token_ok(t))
    else {
        eprintln!("usage: burner-guest frame TOKEN");
        return ExitCode::from(2);
    };
    let (mut input, mut out) = (io::stdin().lock(), io::stdout().lock());
    let (mut buf, mut chunk) = (Vec::new(), vec![0u8; CHUNK]);
    loop {
        // an open line waits a moment for the rest, then goes out as it is
        if !buf.is_empty() && !readable(QUIET_MS) {
            for f in frames(token, &mut buf, true) {
                if send(&mut out, &f).is_err() {
                    return failed();
                }
            }
        }
        let n = match input.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return failed(),
        };
        buf.extend_from_slice(&chunk[..n]);
        for f in frames(token, &mut buf, false) {
            if send(&mut out, &f).is_err() {
                return failed();
            }
        }
    }
    for f in frames(token, &mut buf, true) {
        if send(&mut out, &f).is_err() {
            return failed();
        }
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framing() {
        let mut b = b"a\0b\nc".to_vec();
        assert_eq!(
            frames("t", &mut b, false),
            [b"BURNER-t-FD2:a\0b\n".to_vec()]
        );
        assert_eq!(b, b"c");
        assert_eq!(frames("t", &mut b, true), [b"BURNER-t-FD2N:c\n".to_vec()]);
        assert!(b.is_empty());
        let mut long = vec![b'x'; CHUNK + 10];
        long.push(b'\n');
        let f = frames("t", &mut long, false);
        assert_eq!(f.len(), 2);
        assert!(f[0].starts_with(b"BURNER-t-FD2N:") && f[0].len() == CHUNK + 15);
        assert_eq!(f[1], b"BURNER-t-FD2:xxxxxxxxxx\n");
        assert!(!token_ok("a b") && token_ok("ab12"));
    }
}
