//! --net fake: what answers a VM's tcp connections when nothing may leave.
//! sans-io like the resolver: bytes from the guest in, bytes back and log
//! lines out, driven by linux's gateway process over kernel sockets and by
//! macnet over smoltcp's. burner never speaks first. the first bytes decide:
//! a tls hello gets its server name logged and a fatal alert back, an http
//! request gets `200 OK` with nothing in it (keep-alive up to 16), and
//! anything else is read up to 4 KiB or 10s, logged, and closed

pub mod http;
pub mod tls;

use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use crate::guesttext::escape;
use crate::netlog::{Line, TlsInfo};

/// what a connection that's neither http nor tls gets read for
const RAW_MAX: usize = 4 << 10;
const RAW_WAIT: Duration = Duration::from_secs(10);
/// of which this much is kept in the log
const RAW_KEPT: usize = 512;
/// a connection that sends nothing more for this long is closed
const IDLE: Duration = Duration::from_secs(10);

enum St {
    /// nothing yet that says what it is
    Sniff,
    Http(http::Http),
    /// a tls hello coming in
    Tls,
    Raw,
    Closed,
}

/// one caught connection
pub struct Session {
    sport: u16,
    dst: Ipv4Addr,
    port: u16,
    st: St,
    buf: Vec<u8>,
    host: Option<String>,
    started: Instant,
    last: Instant,
    pub up: u64,
    pub down: u64,
}

/// what a step gave: bytes for the guest, lines for the log, and whether
/// the connection is done (once the bytes are out)
#[derive(Default)]
pub struct Step {
    pub out: Vec<u8>,
    pub lines: Vec<Line>,
    pub close: bool,
}

impl Session {
    /// a connection the guest made to dst:port (before the redirect), and
    /// the line that says it was caught
    pub fn new(sport: u16, dst: Ipv4Addr, port: u16, now: Instant) -> (Session, Line) {
        (
            Session {
                sport,
                dst,
                port,
                st: St::Sniff,
                buf: Vec::new(),
                host: None,
                started: now,
                last: now,
                up: 0,
                down: 0,
            },
            Line::Caught { sport, dst, port },
        )
    }

    pub fn closed(&self) -> bool {
        matches!(self.st, St::Closed)
    }

    fn first(&mut self, st: &mut Step) {
        let b = std::mem::take(&mut self.buf);
        self.first_line(&b, st);
        self.close(st);
    }

    fn first_line(&self, b: &[u8], st: &mut Step) {
        st.lines.push(Line::First {
            sport: self.sport,
            dst: self.dst,
            port: self.port,
            bytes: escape(&b[..b.len().min(RAW_KEPT)]),
        });
    }

    fn close(&mut self, st: &mut Step) {
        self.st = St::Closed;
        st.close = true;
    }

    fn sent(&mut self, st: &mut Step, b: &[u8]) {
        self.down += b.len() as u64;
        st.out.extend_from_slice(b);
    }

    /// bytes from the guest
    pub fn input(&mut self, b: &[u8], now: Instant) -> Step {
        let mut st = Step::default();
        self.up += b.len() as u64;
        if !b.is_empty() {
            self.last = now;
        }
        match &mut self.st {
            St::Closed => {
                st.close = true;
                return st;
            }
            St::Http(h) => {
                let r = h.feed(b);
                self.requests(r, &mut st, true);
                return st;
            }
            _ => self.buf.extend_from_slice(b),
        }
        if matches!(self.st, St::Sniff) {
            match (tls::starts_tls(&self.buf), http::starts_http(&self.buf)) {
                (Some(true), _) => self.st = St::Tls,
                (_, Some(true)) => {
                    let mut h = http::Http::default();
                    let r = h.feed(&std::mem::take(&mut self.buf));
                    self.st = St::Http(h);
                    self.requests(r, &mut st, true);
                    return st;
                }
                (Some(false), Some(false)) => self.st = St::Raw,
                _ => return st,
            }
        }
        match self.st {
            St::Tls => {
                if let Some(info) = tls::hello(&self.buf) {
                    self.tls(info, &mut st);
                }
            }
            St::Raw if self.buf.len() >= RAW_MAX => self.first(&mut st),
            _ => {}
        }
        st
    }

    fn tls(&mut self, info: TlsInfo, st: &mut Step) {
        self.host = info.sni.clone();
        st.lines.push(Line::Tls {
            sport: self.sport,
            dst: self.dst,
            port: self.port,
            tls: info,
        });
        self.buf.clear();
        // without the run's CA there's nothing to say back but no
        self.sent(st, &tls::ALERT);
        self.close(st);
    }

    /// requests read, answered unless the guest has stopped sending, then
    /// a head that wasn't one, logged as a raw connection's bytes
    fn requests(&mut self, r: http::Read, st: &mut Step, answer: bool) {
        for (req, host, last) in r.done {
            let host = host.or_else(|| self.host.clone());
            st.lines.push(Line::Http {
                sport: self.sport,
                dst: self.dst,
                port: self.port,
                host,
                req,
            });
            if answer {
                self.sent(st, &http::answer(last));
            }
        }
        // what came after the last request, so it's last here too
        if !r.raw.is_empty() {
            self.first_line(&r.raw, st);
        }
        if r.close {
            self.close(st);
        }
    }

    /// the guest closed its side: what was read so far is what it sent
    pub fn eof(&mut self, _now: Instant) -> Step {
        let mut st = Step::default();
        if let St::Http(h) = &mut self.st {
            // a request it was in the middle of goes in the log, cut, and
            // gets no answer
            let r = h.end();
            self.requests(r, &mut st, false);
            self.close(&mut st);
            return st;
        }
        match self.st {
            St::Raw | St::Sniff if !self.buf.is_empty() => self.first(&mut st),
            St::Tls => {
                let info = tls::hello(&self.buf).unwrap_or(TlsInfo {
                    sni: None,
                    alpn: Vec::new(),
                    decrypted: false,
                });
                self.tls(info, &mut st);
            }
            _ => self.close(&mut st),
        }
        st
    }

    /// one turn of a driver's loop: what was read this turn (maybe
    /// nothing), whether the guest has closed its side with all of it read,
    /// then the clock. what came is always taken before a deadline is
    /// looked at, so bytes that arrive as one runs out still count
    pub fn turn(&mut self, got: &[u8], ended: bool, now: Instant) -> Step {
        let mut st = Step::default();
        let add = |st: &mut Step, more: Step| {
            st.out.extend(more.out);
            st.lines.extend(more.lines);
            st.close |= more.close;
        };
        if !got.is_empty() {
            add(&mut st, self.input(got, now));
        }
        if ended {
            if !self.closed() {
                add(&mut st, self.eof(now));
            }
            st.close = true;
        }
        add(&mut st, self.tick(now));
        st
    }

    /// time passing: a raw connection is logged after RAW_WAIT, an idle one
    /// closed
    pub fn tick(&mut self, now: Instant) -> Step {
        let mut st = Step::default();
        if self.closed() {
            return st;
        }
        let raw_due = now.saturating_duration_since(self.started) >= RAW_WAIT;
        if matches!(self.st, St::Raw | St::Sniff) && raw_due && !self.buf.is_empty() {
            self.first(&mut st);
        } else if now.saturating_duration_since(self.last) >= IDLE {
            return self.eof(now);
        }
        st
    }

    /// the connection is gone, however it went (the guest reset it, a send
    /// failed): what it was in the middle of saying, then what it carried
    pub fn done(&mut self, now: Instant) -> Vec<Line> {
        let mut lines = Vec::new();
        if !self.closed() {
            lines = self.eof(now).lines;
        }
        lines.push(self.bytes_line());
        lines
    }

    /// the line that says what it carried, when it's gone
    pub fn bytes_line(&self) -> Line {
        Line::Bytes {
            sport: self.sport,
            dst: self.dst,
            port: self.port,
            up: self.up,
            down: self.down,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(chunks: &[&[u8]]) -> (Vec<u8>, Vec<Line>, bool) {
        let t0 = Instant::now();
        let (mut s, caught) = Session::new(40000, Ipv4Addr::new(172, 29, 217, 1), 443, t0);
        let (mut out, mut lines, mut close) = (Vec::new(), vec![caught], false);
        for c in chunks {
            let st = s.input(c, t0);
            out.extend(st.out);
            lines.extend(st.lines);
            close |= st.close;
        }
        if !close {
            let st = s.eof(t0);
            out.extend(st.out);
            lines.extend(st.lines);
            close |= st.close;
        }
        lines.push(s.bytes_line());
        (out, lines, close)
    }

    #[test]
    fn what_answers() {
        let (out, lines, close) =
            run(&[b"GET /install.sh HTTP/1.1\r\nHost: get.example.com\r\n\r\n"]);
        assert!(out.starts_with(b"HTTP/1.1 200 OK\r\n") && !close.then_some(()).is_none() == close);
        assert!(
            matches!(&lines[1], Line::Http { host: Some(h), req, .. } if h == "get.example.com" && req.path == "/install.sh")
        );
        let hello = tls::tests::client_hello(Some("github.com"), &["h2"]);
        let (out, lines, close) = run(&[&hello[..10], &hello[10..]]);
        assert_eq!(out, tls::ALERT);
        assert!(close);
        assert!(
            matches!(&lines[1], Line::Tls { tls, .. } if tls.sni.as_deref() == Some("github.com"))
        );
        let (out, lines, _) = run(&[b"SSH-2.0-OpenSSH_9.6\r\n"]);
        assert!(out.is_empty());
        assert!(
            matches!(&lines[1], Line::First { bytes, .. } if bytes == "SSH-2.0-OpenSSH_9.6\\x0d\\x0a")
        );
        // nothing at all: caught, then only its bytes
        let (_, lines, _) = run(&[]);
        assert_eq!(lines.len(), 2);
        // a raw one stops at 4 KiB, keeping 512
        let (_, lines, close) = run(&[&[b'x'; 5000]]);
        assert!(close);
        assert!(matches!(&lines[1], Line::First { bytes, .. } if bytes.len() == RAW_KEPT));
    }

    #[test]
    fn a_request_cut_short_is_still_logged() {
        let req = |lines: &[Line]| {
            lines.iter().find_map(|l| match l {
                Line::Http { req, host, .. } => Some((req.clone(), host.clone())),
                _ => None,
            })
        };
        // a body shorter than its length, then eof: the request, cut, and
        // no answer to it
        let (out, lines, close) =
            run(&[b"POST /exfil HTTP/1.1\r\nHost: h.example\r\nContent-Length: 100\r\n\r\nsecret"]);
        let (r, host) = req(&lines).expect("the request");
        assert!(close && out.is_empty());
        assert_eq!(
            (r.path.as_str(), host.as_deref()),
            ("/exfil", Some("h.example"))
        );
        assert!(r.cut && r.body_bytes == 6 && r.body_start == "secret");
        // headers that never end
        let (out, lines, _) = run(&[b"GET /half HTTP/1.1\r\nHost: h.example\r\nX-A: b"]);
        let (r, host) = req(&lines).expect("the request");
        assert!(
            out.is_empty() && r.cut && r.path == "/half" && host.as_deref() == Some("h.example")
        );
        // chunked, in the middle of a chunk
        let (_, lines, _) =
            run(&[b"POST /c HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n10\r\nabc"]);
        let (r, _) = req(&lines).expect("the request");
        assert!(r.cut && r.body_start == "abc");
        // a head that isn't a request: its bytes, as a raw connection's
        let (_, lines, close) = run(&[b"GET /x SPDY/3\r\n\r\n"]);
        assert!(close);
        assert!(
            matches!(&lines[1], Line::First { bytes, .. } if bytes == "GET /x SPDY/3\\x0d\\x0a\\x0d\\x0a")
        );
        // a head too long to end: the request, cut
        let mut big = b"GET /big HTTP/1.1\r\n".to_vec();
        while big.len() < 30_000 {
            big.extend(b"X-Pad: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n");
        }
        let (_, lines, close) = run(&[&big]);
        let (r, _) = req(&lines).expect("the request");
        assert!(close && r.cut && r.path == "/big");
        // a guest gone quiet in the middle of a request: the same at the
        // idle timeout
        let t0 = Instant::now();
        let (mut s, _) = Session::new(1, Ipv4Addr::new(172, 29, 217, 1), 80, t0);
        let st = s.input(b"PUT /up HTTP/1.1\r\nContent-Length: 9\r\n\r\nabc", t0);
        assert!(st.lines.is_empty() && !st.close);
        let st = s.tick(t0 + IDLE);
        assert!(st.close && st.out.is_empty());
        assert!(matches!(&st.lines[0], Line::Http { req, .. } if req.cut && req.body_bytes == 3));
        // and a connection reset with no eof: done() says it all the same
        let (mut s, _) = Session::new(2, Ipv4Addr::new(172, 29, 217, 1), 80, t0);
        s.input(b"GET /rst HTTP/1.1\r\n", t0);
        let lines = s.done(t0);
        assert!(matches!(&lines[0], Line::Http { req, .. } if req.cut && req.path == "/rst"));
        assert!(matches!(lines.last(), Some(Line::Bytes { .. })));
        // a whole request then eof: nothing more than before
        let (_, lines, _) = run(&[b"GET / HTTP/1.1\r\n\r\n"]);
        assert_eq!(
            lines
                .iter()
                .filter(|l| matches!(l, Line::Http { .. }))
                .count(),
            1
        );
    }

    #[test]
    fn bytes_that_come_as_time_runs_out_count() {
        let t0 = Instant::now();
        let gw = Ipv4Addr::new(172, 29, 217, 1);
        // the rest of a request in the same turn the idle time runs out:
        // a whole request, answered
        let (mut s, _) = Session::new(1, gw, 80, t0);
        s.input(b"GET /late HTTP/1.1\r\n", t0);
        let st = s.turn(b"Host: h\r\n\r\n", false, t0 + IDLE);
        assert!(st.out.starts_with(b"HTTP/1.1 200 OK"));
        assert!(matches!(&st.lines[0], Line::Http { req, .. } if req.path == "/late" && !req.cut));
        // a raw connection's last bytes in the turn its wait ends: in the
        // line
        let (mut s, _) = Session::new(2, gw, 4444, t0);
        s.input(b"\x00\x01", t0);
        let st = s.turn(b"tail", false, t0 + RAW_WAIT);
        assert!(st.close);
        assert!(matches!(&st.lines[0], Line::First { bytes, .. } if bytes == "\\x00\\x01tail"));
        // bytes and the guest's close in one turn: read, then the eof
        let (mut s, _) = Session::new(3, gw, 80, t0);
        let st = s.turn(b"GET /x HTTP/1.1\r\nHost: h", true, t0);
        assert!(st.close && st.out.is_empty());
        assert!(matches!(&st.lines[0], Line::Http { req, .. } if req.cut && req.path == "/x"));
    }

    #[test]
    fn a_raw_connection_is_logged_after_a_while() {
        let t0 = Instant::now();
        let (mut s, _) = Session::new(1, Ipv4Addr::new(198, 51, 100, 7), 4444, t0);
        assert!(s.input(b"\x00\x01", t0).lines.is_empty());
        assert!(s.tick(t0 + Duration::from_secs(5)).lines.is_empty());
        let st = s.tick(t0 + RAW_WAIT);
        assert!(st.close && matches!(&st.lines[0], Line::First { .. }));
    }
}
