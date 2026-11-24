//! --net fake: what answers a VM's tcp connections when nothing may leave.
//! sans-io like the resolver: bytes from the guest in, bytes back and log
//! lines out, driven by linux's gateway process over kernel sockets and by
//! macnet over smoltcp's. burner never speaks first. the first bytes decide:
//! a tls hello gets its server name logged, then with the run's CA a leaf
//! for that name and the same http answers inside, without it (fake=sni) a
//! fatal alert. an http request gets `200 OK` with nothing in it (keep-alive
//! up to 16), and anything else is read up to 4 KiB or 10s, logged, and
//! closed

pub mod ca;
pub mod http;
pub mod tls;

use std::io::{Read as _, Write as _};
use std::net::Ipv4Addr;
use std::sync::Arc;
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
    Http(Box<http::Http>),
    /// a tls hello coming in
    Tls,
    /// tls ended with the run's CA
    Dec(Box<Dec>),
    Raw,
    Closed,
}

/// a tls connection ended with a leaf from the run's CA: rustls on the
/// guest's side, burner's http reader on what it decrypts
struct Dec {
    conn: rustls::ServerConnection,
    http: http::Http,
    info: TlsInfo,
    /// its tls line is in the log
    said: bool,
}

impl Dec {
    /// what rustls has for the guest
    fn out(&mut self) -> Vec<u8> {
        let mut v = Vec::new();
        while self.conn.wants_write() {
            if self.conn.write_tls(&mut v).is_err() {
                break;
            }
        }
        v
    }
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
    ca: Option<Arc<ca::Ca>>,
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
        Session::with_ca(sport, dst, port, now, None)
    }

    /// the same, its tls ended with the run's CA when there is one
    pub fn with_ca(
        sport: u16,
        dst: Ipv4Addr,
        port: u16,
        now: Instant,
        ca: Option<Arc<ca::Ca>>,
    ) -> (Session, Line) {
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
                ca,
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
        if matches!(self.st, St::Dec(_)) {
            self.dec(b, false, &mut st);
            return st;
        }
        match &mut self.st {
            St::Closed => {
                st.close = true;
                return st;
            }
            St::Http(h) => {
                let r = h.feed(b);
                self.answer(r, &mut st);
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
                    self.st = St::Http(Box::new(h));
                    self.answer(r, &mut st);
                    return st;
                }
                (Some(false), Some(false)) => self.st = St::Raw,
                _ => return st,
            }
        }
        match self.st {
            St::Tls => {
                if let Some(info) = tls::hello(&self.buf) {
                    let conn = self.ca.as_ref().and_then(|ca| ca.server(self.dst));
                    match conn {
                        Some(conn) => {
                            self.st = St::Dec(Box::new(Dec {
                                conn,
                                http: http::Http::default(),
                                info,
                                said: false,
                            }));
                            let b = std::mem::take(&mut self.buf);
                            self.dec(&b, false, &mut st);
                        }
                        None => self.tls(info, &mut st),
                    }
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

    /// the lines for requests read, then a head that wasn't one as a raw
    /// connection's bytes; what answers them, and whether to close after
    fn requests(&self, r: http::Read, st: &mut Step) -> (Vec<u8>, bool) {
        let mut answers = Vec::new();
        for (req, host, last) in r.done {
            let host = host.or_else(|| self.host.clone());
            st.lines.push(Line::Http {
                sport: self.sport,
                dst: self.dst,
                port: self.port,
                host,
                req,
            });
            answers.extend(http::answer(last));
        }
        // what came after the last request, so it's last here too
        if !r.raw.is_empty() {
            self.first_line(&r.raw, st);
        }
        (answers, r.close)
    }

    /// plain http: requests logged and answered
    fn answer(&mut self, r: http::Read, st: &mut Step) {
        let (a, close) = self.requests(r, st);
        self.sent(st, &a);
        if close {
            self.close(st);
        }
    }

    /// the tls line once it's known how the handshake went
    fn say_tls(&mut self, d: &mut Dec, decrypted: bool, st: &mut Step) {
        if d.said {
            return;
        }
        d.said = true;
        d.info.decrypted = decrypted;
        self.host = d.info.sni.clone();
        st.lines.push(Line::Tls {
            sport: self.sport,
            dst: self.dst,
            port: self.port,
            tls: d.info.clone(),
        });
    }

    /// bytes for the tls a CA ends, or the guest stopping (`end`): the
    /// handshake, then requests inside it read and answered the same as
    /// plain http. a handshake that fails (a client that doesn't trust the
    /// run's CA, one that only speaks h2) is a tls row, not decrypted
    fn dec(&mut self, b: &[u8], end: bool, st: &mut Step) {
        let St::Dec(mut d) = std::mem::replace(&mut self.st, St::Closed) else {
            return;
        };
        let (mut rd, mut failed, mut plain, mut gone) = (b, false, Vec::new(), end);
        loop {
            if !rd.is_empty() && !matches!(d.conn.read_tls(&mut rd), Ok(n) if n > 0) {
                failed = true;
                break;
            }
            // what rustls decrypted before an error still came from the
            // guest: read out either way
            let bad = d.conn.process_new_packets().is_err();
            let mut tmp = [0u8; 4096];
            loop {
                match d.conn.reader().read(&mut tmp) {
                    // the guest's close_notify
                    Ok(0) => {
                        gone = true;
                        break;
                    }
                    Ok(n) => plain.extend_from_slice(&tmp[..n]),
                    Err(_) => break,
                }
            }
            if bad {
                failed = true;
                break;
            }
            if rd.is_empty() {
                break;
            }
        }
        if !d.conn.is_handshaking() {
            self.say_tls(&mut d, true, st);
        }
        let mut close = false;
        if !plain.is_empty() {
            let r = d.http.feed(&plain);
            let (a, c) = self.requests(r, st);
            if d.conn.writer().write_all(&a).is_err() {
                failed = true;
            }
            close |= c;
        }
        if failed || gone {
            if d.said {
                // a request it was in the middle of, cut, no answer
                let r = d.http.end();
                self.requests(r, st);
            } else {
                self.say_tls(&mut d, false, st);
            }
            close = true;
        }
        if close {
            d.conn.send_close_notify();
        }
        let out = d.out();
        self.sent(st, &out);
        if close {
            self.close(st);
        } else {
            self.st = St::Dec(d);
        }
    }

    /// the guest closed its side: what was read so far is what it sent
    pub fn eof(&mut self, _now: Instant) -> Step {
        let mut st = Step::default();
        if let St::Http(h) = &mut self.st {
            // a request it was in the middle of goes in the log, cut, and
            // gets no answer
            let r = h.end();
            self.requests(r, &mut st);
            self.close(&mut st);
            return st;
        }
        if matches!(self.st, St::Dec(_)) {
            self.dec(&[], true, &mut st);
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
pub(crate) mod tests {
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
        // and what came after it, in the same read, in a later one, and
        // inside tls
        let want = "GET /x SPDY/3\\x0d\\x0a\\x0d\\x0asecret";
        let first = |lines: &[Line]| {
            lines.iter().find_map(|l| match l {
                Line::First { bytes, .. } => Some(bytes.clone()),
                _ => None,
            })
        };
        let (_, lines, _) = run(&[b"GET /x SPDY/3\r\n\r\nsecret"]);
        assert_eq!(first(&lines).as_deref(), Some(want));
        let (_, lines, _) = run(&[b"GET /x SPDY/3\r\n\r\n", b"secret"]);
        assert_eq!(first(&lines).as_deref(), Some(want));
        let ca = ca::tests::ca();
        let (_, lines) = tls_run(
            ca.clone(),
            &[ca.cert()],
            "h.example",
            &[],
            b"GET /x SPDY/3\r\n\r\nsecret",
        );
        assert_eq!(first(&lines).as_deref(), Some(want));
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

    /// a guest's tls client against a session with the run's CA, until
    /// neither side has anything more to say: what the client read, and the
    /// session's lines
    pub(crate) fn tls_run(
        ca: Arc<ca::Ca>,
        roots: &[&rustls::pki_types::CertificateDer<'static>],
        name: &str,
        alpn: &[&[u8]],
        req: &[u8],
    ) -> (Vec<u8>, Vec<Line>) {
        let mut r = rustls::RootCertStore::empty();
        for c in roots {
            r.add((*c).clone()).unwrap();
        }
        let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(r)
        .with_no_client_auth();
        cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
        let mut c =
            rustls::ClientConnection::new(Arc::new(cfg), name.to_string().try_into().unwrap())
                .unwrap();
        c.writer().write_all(req).unwrap();
        let t0 = Instant::now();
        let (mut s, caught) =
            Session::with_ca(40000, Ipv4Addr::new(203, 0, 113, 9), 443, t0, Some(ca));
        let (mut got, mut lines) = (Vec::new(), vec![caught]);
        for _ in 0..20 {
            let mut up = Vec::new();
            while c.wants_write() {
                c.write_tls(&mut up).unwrap();
            }
            let st = s.input(&up, t0);
            lines.extend(st.lines);
            let mut rd = &st.out[..];
            while !rd.is_empty() && c.read_tls(&mut rd).is_ok_and(|n| n > 0) {}
            let ok = c.process_new_packets().is_ok();
            let mut tmp = [0u8; 4096];
            while let Ok(n) = c.reader().read(&mut tmp) {
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&tmp[..n]);
            }
            if !ok || st.close || s.closed() {
                break;
            }
        }
        lines.extend(s.done(t0));
        (got, lines)
    }

    /// a client and a session with the run's CA, the handshake done
    fn shaken() -> (rustls::ClientConnection, Session) {
        let ca = ca::tests::ca();
        let mut r = rustls::RootCertStore::empty();
        r.add(ca.cert().clone()).unwrap();
        let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(r)
        .with_no_client_auth();
        let mut c =
            rustls::ClientConnection::new(Arc::new(cfg), "h.example".try_into().unwrap()).unwrap();
        let t0 = Instant::now();
        let (mut s, _) = Session::with_ca(1, Ipv4Addr::new(203, 0, 113, 9), 443, t0, Some(ca));
        while c.is_handshaking() {
            let mut up = Vec::new();
            while c.wants_write() {
                c.write_tls(&mut up).unwrap();
            }
            let st = s.input(&up, t0);
            let mut rd = &st.out[..];
            while !rd.is_empty() && c.read_tls(&mut rd).is_ok_and(|n| n > 0) {}
            c.process_new_packets().unwrap();
        }
        (c, s)
    }

    #[test]
    fn what_tls_decrypted_before_an_error_is_logged() {
        // a whole request, then a record that won't decrypt, in one read
        // and in two: the request is in the log both ways
        let junk = [0x17, 3, 3, 0, 5, 1, 2, 3, 4, 5];
        for (req, cut) in [
            (
                &b"GET /whole HTTP/1.1\r\nHost: h.example\r\n\r\n"[..],
                false,
            ),
            (&b"GET /half HTTP/1.1\r\nHost: h.ex"[..], true),
        ] {
            for apart in [false, true] {
                let (mut c, mut s) = shaken();
                c.writer().write_all(req).unwrap();
                let mut up = Vec::new();
                while c.wants_write() {
                    c.write_tls(&mut up).unwrap();
                }
                let t0 = Instant::now();
                let mut lines = Vec::new();
                if apart {
                    lines.extend(s.input(&up, t0).lines);
                    lines.extend(s.input(&junk, t0).lines);
                } else {
                    up.extend(junk);
                    lines.extend(s.input(&up, t0).lines);
                }
                assert!(s.closed());
                let r = lines.iter().find_map(|l| match l {
                    Line::Http { req, .. } => Some(req.clone()),
                    _ => None,
                });
                let r = r.unwrap_or_else(|| panic!("{apart} {lines:?}"));
                assert_eq!(r.cut, cut, "{apart}");
            }
        }
    }

    #[test]
    fn requests_past_the_sixteenth_are_said() {
        let seventeen = (1..=17)
            .map(|i| format!("GET /{i} HTTP/1.1\r\nHost: h\r\n\r\n"))
            .collect::<String>();
        let check = |lines: &[Line]| {
            let n = lines
                .iter()
                .filter(|l| matches!(l, Line::Http { .. }))
                .count();
            let first = lines.iter().find_map(|l| match l {
                Line::First { bytes, .. } => Some(bytes.clone()),
                _ => None,
            });
            assert_eq!(n, 16);
            assert!(
                first.is_some_and(|b| b.starts_with("GET /17 ")),
                "{lines:?}"
            );
        };
        // plain, in one read and in two
        let (_, lines, _) = run(&[seventeen.as_bytes()]);
        check(&lines);
        let (a, b) = seventeen.as_bytes().split_at(seventeen.len() - 10);
        let (_, lines, _) = run(&[a, b]);
        check(&lines);
        // inside tls
        let ca = ca::tests::ca();
        let (_, lines) = tls_run(
            ca.clone(),
            &[ca.cert()],
            "h.example",
            &[],
            seventeen.as_bytes(),
        );
        check(&lines);
    }

    #[test]
    fn https_with_the_runs_ca() {
        let ca = ca::tests::ca();
        let req = b"GET /install.sh HTTP/1.1\r\nHost: get.example.com\r\nConnection: close\r\n\r\n";
        let (got, lines) = tls_run(
            ca.clone(),
            &[ca.cert()],
            "get.example.com",
            &[b"h2", b"http/1.1"],
            req,
        );
        assert!(
            got.starts_with(b"HTTP/1.1 200 OK\r\n"),
            "{}",
            String::from_utf8_lossy(&got)
        );
        let tls = lines.iter().position(|l| matches!(l, Line::Tls { tls, .. } if tls.decrypted && tls.sni.as_deref() == Some("get.example.com")));
        let http = lines.iter().position(|l| matches!(l, Line::Http { req, host, .. } if req.path == "/install.sh" && host.as_deref() == Some("get.example.com")));
        assert!(tls.is_some() && http.is_some() && tls < http, "{lines:?}");
        // a client that doesn't trust the run's CA: the name, not decrypted
        let other = super::ca::make("burner-ffffffffffff", 60).unwrap();
        let other = ca::Ca::from_secret(&other.secret).unwrap();
        let (got, lines) = tls_run(ca.clone(), &[other.cert()], "get.example.com", &[], req);
        assert!(got.is_empty());
        assert!(lines.iter().any(|l| matches!(l, Line::Tls { tls, .. } if !tls.decrypted && tls.sni.as_deref() == Some("get.example.com"))));
        assert!(!lines.iter().any(|l| matches!(l, Line::Http { .. })));
        // h2 only: burner offers http/1.1 alone, so no handshake
        let (got, lines) = tls_run(ca.clone(), &[ca.cert()], "get.example.com", &[b"h2"], req);
        assert!(got.is_empty());
        assert!(
            lines
                .iter()
                .any(|l| matches!(l, Line::Tls { tls, .. } if !tls.decrypted))
        );
        // no name at all: a leaf for the address it dialed
        let (got, _) = tls_run(
            ca.clone(),
            &[ca.cert()],
            "203.0.113.9",
            &[],
            b"GET / HTTP/1.1\r\n\r\n",
        );
        assert!(got.starts_with(b"HTTP/1.1 200 OK\r\n"));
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
