//! the http requests a fake run makes, read with burner's own small parser:
//! a request line, headers, and a body by content-length or chunked, each
//! with a cap. sans-io and split-independent: the same bytes give the same
//! requests however they come in. what it keeps is the guest's words,
//! escaped

use crate::guesttext::escape;
use crate::netlog::{HEADERS, LINE_CAP, Request};

/// a request line, and all the headers together
const LINE_MAX: usize = 8 << 10;
const HEAD_MAX: usize = 16 << 10;
/// a chunk's size line, with its extensions
const SIZE_LINE_MAX: usize = 64;
/// headers read, of which HEADERS are kept
const HEADERS_READ: usize = 64;
/// body bytes read and counted before the connection is closed, and kept
const BODY_MAX: u64 = 1 << 20;
const BODY_KEPT: usize = 512;
/// what a kept path or header value is cut to, before escaping
const PATH_KEPT: usize = 1024;
const VALUE_KEPT: usize = 256;

/// the words an http request starts with
pub const METHODS: [&str; 9] = [
    "GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "PATCH", "CONNECT", "TRACE",
];

/// whether `b` starts an http request: a method and a space. None when
/// there isn't enough yet to tell
pub fn starts_http(b: &[u8]) -> Option<bool> {
    for m in METHODS {
        let w = [m.as_bytes(), b" "].concat();
        if b.len() >= w.len() && b.starts_with(&w) {
            return Some(true);
        }
        if b.len() < w.len() && w.starts_with(b) {
            return None;
        }
    }
    Some(false)
}

enum St {
    Head,
    /// a body of this many bytes still to come
    Body(u64),
    /// chunked: the size line of the next chunk
    ChunkSize,
    /// chunked: this many bytes of a chunk, then its CRLF
    Chunk(u64),
    ChunkEnd,
    /// chunked: trailers to the empty line
    Trailer(usize),
    /// past the last request burner reads (the 16th, or one that asked to
    /// close): what else comes is kept, its start, for the log at the end
    Over,
    Done,
}

/// one connection's requests
pub struct Http {
    st: St,
    buf: Vec<u8>,
    req: Option<Request>,
    body_kept: Vec<u8>,
    /// the request being read wants the connection closed after it
    close: bool,
    /// requests finished on this connection
    pub count: usize,
    /// the start of what came after the last request
    after: Vec<u8>,
}

/// a whole request: what it was, its Host, and whether it's the last on
/// its connection (it asked to close, or was the 16th)
pub type Done = (Request, Option<String>, bool);

/// what reading gave: requests that are whole, and whether to stop
#[derive(Default)]
pub struct Read {
    pub done: Vec<Done>,
    /// close the connection once the answers are out: over a cap, a bad
    /// request, or one that asked to
    pub close: bool,
    /// a head that wasn't a request after all, as sent, for the log
    pub raw: Vec<u8>,
}

/// the answer to every request: no body, nothing that says burner
pub fn answer(last: bool) -> Vec<u8> {
    if last {
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
    } else {
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec()
    }
}

/// a line out of buf: what's before CRLF or LF, and the bytes it took
fn line(buf: &[u8]) -> Option<(&[u8], usize)> {
    let i = buf.iter().position(|&b| b == b'\n')?;
    let l = &buf[..i];
    Some((l.strip_suffix(b"\r").unwrap_or(l), i + 1))
}

/// what a line of at most max bytes (its LF not counted) gives: the line,
/// None to wait for more, or Err when it's longer whether it has ended or
/// not, so where the reads were cut doesn't matter
fn line_at_most(buf: &[u8], max: usize) -> Result<Option<(&[u8], usize)>, ()> {
    match line(buf) {
        Some((_, took)) if took > max + 1 => Err(()),
        Some(l) => Ok(Some(l)),
        None if buf.len() > max => Err(()),
        None => Ok(None),
    }
}

fn cut_bytes(b: &[u8], n: usize) -> (&[u8], bool) {
    if b.len() > n {
        (&b[..n], true)
    } else {
        (b, false)
    }
}

impl Default for Http {
    fn default() -> Http {
        Http {
            st: St::Head,
            buf: Vec::new(),
            req: None,
            body_kept: Vec::new(),
            close: false,
            count: 0,
            after: Vec::new(),
        }
    }
}

impl Http {
    /// the request is whole: keep it, and get ready for the next
    fn finish(&mut self, out: &mut Read) {
        let Some(mut r) = self.req.take() else { return };
        // body_kept never holds more than BODY_KEPT: a body longer than
        // that is what says its start was cut
        r.body_start = escape(&self.body_kept);
        r.cut |= r.body_bytes > BODY_KEPT as u64;
        self.body_kept.clear();
        fit(&mut r);
        let host = r
            .headers
            .iter()
            .find(|(k, _)| k == "host")
            .map(|(_, v)| v.clone())
            .filter(|h| !h.is_empty());
        self.count += 1;
        let last = self.close || self.count >= crate::netlog::REQUESTS;
        out.done.push((r, host, last));
        if last {
            // the answer says close; whatever the guest sends after is
            // kept until it does, so nothing it sent goes unsaid
            self.st = St::Over;
            let b = std::mem::take(&mut self.buf);
            self.keep_after(&b);
        } else {
            self.st = St::Head;
        }
    }

    fn keep_after(&mut self, b: &[u8]) {
        let room = BODY_KEPT.saturating_sub(self.after.len());
        self.after.extend_from_slice(&b[..room.min(b.len())]);
    }

    /// bytes from the guest
    pub fn feed(&mut self, b: &[u8]) -> Read {
        let mut out = Read::default();
        if matches!(self.st, St::Done) {
            out.close = true;
            return out;
        }
        if matches!(self.st, St::Over) {
            self.keep_after(b);
            return out;
        }
        self.buf.extend_from_slice(b);
        loop {
            match self.st {
                St::Done | St::Over => break,
                St::Head => {
                    // the request line and headers end with an empty line
                    let end = self
                        .buf
                        .windows(2)
                        .position(|w| w == b"\n\n")
                        .map(|i| i + 2)
                        .into_iter()
                        .chain(
                            self.buf
                                .windows(4)
                                .position(|w| w == b"\r\n\r\n")
                                .map(|i| i + 4),
                        )
                        .min()
                        .filter(|&e| e <= LINE_MAX + HEAD_MAX);
                    let Some(end) = end else {
                        if self.buf.len() > LINE_MAX + HEAD_MAX {
                            // a head that won't end: what it said, cut
                            // where the cap is, however it came in
                            let mut b = std::mem::take(&mut self.buf);
                            b.truncate(LINE_MAX + HEAD_MAX);
                            self.partial(b, &mut out);
                        }
                        break;
                    };
                    let head: Vec<u8> = self.buf.drain(..end).collect();
                    if !self.head(&head) {
                        // not a request after all: it and whatever comes
                        // after are the connection's bytes, their start
                        // said when the guest stops
                        self.after.clear();
                        self.keep_after(&head);
                        let rest = std::mem::take(&mut self.buf);
                        self.keep_after(&rest);
                        self.st = St::Over;
                        break;
                    }
                }
                St::Body(0) => self.finish(&mut out),
                St::Body(left) => {
                    if self.buf.is_empty() {
                        break;
                    }
                    let n = self.body((left as usize).min(self.buf.len()));
                    self.st = St::Body(left - n as u64);
                }
                St::ChunkSize => {
                    let Ok(l) = line_at_most(&self.buf, SIZE_LINE_MAX) else {
                        self.bad(&mut out);
                        break;
                    };
                    let Some((l, took)) = l else { break };
                    let hex = l.split(|&b| b == b';').next().unwrap_or(&[]);
                    let size = std::str::from_utf8(hex)
                        .ok()
                        .and_then(|h| u64::from_str_radix(h.trim(), 16).ok());
                    self.buf.drain(..took);
                    match size {
                        Some(0) => self.st = St::Trailer(0),
                        Some(n) => self.st = St::Chunk(n),
                        None => {
                            self.bad(&mut out);
                            break;
                        }
                    }
                }
                St::Chunk(0) => self.st = St::ChunkEnd,
                St::Chunk(left) => {
                    if self.buf.is_empty() {
                        break;
                    }
                    let n = self.body((left as usize).min(self.buf.len()));
                    self.st = St::Chunk(left - n as u64);
                }
                St::ChunkEnd => {
                    let Some((l, took)) = line(&self.buf) else {
                        if self.buf.len() > 2 {
                            self.bad(&mut out);
                        }
                        break;
                    };
                    let empty = l.is_empty();
                    self.buf.drain(..took);
                    if !empty {
                        self.bad(&mut out);
                        break;
                    }
                    self.st = St::ChunkSize;
                }
                St::Trailer(read) => {
                    let Ok(l) = line_at_most(&self.buf, HEAD_MAX) else {
                        self.bad(&mut out);
                        break;
                    };
                    let Some((l, took)) = l else { break };
                    let empty = l.is_empty();
                    self.buf.drain(..took);
                    if empty {
                        self.finish(&mut out);
                    } else if read + took > HEAD_MAX {
                        self.bad(&mut out);
                        break;
                    } else {
                        self.st = St::Trailer(read + took);
                    }
                }
            }
            if self.body_bytes() > BODY_MAX {
                // too big to read on: what it was so far, cut, and close
                if let Some(r) = self.req.as_mut() {
                    r.cut = true;
                }
                self.close = true;
                self.finish(&mut out);
                // the rest of that body isn't anything to keep: close
                self.after.clear();
                self.st = St::Done;
                out.close = true;
                break;
            }
        }
        out
    }

    fn body_bytes(&self) -> u64 {
        self.req.as_ref().map_or(0, |r| r.body_bytes)
    }

    /// up to n body bytes from buf: counted, the first few kept. never
    /// more than one past BODY_MAX, so the count over the cap is the same
    /// however the reads came
    fn body(&mut self, n: usize) -> usize {
        let n = n.min((BODY_MAX + 1).saturating_sub(self.body_bytes()) as usize);
        let room = BODY_KEPT.saturating_sub(self.body_kept.len());
        self.body_kept
            .extend_from_slice(&self.buf[..n.min(room).min(self.buf.len())]);
        self.buf.drain(..n);
        if let Some(r) = self.req.as_mut() {
            r.body_bytes += n as u64;
        }
        n
    }

    /// the guest stopped sending, by closing or going quiet: a request it
    /// was in the middle of is still a request, kept and marked cut, and a
    /// head that never ended is read for what it has
    pub fn end(&mut self) -> Read {
        let mut out = Read::default();
        match self.st {
            St::Done => {}
            St::Over => out.raw = std::mem::take(&mut self.after),
            St::Head => {
                let b = std::mem::take(&mut self.buf);
                if !b.is_empty() {
                    self.partial(b, &mut out);
                }
            }
            _ => {
                self.close = true;
                if let Some(r) = self.req.as_mut() {
                    r.cut = true;
                }
                self.finish(&mut out);
            }
        }
        self.st = St::Done;
        out.close = true;
        out
    }

    /// a head without its end: a request, cut, if its line and headers
    /// read as one, else the bytes as they came
    fn partial(&mut self, b: Vec<u8>, out: &mut Read) {
        if self.head(&b) {
            if let Some(r) = self.req.as_mut() {
                r.cut = true;
            }
            self.close = true;
            self.finish(out);
        } else {
            out.raw = b;
        }
        self.st = St::Done;
        out.close = true;
    }

    /// not http after all, or over a cap: what there was, if it was a
    /// request at all, and close
    fn bad(&mut self, out: &mut Read) {
        self.close = true;
        if self.req.is_some() {
            if let Some(r) = self.req.as_mut() {
                r.cut = true;
            }
            self.finish(out);
        }
        self.st = St::Done;
        out.close = true;
    }

    /// a request line and its headers. false when it isn't one
    fn head(&mut self, head: &[u8]) -> bool {
        let mut lines = head
            .split(|&b| b == b'\n')
            .map(|l| l.strip_suffix(b"\r").unwrap_or(l));
        let Some(first) = lines.next() else {
            return false;
        };
        if first.len() > LINE_MAX {
            return false;
        }
        let mut w = first.splitn(3, |&b| b == b' ');
        let (Some(m), Some(path), Some(ver)) = (w.next(), w.next(), w.next()) else {
            return false;
        };
        let Ok(method) = std::str::from_utf8(m) else {
            return false;
        };
        if !METHODS.contains(&method) || !ver.starts_with(b"HTTP/1.") {
            return false;
        }
        let (p, mut cut) = cut_bytes(path, PATH_KEPT);
        let mut r = Request {
            method: method.into(),
            path: escape(p),
            headers: Vec::new(),
            body_bytes: 0,
            body_start: String::new(),
            cut: false,
        };
        let (mut length, mut chunked, mut read) = (None, false, 0);
        self.close = ver == b"HTTP/1.0";
        for l in lines.filter(|l| !l.is_empty()) {
            read += 1;
            if read > HEADERS_READ {
                cut = true;
                break;
            }
            let Some(colon) = l.iter().position(|&b| b == b':') else {
                cut = true;
                continue;
            };
            let name = l[..colon].to_ascii_lowercase();
            let value = l[colon + 1..].trim_ascii();
            let token = !name.is_empty()
                && name.len() <= 64
                && name
                    .iter()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-');
            match name.as_slice() {
                b"content-length" => {
                    length = std::str::from_utf8(value)
                        .ok()
                        .and_then(|v| v.parse::<u64>().ok());
                    if length.is_none() {
                        return false;
                    }
                }
                b"transfer-encoding" => {
                    chunked = value.eq_ignore_ascii_case(b"chunked");
                }
                b"connection" => {
                    if value.eq_ignore_ascii_case(b"close") {
                        self.close = true;
                    } else if value.eq_ignore_ascii_case(b"keep-alive") {
                        self.close = false;
                    }
                }
                _ => {}
            }
            if !token {
                cut = true;
                continue;
            }
            if r.headers.len() >= HEADERS {
                cut = true;
                continue;
            }
            let (v, vc) = cut_bytes(value, VALUE_KEPT);
            cut |= vc;
            let name = String::from_utf8(name).expect("a token is ascii");
            r.headers.push((name, escape(v)));
        }
        r.cut = cut;
        self.req = Some(r);
        self.st = if chunked {
            St::ChunkSize
        } else {
            St::Body(length.unwrap_or(0))
        };
        true
    }
}

/// a request whose line would be too long for the log is cut until it
/// fits: headers from the end, then the body's start, then the path
pub fn fit(r: &mut Request) {
    // room for the rest of the line: kind, addresses, host
    let room = LINE_CAP - 1536;
    let size = |r: &Request| serde_json::to_string(r).map_or(usize::MAX, |s| s.len());
    while size(r) > room {
        r.cut = true;
        if r.headers.pop().is_some() {
            continue;
        }
        if !r.body_start.is_empty() {
            r.body_start.clear();
            continue;
        }
        r.path = escape(b"/");
        break;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(b: &[u8]) -> (Vec<Done>, bool) {
        let mut h = Http::default();
        let r = h.feed(b);
        (r.done, r.close)
    }

    #[test]
    fn trailers_have_a_total_cap() {
        let mut h = Http::default();
        let mut r =
            h.feed(b"POST /c HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n");
        let mut sent = 0;
        while !r.close && sent < 4 * HEAD_MAX {
            let line = b"X: y\r\n";
            r = h.feed(line);
            sent += line.len();
        }
        assert!(r.close, "{sent} bytes of trailers went on");
        assert!(sent > HEAD_MAX && sent <= HEAD_MAX + 16, "{sent}");
    }

    #[test]
    fn requests() {
        let (done, close) = all(b"GET /install.sh HTTP/1.1\r\nHost: get.example.com\r\nUser-Agent: curl/8.5.0\r\nAccept: */*\r\n\r\n");
        assert!(!close);
        let (r, host, _) = &done[0];
        assert_eq!((r.method.as_str(), r.path.as_str()), ("GET", "/install.sh"));
        assert_eq!(host.as_deref(), Some("get.example.com"));
        assert_eq!(r.headers[1], ("user-agent".into(), "curl/8.5.0".into()));
        // a body by length, its start kept and escaped
        let (done, _) =
            all(b"POST /collect HTTP/1.1\r\nHost: x\r\nContent-Length: 9\r\n\r\n{\"a\":\"\x1b\"}");
        assert_eq!(done[0].0.body_bytes, 9);
        assert_eq!(done[0].0.body_start, "{\"a\":\"\\x1b\"}");
        // chunked, then a second request, then close
        let b = b"POST /c HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6;x=y\r\n world\r\n0\r\n\r\nGET /2 HTTP/1.1\r\nConnection: close\r\n\r\n";
        let (done, close) = all(b);
        assert_eq!(done.len(), 2);
        assert_eq!(
            (done[0].0.body_bytes, done[0].0.body_start.as_str()),
            (11, "hello world")
        );
        // the answer to the last says close; burner waits for the guest to
        assert!(done[1].2 && !close);
        // http/1.0 is one request
        assert!(all(b"GET / HTTP/1.0\r\n\r\n").0[0].2);
        // not http: its bytes, and what came after, at the end
        for b in [
            &b"GET\x00 / SSH\r\n\r\nsecret"[..],
            b"GET /x SPDY/3\r\n\r\nsecret",
        ] {
            for at in [b.len() - 3, b.len()] {
                let mut h = Http::default();
                let mut r = h.feed(&b[..at]);
                r.done.extend(h.feed(&b[at..]).done);
                assert!(r.done.is_empty() && !r.close);
                assert_eq!(h.end().raw, b, "{at}");
            }
        }
    }

    #[test]
    fn caps() {
        // keep-alive up to 16 requests, the 16th answered with close. what
        // the guest sent past it is kept, its start, and said at the end,
        // however the reads came
        let one = b"GET / HTTP/1.1\r\n\r\n";
        let b = one.repeat(20);
        let (done, close) = all(&b);
        assert_eq!(done.len(), 16);
        assert!(done[15].2 && !close);
        for at in [0, one.len() * 16 - 3, one.len() * 17, b.len()] {
            let mut h = Http::default();
            h.feed(&b[..at]);
            h.feed(&b[at..]);
            let r = h.end();
            assert_eq!(r.raw, one.repeat(4), "{at}");
        }
        // headers: names lowercase, at most 32 kept, the rest cut
        let mut b = b"GET / HTTP/1.1\r\n".to_vec();
        for i in 0..40 {
            b.extend(format!("X-H{i}: v\r\n").as_bytes());
        }
        b.extend(b"\r\n");
        let (done, _) = all(&b);
        assert_eq!(done[0].0.headers.len(), HEADERS);
        assert_eq!(done[0].0.headers[0].0, "x-h0");
        assert!(done[0].0.cut);
        // a body over 1 MiB: counted to there, then the connection closes
        let mut big = b"PUT /up HTTP/1.1\r\nContent-Length: 5000000\r\n\r\n".to_vec();
        big.extend(vec![b'a'; 1_100_000]);
        let (done, close) = all(&big);
        assert!(close && done[0].0.cut && done[0].0.body_bytes > BODY_MAX);
        assert_eq!(done[0].0.body_start.len(), BODY_KEPT);
        // a line far too long for the log fits after all
        let mut long = format!("GET /{} HTTP/1.1\r\n", "p".repeat(5000)).into_bytes();
        for i in 0..32 {
            long.extend(format!("X-{i}: {}\r\n", "\x01".repeat(300)).as_bytes());
        }
        long.extend(b"\r\n");
        let (done, _) = all(&long);
        let r = &done[0].0;
        assert!(r.cut && serde_json::to_string(r).unwrap().len() <= LINE_CAP - 1536);
    }

    #[test]
    fn a_body_past_what_is_kept_is_cut() {
        let req = |n: usize, chunked: bool| {
            let mut b = if chunked {
                format!("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n{n:x}\r\n")
                    .into_bytes()
            } else {
                format!("POST / HTTP/1.1\r\nContent-Length: {n}\r\n\r\n").into_bytes()
            };
            b.extend(vec![b'a'; n]);
            if chunked {
                b.extend(b"\r\n0\r\n\r\n");
            }
            b
        };
        for chunked in [false, true] {
            for (n, cut) in [(512, false), (513, true)] {
                let b = req(n, chunked);
                for at in [0, b.len() / 2, b.len() - 1] {
                    let mut h = Http::default();
                    let mut done = h.feed(&b[..at]).done;
                    done.extend(h.feed(&b[at..]).done);
                    let r = &done[0].0;
                    assert_eq!(
                        (r.body_bytes, r.body_start.len(), r.cut),
                        (n as u64, 512, cut)
                    );
                }
            }
        }
    }

    #[test]
    fn split_anywhere() {
        let b = b"POST /c HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\nGET /x?y=1 HTTP/1.1\r\nContent-Length: 2\r\n\r\nhiGET / HTTP/1.1\r\n";
        let whole = all(b).0;
        for cut in 0..b.len() {
            let mut h = Http::default();
            let mut got = h.feed(&b[..cut]).done;
            got.extend(h.feed(&b[cut..]).done);
            assert_eq!(got, whole, "{cut}");
        }
        assert_eq!(starts_http(b"GE"), None);
        assert_eq!(starts_http(b"GET "), Some(true));
        assert_eq!(starts_http(b"\x16\x03"), Some(false));
        assert_eq!(starts_http(b"SSH-2.0"), Some(false));
    }
}
