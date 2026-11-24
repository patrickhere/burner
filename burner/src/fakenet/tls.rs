//! the server name and protocols in a tls ClientHello, read with a bounded
//! parser of burner's own: the record header, the handshake header, past the
//! random, session id, ciphers and compression to the extensions, and only
//! server_name and alpn out of those. the guest's words, escaped

use crate::guesttext::escape;
use crate::netlog::TlsInfo;

/// a hello bigger than one record is read as far as the record goes
pub const RECORD_MAX: usize = 5 + (16 << 10);

/// the fatal alert burner answers a hello with when it doesn't speak tls
/// for the run: handshake_failure
pub const ALERT: [u8; 7] = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28];

/// whether `b` starts a tls handshake record. None when there isn't enough
/// to tell
pub fn starts_tls(b: &[u8]) -> Option<bool> {
    match b {
        [] => None,
        [0x16] => None,
        [0x16, 0x03, ..] => Some(true),
        _ => Some(false),
    }
}

/// what a whole hello says, or None while more of it is coming. a hello
/// may come in pieces over several handshake records (a client can split
/// one anywhere): they're put back together, up to RECORD_MAX bytes of the
/// stream, which is read once that much is in, so where the reads were cut
/// never changes what's read. a record that isn't a ClientHello gives a
/// TlsInfo with nothing in it
pub fn hello(b: &[u8]) -> Option<TlsInfo> {
    let full = b.len() >= RECORD_MAX;
    let w = &b[..b.len().min(RECORD_MAX)];
    let mut hs: Vec<u8> = Vec::new();
    let mut at = 0;
    loop {
        // the handshake message is all here, or it isn't a hello at all
        if hs.first().is_some_and(|&t| t != 1) {
            break;
        }
        if hs.len() >= 4 {
            let need =
                4 + ((usize::from(hs[1]) << 16) | (usize::from(hs[2]) << 8) | usize::from(hs[3]));
            if hs.len() >= need {
                break;
            }
        }
        if w.len() < at + 5 {
            if full {
                break;
            }
            return None;
        }
        // a record of another kind ends the hello where it is
        if w[at] != 0x16 {
            break;
        }
        let end = at + 5 + usize::from(u16::from_be_bytes([w[at + 3], w[at + 4]]));
        if w.len() < end {
            if full {
                hs.extend_from_slice(&w[at + 5..]);
                break;
            }
            return None;
        }
        hs.extend_from_slice(&w[at + 5..end]);
        at = end;
    }
    Some(parse(&hs).unwrap_or(TlsInfo {
        sni: None,
        alpn: Vec::new(),
        decrypted: false,
    }))
}

struct R<'a>(&'a [u8]);

impl<'a> R<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }
    fn u8(&mut self) -> Option<usize> {
        self.take(1).map(|b| usize::from(b[0]))
    }
    fn u16(&mut self) -> Option<usize> {
        self.take(2)
            .map(|b| usize::from(u16::from_be_bytes([b[0], b[1]])))
    }
    fn u24(&mut self) -> Option<usize> {
        self.take(3)
            .map(|b| (usize::from(b[0]) << 16) | (usize::from(b[1]) << 8) | usize::from(b[2]))
    }
    /// a length-prefixed field
    fn field(&mut self, n: usize) -> Option<R<'a>> {
        let len = match n {
            1 => self.u8()?,
            2 => self.u16()?,
            _ => self.u24()?,
        };
        self.take(len).map(R)
    }
}

fn parse(rec: &[u8]) -> Option<TlsInfo> {
    let mut r = R(rec);
    if r.u8()? != 1 {
        return None;
    }
    // a hello cut off by the record end is read as far as it goes
    let len = r.u24()?;
    let mut h = R(&r.0[..len.min(r.0.len())]);
    h.take(2 + 32)?;
    h.field(1)?;
    h.field(2)?;
    h.field(1)?;
    let mut info = TlsInfo {
        sni: None,
        alpn: Vec::new(),
        decrypted: false,
    };
    let Some(mut ext) = h.field(2) else {
        return Some(info);
    };
    while let (Some(ty), Some(mut body)) = (ext.u16(), ext.field(2)) {
        match ty {
            0 if info.sni.is_none() => {
                let Some(mut list) = body.field(2) else {
                    continue;
                };
                while let (Some(kind), Some(name)) = (list.u8(), list.field(2)) {
                    if kind == 0 && !name.0.is_empty() && name.0.len() <= 255 {
                        info.sni = Some(escape(name.0));
                        break;
                    }
                }
            }
            16 if info.alpn.is_empty() => {
                let Some(mut list) = body.field(2) else {
                    continue;
                };
                // eight at most, each cut to 64 bytes, so the line always
                // fits in the log whatever the guest put there
                while let Some(p) = list.field(1) {
                    if info.alpn.len() < 8 && !p.0.is_empty() {
                        info.alpn.push(escape(&p.0[..p.0.len().min(64)]));
                    }
                }
            }
            _ => {}
        }
    }
    Some(info)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// a ClientHello as curl sends one, give or take the ciphers
    pub(crate) fn client_hello(sni: Option<&str>, alpn: &[&str]) -> Vec<u8> {
        let mut ext = Vec::new();
        if let Some(n) = sni {
            let mut l = vec![0u8];
            l.extend((n.len() as u16).to_be_bytes());
            l.extend(n.as_bytes());
            let mut b = (l.len() as u16).to_be_bytes().to_vec();
            b.extend(l);
            ext.extend([0, 0]);
            ext.extend((b.len() as u16).to_be_bytes());
            ext.extend(b);
        }
        // supported versions, something burner skips
        ext.extend([0, 43, 0, 3, 2, 3, 4]);
        if !alpn.is_empty() {
            let mut l = Vec::new();
            for p in alpn {
                l.push(p.len() as u8);
                l.extend(p.as_bytes());
            }
            let mut b = (l.len() as u16).to_be_bytes().to_vec();
            b.extend(l);
            ext.extend([0, 16]);
            ext.extend((b.len() as u16).to_be_bytes());
            ext.extend(b);
        }
        let mut h = vec![3, 3];
        h.extend([7u8; 32]);
        h.extend([32]);
        h.extend([9u8; 32]);
        h.extend([0, 4, 0x13, 0x01, 0x13, 0x02]);
        h.extend([1, 0]);
        h.extend((ext.len() as u16).to_be_bytes());
        h.extend(ext);
        let mut hs = vec![1];
        hs.extend(&(h.len() as u32).to_be_bytes()[1..]);
        hs.extend(h);
        let mut rec = vec![0x16, 3, 1];
        rec.extend((hs.len() as u16).to_be_bytes());
        rec.extend(hs);
        rec
    }

    #[test]
    fn hellos() {
        let h = client_hello(Some("get.example.com"), &["h2", "http/1.1"]);
        let i = hello(&h).unwrap();
        assert_eq!(i.sni.as_deref(), Some("get.example.com"));
        assert_eq!(i.alpn, ["h2", "http/1.1"]);
        assert!(!i.decrypted);
        // not all there yet, then all there
        for n in 0..h.len() {
            assert!(hello(&h[..n]).is_none(), "{n}");
        }
        // no sni, an escaped one, a record that isn't a hello
        assert_eq!(hello(&client_hello(None, &[])).unwrap().sni, None);
        let odd = hello(&client_hello(Some("a\x1b[2J.b"), &[])).unwrap();
        assert_eq!(odd.sni.as_deref(), Some("a\\x1b[2J.b"));
        assert_eq!(hello(&[0x16, 3, 3, 0, 2, 2, 0]).unwrap().sni, None);
        // one hello over three records, cut before its extensions: the
        // same name and protocols, and nothing until the last is in
        let hs = &h[5..];
        let mut split = Vec::new();
        for part in [&hs[..10], &hs[10..50], &hs[50..]] {
            split.extend([0x16, 3, 3]);
            split.extend((part.len() as u16).to_be_bytes());
            split.extend(part);
        }
        let i = hello(&split).unwrap();
        assert_eq!(i.sni.as_deref(), Some("get.example.com"));
        assert_eq!(i.alpn, ["h2", "http/1.1"]);
        for n in 0..split.len() {
            assert!(hello(&split[..n]).is_none(), "{n}");
        }
        assert_eq!(starts_tls(&[0x16]), None);
        assert_eq!(starts_tls(&[0x16, 3]), Some(true));
        assert_eq!(starts_tls(b"GET"), Some(false));
    }
}
