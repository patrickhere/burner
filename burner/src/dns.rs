//! dns messages a guest sent or got, read for the connection log. every byte
//! is hostile: the guest picks the question, and a server it controls can
//! pick the answers. bounded everywhere, never panics, and names come out in
//! presentation form with anything but letters, digits, - and _ escaped as
//! \DDD, so a name can't carry terminal escapes, newlines or lookalikes

use std::net::{Ipv4Addr, Ipv6Addr};

const HEADER: usize = 12;
const MAX_NAME: usize = 255;
const MAX_LABEL: usize = 63;
const MAX_LABELS: usize = 127;
const MAX_RECORDS: usize = 16;
const MAX_HOPS: usize = 16;

#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Query {
    pub id: u16,
    pub name: String,
    pub qtype: u16,
}

#[derive(Debug, PartialEq, Eq, Clone)]
pub enum Data {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Cname(String),
}

#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Answer {
    pub id: u16,
    pub name: String,
    pub qtype: u16,
    pub rcode: u8,
    /// A, AAAA and CNAME records, at most 16, in the order they came
    pub records: Vec<Data>,
    /// the message ended before everything it said it held
    pub truncated: bool,
}

/// what was wrong with it, in burner's own words
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct Malformed(pub &'static str);

type R<T> = Result<T, Malformed>;

fn u16_at(b: &[u8], at: usize) -> R<u16> {
    match b.get(at..at + 2) {
        Some(x) => Ok(u16::from_be_bytes([x[0], x[1]])),
        None => Err(Malformed("cut off")),
    }
}

/// a label byte as it may be shown
fn push_escaped(out: &mut String, c: u8) {
    if c.is_ascii_alphanumeric() || c == b'-' || c == b'_' {
        out.push(c as char);
    } else {
        out.push_str(&format!("\\{c:03}"));
    }
}

/// a name with no compression, as questions have: (name, bytes it took)
fn plain_name(b: &[u8], start: usize) -> R<(String, usize)> {
    let mut at = start;
    let mut out = String::new();
    let mut labels = 0;
    loop {
        let len = *b.get(at).ok_or(Malformed("cut off"))? as usize;
        if len == 0 {
            at += 1;
            break;
        }
        if len & 0xc0 != 0 {
            return Err(Malformed("a compressed or odd label in the question"));
        }
        if len > MAX_LABEL {
            return Err(Malformed("a label over 63 bytes"));
        }
        labels += 1;
        if labels > MAX_LABELS {
            return Err(Malformed("too many labels"));
        }
        let label = b.get(at + 1..at + 1 + len).ok_or(Malformed("cut off"))?;
        if !out.is_empty() {
            out.push('.');
        }
        for &c in label {
            push_escaped(&mut out, c);
        }
        at += 1 + len;
        // the zero byte that ends it counts too
        if at - start >= MAX_NAME {
            return Err(Malformed("a name over 255 bytes"));
        }
    }
    if out.is_empty() {
        out.push('.');
    }
    Ok((out, at - start))
}

/// a name that may use compression pointers, which must point strictly
/// backwards and at most 16 times: (name, bytes it took where it started)
fn name(b: &[u8], start: usize) -> R<(String, usize)> {
    let mut at = start;
    let mut used = None;
    let mut hops = 0;
    let mut out = String::new();
    let mut wire = 0;
    let mut labels = 0;
    loop {
        let len = *b.get(at).ok_or(Malformed("cut off"))? as usize;
        match len & 0xc0 {
            0xc0 => {
                let ptr = (u16_at(b, at)? & 0x3fff) as usize;
                if ptr >= at {
                    return Err(Malformed("a compression pointer that doesn't point back"));
                }
                hops += 1;
                if hops > MAX_HOPS {
                    return Err(Malformed("too many compression pointers"));
                }
                // only the first pointer is where this name stops taking room
                if used.is_none() {
                    used = Some(at + 2 - start);
                }
                at = ptr;
                continue;
            }
            0 => {}
            _ => return Err(Malformed("an odd label type")),
        }
        if len == 0 {
            break;
        }
        if len > MAX_LABEL {
            return Err(Malformed("a label over 63 bytes"));
        }
        labels += 1;
        wire += 1 + len;
        if labels > MAX_LABELS || wire >= MAX_NAME {
            return Err(Malformed("a name over 255 bytes"));
        }
        let label = b.get(at + 1..at + 1 + len).ok_or(Malformed("cut off"))?;
        if !out.is_empty() {
            out.push('.');
        }
        for &c in label {
            push_escaped(&mut out, c);
        }
        at += 1 + len;
    }
    if out.is_empty() {
        out.push('.');
    }
    // with no pointer the name ended here, at its zero byte
    Ok((out, used.unwrap_or_else(|| at + 1 - start)))
}

/// the header and the one question both kinds of message start with
fn question(b: &[u8], response: bool) -> R<(u16, String, u16, usize)> {
    if b.len() < HEADER {
        return Err(Malformed("shorter than a dns header"));
    }
    let id = u16_at(b, 0)?;
    let flags = u16_at(b, 2)?;
    if (flags & 0x8000 != 0) != response {
        return Err(Malformed(if response {
            "not a response"
        } else {
            "not a query"
        }));
    }
    if u16_at(b, 4)? != 1 {
        return Err(Malformed("not exactly one question"));
    }
    let (qname, n) = plain_name(b, HEADER)?;
    let qtype = u16_at(b, HEADER + n)?;
    // the class: present, whatever it says
    u16_at(b, HEADER + n + 2)?;
    Ok((id, qname, qtype, HEADER + n + 4))
}

pub fn parse_query(b: &[u8]) -> R<Query> {
    let (id, name, qtype, _) = question(b, false)?;
    Ok(Query { id, name, qtype })
}

pub fn parse_response(b: &[u8]) -> R<Answer> {
    let (id, qname, qtype, mut at) = question(b, true)?;
    let rcode = (u16_at(b, 2)? & 0xf) as u8;
    let ancount = u16_at(b, 6)? as usize;
    let mut a = Answer {
        id,
        name: qname,
        qtype,
        rcode,
        records: Vec::new(),
        truncated: false,
    };
    for _ in 0..ancount.min(MAX_RECORDS) {
        // a cut-off answer (snaplen) is read as far as it goes
        let rec = (|| -> R<(Option<Data>, usize)> {
            let (_, n) = name(b, at)?;
            let rtype = u16_at(b, at + n)?;
            let rdlen = u16_at(b, at + n + 8)? as usize;
            let rd = at + n + 10;
            let data = b.get(rd..rd + rdlen).ok_or(Malformed("cut off"))?;
            let d = match (rtype, rdlen) {
                (1, 4) => Some(Data::A(Ipv4Addr::new(data[0], data[1], data[2], data[3]))),
                (28, 16) => {
                    let mut o = [0u8; 16];
                    o.copy_from_slice(data);
                    Some(Data::Aaaa(Ipv6Addr::from(o)))
                }
                (5, _) => Some(Data::Cname(name(b, rd)?.0)),
                _ => None,
            };
            Ok((d, rd + rdlen))
        })();
        match rec {
            Ok((d, next)) => {
                a.records.extend(d);
                at = next;
            }
            Err(Malformed("cut off")) => {
                a.truncated = true;
                break;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(a)
}

/// a guest's query as burner's own resolver takes it: the one question's
/// labels as raw bytes (the name escaped as parse_query writes it, for the
/// log), and what the guest said about itself that matters for the answer.
/// nothing else of the guest's message is kept, so nothing else of it can
/// reach an upstream
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Question {
    pub id: u16,
    pub labels: Vec<Vec<u8>>,
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
    /// the most the guest takes over udp: 512, or what its EDNS record
    /// offers, at most 1232
    pub udp_max: usize,
}

/// what parse_question refuses for, so the answer can say it
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Refusal {
    /// not a query this resolver can read: FORMERR back
    Format,
    /// a query, but an opcode other than a standard query: NOTIMP back
    Opcode,
}

/// the largest udp answer burner hands a guest, and asks for upstream
pub const UDP_MAX: usize = 1232;

/// the guest's query, rebuilt from scratch upstream: see Question
pub fn parse_question(b: &[u8]) -> Result<Question, (Option<u16>, Refusal)> {
    let id = u16_at(b, 0).ok();
    let flags = u16_at(b, 2).map_err(|_| (id, Refusal::Format))?;
    if flags & 0x8000 != 0 {
        return Err((id, Refusal::Format));
    }
    if (flags >> 11) & 0xf != 0 {
        return Err((id, Refusal::Opcode));
    }
    let (id, shown, qtype, mut at) = question(b, false).map_err(|_| (id, Refusal::Format))?;
    let qclass = u16_at(b, at - 2).map_err(|_| (Some(id), Refusal::Format))?;
    // the labels again, raw: question() checked the name already
    let mut labels = Vec::new();
    let mut l = HEADER;
    while b[l] != 0 {
        let n = b[l] as usize;
        labels.push(b[l + 1..l + 1 + n].to_vec());
        l += 1 + n;
    }
    // an EDNS record among the rest says how big an answer the guest takes
    let counts = [6, 8, 10].map(|o| usize::from(u16::from_be_bytes([b[o], b[o + 1]])));
    let mut udp_max = 512;
    for _ in 0..counts.iter().sum::<usize>().min(MAX_RECORDS) {
        let Ok((_, n)) = name(b, at) else { break };
        let (Ok(rtype), Ok(class), Ok(rdlen)) = (
            u16_at(b, at + n),
            u16_at(b, at + n + 2),
            u16_at(b, at + n + 8),
        ) else {
            break;
        };
        if rtype == 41 {
            udp_max = usize::from(class).clamp(512, UDP_MAX);
        }
        at += n + 10 + rdlen as usize;
    }
    Ok(Question {
        id,
        labels,
        name: shown,
        qtype,
        qclass,
        udp_max,
    })
}

/// the udp size burner offers upstream for a guest that asked over tcp
pub const TCP_UPSTREAM: u16 = 4096;

/// a query burner sends upstream for a guest's question: its own id, RD,
/// the one question in class IN, and an EDNS record offering UDP_MAX with
/// no options. built from the labels alone
pub fn build_query(id: u16, labels: &[Vec<u8>], qtype: u16) -> Vec<u8> {
    build_query_for(id, labels, qtype, UDP_MAX as u16)
}

/// build_query, offering `udp` bytes in its EDNS record
pub fn build_query_for(id: u16, labels: &[Vec<u8>], qtype: u16, udp: u16) -> Vec<u8> {
    let mut v = Vec::with_capacity(32 + labels.iter().map(|l| l.len() + 1).sum::<usize>());
    v.extend(id.to_be_bytes());
    v.extend([0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1]);
    for l in labels {
        v.push(l.len() as u8);
        v.extend(l);
    }
    v.push(0);
    v.extend(qtype.to_be_bytes());
    v.extend([0, 1]);
    // OPT: the root name, type 41, the udp size as its class, no ttl, no data
    v.extend([0, 0, 41]);
    v.extend(udp.to_be_bytes());
    v.extend([0, 0, 0, 0, 0, 0]);
    v
}

/// an answer burner makes itself to a guest's question: the question as
/// the guest asked it, RD copied, RA set, `rcode`, and A records for each
/// address (ttl `ttl`), nothing else
pub fn build_answer(q: &Question, rd: bool, rcode: u8, a: &[Ipv4Addr], ttl: u32) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend(q.id.to_be_bytes());
    v.push(0x80 | if rd { 1 } else { 0 });
    v.push(0x80 | (rcode & 0xf));
    v.extend([0, 1]);
    v.extend((a.len() as u16).to_be_bytes());
    v.extend([0, 0, 0, 0]);
    for l in &q.labels {
        v.push(l.len() as u8);
        v.extend(l);
    }
    v.push(0);
    v.extend(q.qtype.to_be_bytes());
    v.extend(q.qclass.to_be_bytes());
    for ip in a {
        // the name: a pointer to the question's
        v.extend([0xc0, 12, 0, 1, 0, 1]);
        v.extend(ttl.to_be_bytes());
        v.extend([0, 4]);
        v.extend(ip.octets());
    }
    v
}

/// an answer to a message burner couldn't take as a question: the id when
/// there was one, QR, the rcode, nothing else
pub fn bare_answer(id: u16, rcode: u8) -> Vec<u8> {
    let mut v = id.to_be_bytes().to_vec();
    v.extend([0x80, 0x80 | (rcode & 0xf), 0, 0, 0, 0, 0, 0, 0, 0]);
    v
}

/// whether the RD bit is set in a message's header
pub fn rd(b: &[u8]) -> bool {
    b.get(2).is_some_and(|f| f & 1 != 0)
}

/// an upstream's answer for the guest: the guest's id put back, and when
/// it's longer than `max`, cut to the header and question with TC set, so
/// the guest asks again over tcp. None when it isn't the answer to `q`
/// under burner's id `ticket`
pub fn answer_for_guest(b: &[u8], ticket: u16, q: &Question, max: usize) -> Option<Vec<u8>> {
    let (id, _, qtype, end) = question(b, true).ok()?;
    if id != ticket || qtype != q.qtype || u16_at(b, end - 2).ok()? != 1 {
        return None;
    }
    // the same labels, ascii case aside: a resolver may echo 0x20 case back
    let mut l = HEADER;
    for want in &q.labels {
        let n = *b.get(l)? as usize;
        if !b.get(l + 1..l + 1 + n)?.eq_ignore_ascii_case(want) {
            return None;
        }
        l += 1 + n;
    }
    if *b.get(l)? != 0 {
        return None;
    }
    let mut v = if b.len() > max {
        let mut v = b[..end].to_vec();
        v[2] |= 0x02;
        v[6..12].fill(0);
        v
    } else {
        b.to_vec()
    };
    v[..2].copy_from_slice(&q.id.to_be_bytes());
    // and the question in the guest's own case: a resolver doing 0x20
    // checks it against what it sent. the same lengths, so nothing moves
    let mut l = HEADER;
    for want in &q.labels {
        v[l + 1..l + 1 + want.len()].copy_from_slice(want);
        l += 1 + want.len();
    }
    Some(v)
}

/// what an upstream's answer comes to with the addresses `bad` names taken
/// out of every section
#[derive(Debug, PartialEq, Eq)]
pub enum Scrub {
    /// nothing was taken out
    Clean,
    /// the same answer without those records, names written whole
    Stripped(Vec<u8>),
    /// every address in the answer section went: no name left to give
    Empty,
}

const MAX_SCRUB_RECORDS: usize = 512;

/// the name at `start` as wire bytes with no compression, and how many
/// bytes it took where it started
fn wire_name(b: &[u8], start: usize) -> R<(Vec<u8>, usize)> {
    let (mut at, mut used, mut hops) = (start, None, 0);
    let mut out = Vec::new();
    loop {
        let len = *b.get(at).ok_or(Malformed("cut off"))? as usize;
        match len & 0xc0 {
            0xc0 => {
                let ptr = (u16_at(b, at)? & 0x3fff) as usize;
                hops += 1;
                if ptr >= at || hops > MAX_HOPS {
                    return Err(Malformed("a bad compression pointer"));
                }
                if used.is_none() {
                    used = Some(at + 2 - start);
                }
                at = ptr;
                continue;
            }
            0 => {}
            _ => return Err(Malformed("an odd label type")),
        }
        if len == 0 {
            out.push(0);
            break;
        }
        if len > MAX_LABEL {
            return Err(Malformed("a label over 63 bytes"));
        }
        out.extend(b.get(at..at + 1 + len).ok_or(Malformed("cut off"))?);
        if out.len() >= MAX_NAME {
            return Err(Malformed("a name over 255 bytes"));
        }
        at += 1 + len;
    }
    Ok((out, used.unwrap_or_else(|| at + 1 - start)))
}

/// the types from before RFC 3597, whose names a server may have compressed
/// and that whole_record doesn't know how to write
const OLD_NAMED: [u16; 13] = [3, 4, 7, 8, 9, 14, 17, 18, 21, 24, 26, 30, 36];

/// one record with its names written whole, so what's taken out before it
/// can't leave a pointer pointing at the wrong place. every other type's data
/// has no compressed names (RFC 3597) and goes as it is. Err for one of
/// the old types it can't rewrite
fn whole_record(b: &[u8], at: usize, n: usize, rtype: u16, rd: usize, rdlen: usize) -> R<Vec<u8>> {
    let mut v = wire_name(b, at)?.0;
    v.extend(b.get(at + n..at + n + 8).ok_or(Malformed("cut off"))?);
    let data = &b[rd..rd + rdlen];
    let mut r = Vec::new();
    match rtype {
        1 | 16 | 28 | 33 | 41 => r.extend(data),
        2 | 5 | 12 | 39 => {
            let (w, c) = wire_name(b, rd)?;
            if c > rdlen {
                return Err(Malformed("a name past its record"));
            }
            r = w;
        }
        15 => {
            if rdlen < 3 {
                return Err(Malformed("a name past its record"));
            }
            let (w, c) = wire_name(b, rd + 2)?;
            if c + 2 > rdlen {
                return Err(Malformed("a name past its record"));
            }
            r.extend(&data[..2]);
            r.extend(w);
        }
        6 => {
            let (m, c1) = wire_name(b, rd)?;
            let (rn, c2) = wire_name(b, rd + c1)?;
            if rdlen != c1 + c2 + 20 {
                return Err(Malformed("an SOA that isn't one"));
            }
            r.extend(m);
            r.extend(rn);
            r.extend(&data[c1 + c2..]);
        }
        t if OLD_NAMED.contains(&t) => return Err(Malformed("a record type it can't rewrite")),
        _ => r.extend(data),
    }
    v.extend((r.len() as u16).to_be_bytes());
    v.extend(r);
    Ok(v)
}

/// an upstream's answer with every A and AAAA record `bad` says yes to taken
/// out, in the answer, authority and additional sections. what's left keeps
/// its order. when that was every address of the answer section, it's Empty:
/// a CNAME chain that ended in them leads nowhere. Err for a message that
/// doesn't walk whole
pub fn scrub(b: &[u8], bad: &dyn Fn(std::net::IpAddr) -> bool) -> R<Scrub> {
    let (_, _, _, q_end) = question(b, true)?;
    let counts = [u16_at(b, 6)?, u16_at(b, 8)?, u16_at(b, 10)?].map(usize::from);
    if counts.iter().sum::<usize>() > MAX_SCRUB_RECORDS {
        return Err(Malformed("too many records"));
    }
    struct Rec {
        section: usize,
        at: usize,
        n: usize,
        rtype: u16,
        rd: usize,
        rdlen: usize,
        gone: bool,
    }
    let mut recs = Vec::new();
    let mut at = q_end;
    let (mut any, mut answer_addr_left, mut answer_addr_gone) = (false, false, false);
    for (section, &count) in counts.iter().enumerate() {
        for _ in 0..count {
            let (_, n) = name(b, at)?;
            let rtype = u16_at(b, at + n)?;
            let rdlen = u16_at(b, at + n + 8)? as usize;
            let rd = at + n + 10;
            let data = b.get(rd..rd + rdlen).ok_or(Malformed("cut off"))?;
            let ip = match (rtype, rdlen) {
                (1, 4) => Some(std::net::IpAddr::from([data[0], data[1], data[2], data[3]])),
                (28, 16) => {
                    let mut o = [0u8; 16];
                    o.copy_from_slice(data);
                    Some(std::net::IpAddr::from(o))
                }
                _ => None,
            };
            let gone = ip.is_some_and(bad);
            if ip.is_some() && section == 0 {
                if gone {
                    answer_addr_gone = true;
                } else {
                    answer_addr_left = true;
                }
            }
            any |= gone;
            recs.push(Rec {
                section,
                at,
                n,
                rtype,
                rd,
                rdlen,
                gone,
            });
            at = rd + rdlen;
        }
    }
    if !any {
        return Ok(Scrub::Clean);
    }
    if answer_addr_gone && !answer_addr_left {
        return Ok(Scrub::Empty);
    }
    let mut body = Vec::new();
    let mut kept = [0u16; 3];
    for r in recs.iter().filter(|r| !r.gone) {
        body.extend(whole_record(b, r.at, r.n, r.rtype, r.rd, r.rdlen)?);
        kept[r.section] += 1;
    }
    let mut v = b[..HEADER].to_vec();
    // what's left isn't what the signatures were made over
    v[3] &= !0x20;
    v[4..6].copy_from_slice(&1u16.to_be_bytes());
    for (i, k) in kept.iter().enumerate() {
        v[6 + 2 * i..8 + 2 * i].copy_from_slice(&k.to_be_bytes());
    }
    v.extend(&b[HEADER..q_end]);
    v.extend(body);
    if v.len() > 65535 {
        return Err(Malformed("too long"));
    }
    Ok(Scrub::Stripped(v))
}

/// a kept answer served `secs` after it came: each record's ttl less
/// `secs`, never under 0, and an authority SOA's minimum too, since a
/// negative answer lives for the lower of the two. OPT's ttl field is its
/// flags and stays. None when it doesn't walk whole
pub fn aged(b: &[u8], secs: u32) -> Option<Vec<u8>> {
    let (_, _, _, mut at) = question(b, true).ok()?;
    let an = u16_at(b, 6).ok()? as usize;
    let ns = u16_at(b, 8).ok()? as usize;
    let ar = u16_at(b, 10).ok()? as usize;
    let mut v = b.to_vec();
    for i in 0..an + ns + ar {
        let (_, n) = name(b, at).ok()?;
        let rtype = u16_at(b, at + n).ok()?;
        let rdlen = u16_at(b, at + n + 8).ok()? as usize;
        let rd = at + n + 10;
        b.get(rd..rd + rdlen)?;
        if rtype != 41 {
            less(&mut v, at + n + 4, secs);
            if rtype == 6 && (an..an + ns).contains(&i) && rdlen >= 20 {
                less(&mut v, rd + rdlen - 4, secs);
            }
        }
        at = rd + rdlen;
    }
    Some(v)
}

/// the u32 ttl at `at`, `secs` less. one with the top bit set reads as 0
fn less(v: &mut [u8], at: usize, secs: u32) {
    let t = u32::from_be_bytes([v[at], v[at + 1], v[at + 2], v[at + 3]]);
    let t = if t > i32::MAX as u32 { 0 } else { t };
    v[at..at + 4].copy_from_slice(&t.saturating_sub(secs).to_be_bytes());
}

/// how long an upstream's answer may be served again from a cache: the
/// lowest ttl among its answer and authority records, and for a negative
/// answer its SOA's minimum too. None for anything that isn't a whole
/// NOERROR or NXDOMAIN answer with at least one record to take a ttl from
pub fn cache_ttl(b: &[u8]) -> Option<u32> {
    let (_, _, _, mut at) = question(b, true).ok()?;
    let flags = u16_at(b, 2).ok()?;
    // TC: a cut answer is no answer to keep
    if flags & 0x0200 != 0 || !matches!(flags & 0xf, 0 | 3) {
        return None;
    }
    let an = u16_at(b, 6).ok()? as usize;
    let ns = u16_at(b, 8).ok()? as usize;
    if an + ns == 0 || an + ns > 2 * MAX_RECORDS {
        return None;
    }
    let mut ttl = u32::MAX;
    for _ in 0..an + ns {
        let (_, n) = name(b, at).ok()?;
        let rtype = u16_at(b, at + n).ok()?;
        let t =
            u32::from(u16_at(b, at + n + 4).ok()?) << 16 | u32::from(u16_at(b, at + n + 6).ok()?);
        let rdlen = u16_at(b, at + n + 8).ok()? as usize;
        let rd = at + n + 10;
        let data = b.get(rd..rd + rdlen)?;
        // a ttl with the top bit set reads as 0 (rfc 2181)
        ttl = ttl.min(if t > i32::MAX as u32 { 0 } else { t });
        if rtype == 6 && rdlen >= 20 {
            let m = &data[rdlen - 4..];
            ttl = ttl.min(u32::from_be_bytes([m[0], m[1], m[2], m[3]]));
        }
        at = rd + rdlen;
    }
    Some(ttl)
}

pub fn qtype_name(t: u16) -> String {
    match t {
        1 => "A".into(),
        2 => "NS".into(),
        5 => "CNAME".into(),
        6 => "SOA".into(),
        12 => "PTR".into(),
        15 => "MX".into(),
        16 => "TXT".into(),
        28 => "AAAA".into(),
        33 => "SRV".into(),
        64 => "SVCB".into(),
        65 => "HTTPS".into(),
        255 => "ANY".into(),
        t => format!("TYPE{t}"),
    }
}

pub fn rcode_name(r: u8) -> String {
    match r {
        0 => "NOERROR".into(),
        1 => "FORMERR".into(),
        2 => "SERVFAIL".into(),
        3 => "NXDOMAIN".into(),
        4 => "NOTIMP".into(),
        5 => "REFUSED".into(),
        r => format!("RCODE{r}"),
    }
}

/// a name as parse_* write it: what the parent checks again before showing one
pub fn shown_name_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_NAME * 4
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.\\".contains(&c))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn wire(name: &str) -> Vec<u8> {
        let mut v = Vec::new();
        for l in name.split('.').filter(|l| !l.is_empty()) {
            v.push(l.len() as u8);
            v.extend_from_slice(l.as_bytes());
        }
        v.push(0);
        v
    }

    pub(crate) fn query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
        let mut v = vec![
            (id >> 8) as u8,
            id as u8,
            0x01,
            0x00,
            0,
            1,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        v.extend(wire(name));
        v.extend([(qtype >> 8) as u8, qtype as u8, 0, 1]);
        v
    }

    /// a response to query(): a CNAME pointing back at the question, then As
    pub(crate) fn response(id: u16, name: &str, ips: &[[u8; 4]]) -> Vec<u8> {
        let mut v = query(id, name, 1);
        v[2] = 0x81;
        v[3] = 0x80;
        let n = ips.len() as u16 + 1;
        v[6] = (n >> 8) as u8;
        v[7] = n as u8;
        // cname: name is a pointer to the question, rdata "cdn" + pointer
        v.extend([
            0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 6, 3, b'c', b'd', b'n', 0xc0, 12,
        ]);
        let cname_at = v.len() - 6;
        for ip in ips {
            v.extend([0xc0, cname_at as u8, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
            v.extend(ip);
        }
        v
    }

    #[test]
    fn queries() {
        let q = parse_query(&query(0x1234, "pypi.org", 1)).unwrap();
        assert_eq!(
            q,
            Query {
                id: 0x1234,
                name: "pypi.org".into(),
                qtype: 1
            }
        );
        assert_eq!(parse_query(&query(1, ".", 2)).unwrap().name, ".");
        assert_eq!(qtype_name(28), "AAAA");
        assert_eq!(qtype_name(999), "TYPE999");
    }

    #[test]
    fn answers() {
        let r = parse_response(&response(
            7,
            "files.pythonhosted.org",
            &[[151, 101, 1, 63], [151, 101, 65, 63]],
        ))
        .unwrap();
        assert_eq!(r.name, "files.pythonhosted.org");
        assert_eq!(rcode_name(r.rcode), "NOERROR");
        assert_eq!(
            r.records,
            vec![
                Data::Cname("cdn.files.pythonhosted.org".into()),
                Data::A(Ipv4Addr::new(151, 101, 1, 63)),
                Data::A(Ipv4Addr::new(151, 101, 65, 63)),
            ]
        );
        assert!(!r.truncated);
        // a query is not an answer, and the other way round
        assert!(parse_response(&query(1, "a.b", 1)).is_err());
        assert!(parse_query(&response(1, "a.b", &[])).is_err());
    }

    #[test]
    fn cut_off_anywhere() {
        let full = response(9, "example.com", &[[1, 2, 3, 4], [5, 6, 7, 8]]);
        for n in 0..full.len() {
            // never a panic; past the question it's a truncated answer
            if let Ok(r) = parse_response(&full[..n]) {
                assert!(r.truncated, "{n}");
                assert!(r.records.len() <= 2);
            }
            let _ = parse_query(&full[..n]);
        }
    }

    #[test]
    fn pointers() {
        let mut r = response(1, "a.b", &[[1, 1, 1, 1]]);
        // the cname's pointer now points at itself
        let at = r.len() - 16 - 2;
        r[at] = 0xc0;
        r[at + 1] = at as u8;
        assert_eq!(
            parse_response(&r),
            Err(Malformed("a compression pointer that doesn't point back"))
        );
        // a pointer forward
        let mut r = response(1, "a.b", &[[1, 1, 1, 1]]);
        let at = r.len() - 16 - 2;
        r[at + 1] = 200;
        assert!(parse_response(&r).is_err());
        // a question may not be compressed at all
        let mut q = query(1, "a.b", 1);
        q[12] = 0xc0;
        q[13] = 0;
        assert!(parse_query(&q).is_err());
        // a chain of backward pointers longer than 16, hidden in the rdata
        // of a record of a type nobody reads
        let mut v = query(1, "x", 1);
        v[2] = 0x81;
        v[7] = 2;
        v.extend([0xc0, 12, 0, 99, 0, 1, 0, 0, 0, 1, 0, 42]);
        let base = v.len();
        v.extend([0xc0, 12]);
        for i in 0..20 {
            v.extend([0xc0, (base + 2 * i) as u8]);
        }
        let last = v.len() - 2;
        v.extend([
            0xc0, last as u8, 0, 5, 0, 1, 0, 0, 0, 1, 0, 2, 0xc0, last as u8,
        ]);
        assert_eq!(
            parse_response(&v),
            Err(Malformed("too many compression pointers"))
        );
    }

    #[test]
    fn sizes() {
        let l63 = "a".repeat(63);
        assert!(parse_query(&query(1, &l63, 1)).is_ok());
        let mut q = query(1, "x", 1);
        q[12] = 64;
        assert!(parse_query(&q).is_err(), "64-byte label");
        let long = [l63.as_str(); 4].join(".");
        assert!(parse_query(&query(1, &long, 1)).is_err(), "256-byte name");
        let ok = format!("{}.{}", [l63.as_str(); 3].join("."), "a".repeat(61));
        assert!(parse_query(&query(1, &ok, 1)).is_ok(), "255-byte name");
        for qd in [0u8, 2] {
            let mut q = query(1, "a.b", 1);
            q[5] = qd;
            assert_eq!(parse_query(&q), Err(Malformed("not exactly one question")));
        }
        // more than 16 records: only 16 read
        let ips: Vec<[u8; 4]> = (0..40).map(|i| [10, 0, 0, i]).collect();
        let r = parse_response(&response(1, "a.b", &ips)).unwrap();
        assert_eq!(r.records.len(), MAX_RECORDS);
    }

    #[test]
    fn random_bytes_never_panic() {
        let mut x: u64 = 0x9e3779b97f4a7c15;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let seed = response(3, "a.example", &[[1, 2, 3, 4]]);
        for _ in 0..20_000 {
            // flip a few bytes of a real answer, or make one up entirely
            let mut b = if next() % 2 == 0 {
                seed.clone()
            } else {
                (0..(next() % 80) as usize).map(|_| next() as u8).collect()
            };
            for _ in 0..(next() % 6) {
                if !b.is_empty() {
                    let i = next() as usize % b.len();
                    b[i] = next() as u8;
                }
            }
            if let Ok(a) = parse_response(&b) {
                assert!(a.records.len() <= MAX_RECORDS);
                assert!(shown_name_ok(&a.name));
            }
            if let Ok(q) = parse_query(&b) {
                assert!(shown_name_ok(&q.name));
            }
        }
    }

    #[test]
    fn questions_rebuilt() {
        // a query with the guest's own options, cookie and junk after it
        let mut q = query(0xbeef, "Pypi.org", 28);
        q[11] = 1;
        q.extend([0, 0, 41, 0x10, 0x00, 0, 0, 0, 0, 0, 12]);
        q.extend([0, 8, 0, 8, 0, 1, 24, 0, 10, 1, 2, 3]);
        q.extend(b"trailing junk");
        let g = parse_question(&q).unwrap();
        assert_eq!(g.id, 0xbeef);
        assert_eq!(g.labels, vec![b"Pypi".to_vec(), b"org".to_vec()]);
        assert_eq!(
            (g.name.as_str(), g.qtype, g.qclass, g.udp_max),
            ("Pypi.org", 28, 1, 1232)
        );
        let up = build_query(0x1111, &g.labels, g.qtype);
        // nothing of the guest's past its labels and type: burner's id, RD,
        // one question, one empty OPT
        let mut want = query(0x1111, "Pypi.org", 28);
        want[11] = 1;
        want.extend([0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(up, want);
        let back = parse_question(&up).unwrap();
        assert_eq!(
            (back.labels, back.qtype, back.udp_max),
            (g.labels.clone(), 28, 1232)
        );
        // no EDNS: 512. a tiny offer is 512 too
        assert_eq!(parse_question(&query(1, "a.b", 1)).unwrap().udp_max, 512);
        let mut small = query(1, "a.b", 1);
        small[11] = 1;
        small.extend([0, 0, 41, 0, 100, 0, 0, 0, 0, 0, 0]);
        assert_eq!(parse_question(&small).unwrap().udp_max, 512);
        // what it won't take
        let mut r = query(5, "a.b", 1);
        r[2] |= 0x80;
        assert_eq!(parse_question(&r), Err((Some(5), Refusal::Format)));
        let mut op = query(6, "a.b", 1);
        op[2] |= 2 << 3;
        assert_eq!(parse_question(&op), Err((Some(6), Refusal::Opcode)));
        assert_eq!(parse_question(b"x"), Err((None, Refusal::Format)));
        assert_eq!(
            parse_question(b"\x00\x07\x01\x00garbage"),
            Err((Some(7), Refusal::Format))
        );
    }

    #[test]
    fn every_label_byte_round_trips() {
        for c in 0..=255u8 {
            let labels = vec![vec![b'a', c, b'z'], vec![c; 63]];
            let q = parse_question(&build_query(1, &labels, 16)).unwrap();
            assert_eq!(q.labels, labels, "{c}");
            assert!(shown_name_ok(&q.name));
        }
    }

    #[test]
    fn answers_for_the_guest() {
        let g = parse_question(&query(0x4242, "github.com", 1)).unwrap();
        let mut up = response(0x0101, "GitHub.com", &[[140, 82, 112, 3]]);
        let a = answer_for_guest(&up, 0x0101, &g, 512).unwrap();
        assert_eq!(&a[..2], &[0x42, 0x42]);
        // the question as the guest asked it, the rest as upstream sent it
        let qend = query(0, "github.com", 1).len();
        assert_eq!(&a[12..qend], &query(0x4242, "github.com", 1)[12..]);
        assert_eq!(&a[2..12], &up[2..12]);
        assert_eq!(&a[qend..], &up[qend..]);
        assert_eq!(parse_response(&a).unwrap().records.len(), 2);
        // another ticket, another name, another type: not ours
        assert!(answer_for_guest(&up, 0x0102, &g, 512).is_none());
        assert!(answer_for_guest(&response(0x0101, "github.org", &[]), 0x0101, &g, 512).is_none());
        up[12 + 12] = 0;
        let g2 = parse_question(&query(1, "github.com", 28)).unwrap();
        assert!(answer_for_guest(&response(0x0101, "github.com", &[]), 0x0101, &g2, 512).is_none());
        // too big: cut to the question, TC set
        let ips: Vec<[u8; 4]> = (0..40).map(|i| [10, 0, 0, i]).collect();
        let big = response(9, "github.com", &ips);
        let cut = answer_for_guest(&big, 9, &g, 512).unwrap();
        assert!(cut.len() < 512 && cut[2] & 0x02 != 0);
        let r = parse_response(&cut).unwrap();
        assert!(r.records.is_empty() && r.name == "github.com");
        assert_eq!(
            answer_for_guest(&big, 9, &g, 4096).unwrap().len(),
            big.len()
        );
    }

    /// each record's ttl, in order, OPT's left out, and right after an
    /// authority SOA's its minimum
    pub(crate) fn ttls(b: &[u8]) -> Vec<u32> {
        let (_, _, _, mut at) = question(b, true).unwrap();
        let an = u16_at(b, 6).unwrap() as usize;
        let ns = u16_at(b, 8).unwrap() as usize;
        let ar = u16_at(b, 10).unwrap() as usize;
        let u32_at = |at: usize| u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);
        let mut out = Vec::new();
        for i in 0..an + ns + ar {
            let (_, n) = name(b, at).unwrap();
            let rtype = u16_at(b, at + n).unwrap();
            let rdlen = u16_at(b, at + n + 8).unwrap() as usize;
            let rd = at + n + 10;
            if rtype != 41 {
                out.push(u32_at(at + n + 4));
                if rtype == 6 && (an..an + ns).contains(&i) {
                    out.push(u32_at(rd + rdlen - 4));
                }
            }
            at = rd + rdlen;
        }
        out
    }

    #[test]
    fn aged_answers() {
        let mut a = response(1, "a.example", &[[1, 2, 3, 4]]);
        // an OPT record after: its ttl field is flags (DO set), never aged
        a[11] = 1;
        a.extend([0, 0, 41, 0x04, 0xd0, 0, 0, 0x80, 0, 0, 0]);
        assert_eq!(ttls(&a), [60, 60]);
        let v = aged(&a, 59).unwrap();
        assert_eq!(ttls(&v), [1, 1]);
        assert_eq!(&v[v.len() - 11..], &a[a.len() - 11..]);
        // never under 0, and a ttl with the top bit set reads as 0
        assert_eq!(ttls(&aged(&a, 61).unwrap()), [0, 0]);
        let n = a.len() - 11;
        a[n - 10..n - 6].copy_from_slice(&0x8000_0001u32.to_be_bytes());
        assert_eq!(ttls(&aged(&a, 0).unwrap()), [60, 0]);
        // one it can't walk whole isn't served
        assert!(aged(&a[..a.len() - 3], 1).is_none());
        assert!(aged(&query(1, "a.example", 1), 1).is_none());
    }

    #[test]
    fn answers_burner_makes() {
        let g = parse_question(&query(7, "x.example", 1)).unwrap();
        let a = build_answer(&g, true, 0, &[Ipv4Addr::new(172, 29, 217, 1)], 5);
        let r = parse_response(&a).unwrap();
        assert_eq!((r.id, r.rcode, r.name.as_str()), (7, 0, "x.example"));
        assert_eq!(r.records, vec![Data::A(Ipv4Addr::new(172, 29, 217, 1))]);
        let none = parse_response(&build_answer(&g, false, 3, &[], 5)).unwrap();
        assert_eq!((none.rcode, none.records.len()), (3, 0));
        let b = bare_answer(9, 1);
        assert_eq!((b[2] & 0x80, b[3] & 0xf, b.len()), (0x80, 1, 12));
    }

    #[test]
    fn every_byte_escaped() {
        for c in 0..=255u8 {
            let mut q = query(1, "ab", 1);
            q[14] = c;
            let name = parse_query(&q).unwrap().name;
            assert!(shown_name_ok(&name), "{c}: {name:?}");
            if c.is_ascii_alphanumeric() || c == b'-' || c == b'_' {
                assert_eq!(name, format!("a{}", c as char));
            } else {
                assert_eq!(name, format!("a\\{c:03}"));
            }
        }
        assert!(!shown_name_ok("a\nb"));
        assert!(!shown_name_ok("\u{1b}[31m"));
        assert!(!shown_name_ok(""));
    }

    /// a record for `reply`
    pub(crate) enum Rr<'a> {
        A([u8; 4]),
        Aaaa(&'a str),
        /// the next name in a chain: its owner is the last one's target, its
        /// target "<label>.<the question>" with a pointer for the rest
        Cname(&'a str),
        /// a type and its data as they are
        Raw(u16, &'a [u8]),
    }

    /// a response to `name` A with the three sections, names compressed the
    /// way servers do it
    pub(crate) fn reply(id: u16, name: &str, an: &[Rr], ns: &[Rr], ar: &[Rr]) -> Vec<u8> {
        let mut v = query(id, name, 1);
        v[2] = 0x81;
        v[3] = 0x80;
        for (i, s) in [an, ns, ar].iter().enumerate() {
            v[6 + 2 * i..8 + 2 * i].copy_from_slice(&(s.len() as u16).to_be_bytes());
        }
        let mut owner = 12u16;
        for r in an.iter().chain(ns).chain(ar) {
            v.extend((0xc000 | owner).to_be_bytes());
            match r {
                Rr::A(ip) => {
                    v.extend([0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
                    v.extend(ip);
                }
                Rr::Aaaa(a) => {
                    v.extend([0, 28, 0, 1, 0, 0, 0, 60, 0, 16]);
                    v.extend(a.parse::<Ipv6Addr>().unwrap().octets());
                }
                Rr::Raw(t, d) => {
                    v.extend(t.to_be_bytes());
                    v.extend([0, 1, 0, 0, 0, 60]);
                    v.extend((d.len() as u16).to_be_bytes());
                    v.extend(*d);
                }
                Rr::Cname(l) => {
                    v.extend([0, 5, 0, 1, 0, 0, 0, 60]);
                    v.extend((l.len() as u16 + 3).to_be_bytes());
                    owner = v.len() as u16;
                    v.push(l.len() as u8);
                    v.extend(l.bytes());
                    v.extend([0xc0, 12]);
                }
            }
        }
        v
    }

    fn private4(ip: std::net::IpAddr) -> bool {
        matches!(ip, std::net::IpAddr::V4(a) if a.octets()[0] == 10)
    }

    #[test]
    fn scrub_takes_out_only_what_it_is_told_to() {
        // nothing to take out: the answer as it came
        let a = reply(7, "a.example", &[Rr::A([8, 8, 8, 8])], &[], &[]);
        assert_eq!(scrub(&a, &private4), Ok(Scrub::Clean));
        // every address of the answer gone: no answer left
        let a = reply(
            7,
            "a.example",
            &[Rr::A([10, 0, 0, 1]), Rr::A([10, 0, 0, 2])],
            &[],
            &[],
        );
        assert_eq!(scrub(&a, &private4), Ok(Scrub::Empty));
        // a chain that ends in one
        let a = reply(
            7,
            "a.example",
            &[Rr::Cname("x"), Rr::A([10, 0, 0, 1])],
            &[],
            &[],
        );
        assert_eq!(scrub(&a, &private4), Ok(Scrub::Empty));
        // some left: the public ones, the cname chain after a removed record
        // still points where it did
        let a = reply(
            7,
            "a.example",
            &[
                Rr::A([10, 0, 0, 1]),
                Rr::Cname("x"),
                Rr::A([8, 8, 8, 8]),
                Rr::Cname("y"),
                Rr::A([10, 0, 0, 2]),
            ],
            &[],
            &[],
        );
        let Ok(Scrub::Stripped(v)) = scrub(&a, &private4) else {
            panic!()
        };
        let r = parse_response(&v).unwrap();
        assert_eq!(
            r.records,
            [
                Data::Cname("x.a.example".into()),
                Data::A(Ipv4Addr::new(8, 8, 8, 8)),
                Data::Cname("y.a.example".into()),
            ]
        );
        assert_eq!((r.id, r.rcode, r.name.as_str()), (7, 0, "a.example"));
        // and what's left walks whole
        assert_eq!(scrub(&v, &|_| false), Ok(Scrub::Clean));
        // an address in the additional section goes without taking the
        // answer with it
        let a = reply(
            7,
            "a.example",
            &[Rr::A([8, 8, 8, 8])],
            &[],
            &[Rr::A([10, 1, 1, 1])],
        );
        let Ok(Scrub::Stripped(v)) = scrub(&a, &private4) else {
            panic!()
        };
        assert_eq!(v[10..12], [0, 0]);
        assert_eq!(
            parse_response(&v).unwrap().records,
            [Data::A(Ipv4Addr::new(8, 8, 8, 8))]
        );
        // a message that doesn't walk whole is no answer
        assert!(scrub(&a[..a.len() - 2], &private4).is_err());
    }

    #[test]
    fn scrub_keeps_the_types_it_doesnt_look_into() {
        // an https record, a txt one and an authenticated answer, with a
        // private address in the additional section
        let https = [0, 1, 0, 1, 0, 0, 2, 0, 1, 0xc0, 0x0c];
        let mut a = reply(
            7,
            "a.example",
            &[
                Rr::Raw(65, &https),
                Rr::Raw(16, b"\x03abc"),
                Rr::A([8, 8, 8, 8]),
            ],
            &[],
            &[Rr::A([10, 1, 1, 1])],
        );
        a[3] |= 0x20;
        let Ok(Scrub::Stripped(v)) = scrub(&a, &private4) else {
            panic!()
        };
        assert_eq!(
            (v[6..8].to_vec(), v[10..12].to_vec()),
            (vec![0, 3], vec![0, 0])
        );
        assert!(v.windows(https.len()).any(|w| w == https));
        assert_eq!(
            v[3] & 0x20,
            0,
            "the AD bit stays set on an answer that was changed"
        );
        assert_eq!(scrub(&v, &|_| false), Ok(Scrub::Clean));
        // an old type whose names it can't write over is an error, not an
        // answer with the record gone
        let a = reply(
            7,
            "a.example",
            &[Rr::Raw(7, &[0xc0, 12]), Rr::A([8, 8, 8, 8])],
            &[],
            &[Rr::A([10, 1, 1, 1])],
        );
        assert!(scrub(&a, &private4).is_err());
    }
}
