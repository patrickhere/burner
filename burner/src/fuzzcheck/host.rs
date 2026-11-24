//! the host side's fuzz checks: what burner run, the -H client and the
//! network log's producers parse

use std::io::Cursor;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use serde_json::Value;

use super::Check;
use crate::config::Config;
use crate::net::Mode;
use crate::netlog::{self, Collector, DnsInfo, Event, FILE_CAP, Kind, LINE_CAP, NetCounts, NetLog};
use crate::netmodel::{Model, Platform, Verdict};
use crate::output::{Screen, TermFilter, TtyEscape, escape_controls, escape_for};
use crate::remote::frame::Frames;
use crate::result::{self, Layout, Meta, accept_meta};
use crate::run::console::{HaltLine, Markers, Splitter};

pub const TARGETS: &[(&str, Check)] = &[
    ("meta_json", meta_json),
    ("result_tar", result_tar),
    ("result_clean", result_clean),
    ("term_filter", term_filter),
    ("tty_escape", tty_escape),
    ("console_markers", console_markers),
    ("halt_line", halt_line),
    ("dns", dns),
    ("nflog_batch", nflog_batch),
    ("producer_lines", producer_lines),
    ("remote_frames", remote_frames),
    ("remote_envelope", remote_envelope),
    ("macnet_classify", macnet_classify),
    ("resolver", resolver),
    ("fake_dns", fake_dns),
    ("http_request", http_request),
    ("client_hello", client_hello),
    ("fake_session", fake_session),
    ("fake_tls", fake_tls),
];

/// the parser child's answer on stdout, as the parent reads it: at most 64K
/// of utf-8, anything else is already an error there
pub fn meta_json(data: &[u8]) {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    if s.len() > 64 << 10 {
        return;
    }
    let Ok(m) = accept_meta(s) else {
        return;
    };
    if let Some(rc) = m.rc {
        assert!((0..=255).contains(&rc), "rc {rc}");
        assert!(!m.fatal, "fatal with an rc");
    } else {
        assert!(m.fatal, "no rc and not fatal");
    }
    if let Some(p) = &m.problem {
        assert!(p.chars().count() <= 300 && !p.chars().any(char::is_control));
    }
    for w in [&m.fail, &m.ended].into_iter().flatten() {
        assert!(w.len() <= 16 && w.bytes().all(|b| b.is_ascii_lowercase()));
    }
}

/// a raw tar header's size field, read the way prescan reads it
fn octal(f: &[u8]) -> Option<u64> {
    let s = std::str::from_utf8(f)
        .ok()?
        .trim_matches(|c| c == ' ' || c == '\0');
    if s.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(s, 8).ok()
}

/// where prescan finds headers in a tar it took: each member's header, the
/// size field saying how far the next one is
fn header_starts(data: &[u8]) -> Vec<u64> {
    let (mut off, mut v) = (0usize, Vec::new());
    while off + 512 <= data.len() {
        let h = &data[off..off + 512];
        if h.iter().all(|&b| b == 0) {
            break;
        }
        v.push(off as u64);
        let size = octal(&h[124..136]).expect("prescan took this size") as usize;
        off += 512 + size.div_ceil(512) * 512;
    }
    v
}

/// one member of a tar burner wrote
#[derive(Debug, PartialEq)]
struct Member {
    name: String,
    dir: bool,
    body: Vec<u8>,
}

/// a tar the parser wrote, read back: only regular files and directories,
/// named rc, log.txt, out or out/..., every part plain, no links, no pax
/// records, under the size cap. the raw headers are 0, 5 and the GNU long
/// names the tar crate writes for names past 100 bytes
fn clean_members(tar_bytes: &[u8]) -> Vec<Member> {
    let mut off = 0;
    while off + 512 <= tar_bytes.len() {
        let h = &tar_bytes[off..off + 512];
        if h.iter().all(|&b| b == 0) {
            break;
        }
        assert!(matches!(h[156], b'0' | b'5' | b'L'), "type {:?}", h[156]);
        let size = octal(&h[124..136]).expect("a size the tar crate wrote") as usize;
        off += 512 + size.div_ceil(512) * 512;
    }
    let mut ar = tar::Archive::new(Cursor::new(tar_bytes));
    let (mut v, mut total) = (Vec::new(), 0u64);
    for e in ar.entries().expect("a tar the tar crate wrote") {
        let mut e = e.expect("a member the tar crate wrote");
        let kind = e.header().entry_type();
        assert!(kind.is_file() || kind.is_dir(), "{kind:?}");
        let path = e.path().expect("a path").into_owned();
        assert!(
            path.components()
                .all(|c| matches!(c, std::path::Component::Normal(_))),
            "{path:?}"
        );
        let name = path
            .to_str()
            .expect("utf-8, as clean_name wants")
            .to_string();
        assert!(
            name == "rc" || name == "log.txt" || name == "out" || name.starts_with("out/"),
            "{name}"
        );
        assert!(!kind.is_dir() || name == "out" || name.starts_with("out/"));
        let mut body = Vec::new();
        std::io::Read::read_to_end(&mut e, &mut body).expect("its body");
        total += body.len() as u64;
        v.push(Member {
            name,
            dir: kind.is_dir(),
            body,
        });
    }
    assert!(total <= result::RESULT_SIZE + (4 << 20));
    v
}

/// walk a tar as `layout`, with a clean tar written. None when the parser
/// refuses it, as the run would
fn walk(data: &[u8], layout: Layout) -> Option<(Vec<u8>, Vec<u8>, Meta)> {
    let mut src = Cursor::new(data);
    result::prescan(&mut src, data.len() as u64).ok()?;
    let starts = header_starts(data);
    // every member the tar crate reads starts at a header prescan saw: the
    // two never disagree on where one ends
    let mut ar = tar::Archive::new(Cursor::new(data));
    if let Ok(entries) = ar.entries() {
        for e in entries {
            let Ok(e) = e else { break };
            assert!(
                starts.contains(&e.raw_header_position()),
                "a member at {} prescan never saw",
                e.raw_header_position()
            );
        }
    }
    let (mut log, mut meta) = (Vec::new(), Meta::default());
    let mut b = tar::Builder::new(Vec::new());
    let logs = result::Logs {
        log: &mut log,
        err: std::io::sink(),
        tar_err: false,
    };
    result::walk_layout(Cursor::new(data), logs, Some(&mut b), &mut meta, layout).ok()?;
    Some((b.into_inner().expect("a Vec takes it"), log, meta))
}

/// the rc member, when the clean tar has one, matches what the parser read
fn rc_member_matches(m: &[Member], meta: &Meta) {
    match m.iter().find(|m| m.name == "rc") {
        Some(rc) => assert_eq!(
            Some(format!("{}\n", meta.rc.expect("an rc member means an rc"))),
            String::from_utf8(rc.body.clone()).ok()
        ),
        None => assert!(meta.rc.is_none()),
    }
}

/// what the -H client does with a clean tar: parse it again, as Clean. it
/// comes out the same, but for an rc out of range (the guest's words, which
/// accept_meta refuses either way)
fn rechecks_the_same(clean: &[u8], first: &[Member], meta: &Meta) {
    let (again, log, meta2) =
        walk(clean, Layout::Clean).expect("the client takes what the parser wrote");
    let second = clean_members(&again);
    let keep = |v: &[Member]| -> Vec<(String, bool, usize)> {
        v.iter()
            .filter(|m| m.name != "rc" || meta.rc.is_some_and(|rc| (0..=255).contains(&rc)))
            .map(|m| (m.name.clone(), m.dir, m.body.len()))
            .collect()
    };
    assert_eq!(keep(first), keep(&second));
    let log1 = first.iter().find(|m| m.name == "log.txt").map(|m| &m.body);
    assert_eq!(log1.map_or(&[][..], |b| b.as_slice()), log.as_slice());
    if meta.rc.is_some_and(|rc| (0..=255).contains(&rc)) {
        assert_eq!(meta.rc, meta2.rc);
    }
}

/// a guest's result disk, as the parser child reads it. what it writes is a
/// clean tar the client takes again unchanged
pub fn result_tar(data: &[u8]) {
    let Some((clean, log, meta)) = walk(data, Layout::Guest) else {
        return;
    };
    let m = clean_members(&clean);
    assert!(log.len() as u64 <= result::LOG_CAP);
    let log_member = m.iter().find(|m| m.name == "log.txt");
    assert_eq!(
        log_member.map_or(&[][..], |m| m.body.as_slice()),
        log.as_slice()
    );
    rc_member_matches(&m, &meta);
    rechecks_the_same(&clean, &m, &meta);
}

/// a clean tar from a far end, as the -H client reads it
pub fn result_clean(data: &[u8]) {
    let Some((clean, _, meta)) = walk(data, Layout::Clean) else {
        return;
    };
    let m = clean_members(&clean);
    rc_member_matches(&m, &meta);
    rechecks_the_same(&clean, &m, &meta);
}

/// the first byte says how many cut points follow (at most 7), each a byte
/// scaled to what's left: that's fed whole, and fed in those pieces
fn cuts(data: &[u8]) -> (Vec<&[u8]>, &[u8]) {
    let Some((&n, rest)) = data.split_first() else {
        return (Vec::new(), data);
    };
    let n = (n as usize % 8).min(rest.len());
    let (c, body) = rest.split_at(n);
    let mut at: Vec<usize> = c.iter().map(|&b| b as usize * body.len() / 255).collect();
    at.sort_unstable();
    let mut pieces = Vec::new();
    let mut from = 0;
    for a in at.into_iter().chain([body.len()]) {
        pieces.push(&body[from..a]);
        from = a;
    }
    (pieces, body)
}

/// what a terminal could do with bytes the filter let out, read without the
/// filter's own code: text, the few controls it keeps, and only the
/// sequences its allowlist names. no OSC, DCS, APC, PM or SOS ever, no C1
/// control in any form, no query, nothing unfinished
fn terminal_safe(out: &[u8], ascii: bool) {
    let text = std::str::from_utf8(out).expect("the filter only lets whole utf-8 out");
    for c in text.chars() {
        assert!(!('\u{80}'..='\u{9f}').contains(&c), "C1 {c:?}");
        assert!(!ascii || c.is_ascii(), "{c:?} on an ascii terminal");
    }
    const MODES: &[u32] = &[1, 7, 12, 25, 1048, 1049, 2004];
    let mut i = 0;
    while i < out.len() {
        let b = out[i];
        i += 1;
        if b == 0x7f {
            panic!("DEL let out");
        }
        if b >= 0x20 {
            continue;
        }
        if b != 0x1b {
            assert!(b"\t\n\x0b\x0c\r\x08\x07".contains(&b), "control {b:#x}");
            continue;
        }
        let next = *out.get(i).expect("a lone ESC at the end");
        i += 1;
        match next {
            b'7' | b'8' | b'M' | b'=' | b'>' => {}
            b'(' | b')' => {
                let set = *out.get(i).expect("a charset without its final");
                i += 1;
                assert!(set == b'B' || set == b'0', "charset {set:#x}");
            }
            b'[' => {
                let start = i;
                while i < out.len() && (0x30..=0x3f).contains(&out[i]) {
                    i += 1;
                }
                let params = &out[start..i];
                let fin = *out.get(i).expect("a CSI without its final");
                i += 1;
                assert!((0x40..=0x7e).contains(&fin), "CSI {params:?} then {fin:#x}");
                let p = std::str::from_utf8(params).expect("ascii");
                if let Some(modes) = p.strip_prefix('?') {
                    assert!(fin == b'h' || fin == b'l', "?{modes}{}", fin as char);
                    for m in modes.split(';') {
                        let n: u32 = m.parse().expect("a mode number");
                        assert!(MODES.contains(&n), "mode {n}");
                    }
                    continue;
                }
                assert!(
                    p.bytes()
                        .all(|c| c.is_ascii_digit() || c == b';' || c == b':'),
                    "CSI {p:?}{}",
                    fin as char
                );
                match fin {
                    b'h' | b'l' => assert_eq!(p, "4"),
                    b'J' => assert!(matches!(p, "" | "0" | "1" | "2"), "ED {p}"),
                    // at most 16 parameters, the linux console's limit
                    b'm' => assert!(p.split(';').count() <= 16, "SGR {p}"),
                    _ => assert!(
                        b"@ABCDEFGHIJKLMPSTXZ`adefr".contains(&fin),
                        "CSI final {}",
                        fin as char
                    ),
                }
            }
            _ => panic!("ESC {next:#x} let out"),
        }
    }
}

/// a shell's output through the terminal filter: the same however the
/// reads cut it, safe for the caller's terminal, unchanged by a second
/// pass, and never much longer than what came in. the screen tracker
/// takes it, and its reset leaves the alt screen and bracketed paste off
pub fn term_filter(data: &[u8]) {
    let Some((&flags, data)) = data.split_first() else {
        return;
    };
    let ascii = flags & 1 == 1;
    let (pieces, body) = cuts(data);
    let now = Instant::now();
    let whole = TermFilter::new(ascii).feed_at(body, now);
    let mut f = TermFilter::new(ascii);
    let split: Vec<u8> = pieces.iter().flat_map(|p| f.feed_at(p, now)).collect();
    assert_eq!(whole, split, "where the reads were cut changed the output");
    terminal_safe(&whole, ascii);
    assert_eq!(
        TermFilter::new(ascii).feed_at(&whole, now),
        whole,
        "a second pass changed it"
    );
    assert!(
        whole.len() <= 2 * body.len() + 16,
        "{} from {}",
        whole.len(),
        body.len()
    );
    let mut s = Screen::default();
    s.feed(&whole);
    let reset = s.reset();
    terminal_safe(&reset, true);
    s.feed(&reset);
    assert!(!s.paste(), "bracketed paste still on after the reset");
    assert!(
        !s.reset().windows(8).any(|w| w == b"\x1b[?1049l"),
        "still on the alt screen after the reset"
    );
}

/// guest bytes escaped for a terminal that isn't the guest's (the -H
/// client, burner log, messages): valid utf-8, no control but tab, newline
/// and a carriage return before one, no C1, ascii only for an ascii
/// terminal, and the stream version cuts nothing differently
pub fn tty_escape(data: &[u8]) {
    let Some((&flags, data)) = data.split_first() else {
        return;
    };
    let (pieces, body) = cuts(data);
    for ascii in [false, true] {
        let e = escape_for(body, ascii);
        let s = std::str::from_utf8(&e).expect("escaped is utf-8");
        let mut it = s.chars().peekable();
        while let Some(c) = it.next() {
            match c {
                '\t' | '\n' => {}
                '\r' => assert_eq!(it.peek(), Some(&'\n'), "a lone CR"),
                c => {
                    assert!(!c.is_control(), "{c:?}");
                    assert!(!ascii || c.is_ascii(), "{c:?}");
                }
            }
        }
    }
    let mut t = TtyEscape::default();
    let mut split: Vec<u8> = pieces.iter().flat_map(|p| t.feed(p)).collect();
    split.extend(t.finish());
    assert_eq!(split, escape_controls(body), "flags {flags}");
}

/// a and b in order, b's bytes all in a: what a filter that only takes
/// things out can give
fn subsequence(of: &[u8], b: &[u8]) -> bool {
    let mut it = of.iter();
    b.iter().all(|c| it.any(|x| x == c))
}

/// the token the console markers carry in the seeds
const TOKEN: &str = "0123456789abcdef";

/// a run's console through the splitter and a shell's through the markers:
/// the same however the reads cut it, only ever taking bytes out, BEGIN
/// found once at most, and nothing after the end
pub fn console_markers(data: &[u8]) {
    let (pieces, body) = cuts(data);
    let run = |parts: &[&[u8]]| -> (Vec<u8>, usize) {
        let mut sp = Splitter::new(TOKEN);
        let (mut out, mut began) = (Vec::new(), 0);
        for p in parts {
            began += usize::from(sp.feed(p, &mut |b: &[u8]| out.extend_from_slice(b)));
        }
        sp.finish(&mut |b: &[u8]| out.extend_from_slice(b));
        (out, began)
    };
    let (whole, began) = run(&[body]);
    assert_eq!((whole.clone(), began), run(&pieces), "the run console, cut");
    assert!(began <= 1);
    assert!(subsequence(body, &whole), "the splitter made bytes up");
    // after the end, nothing more comes out
    let mut sp = Splitter::new(TOKEN);
    let mut out = Vec::new();
    sp.feed(body, &mut |b: &[u8]| out.extend_from_slice(b));
    sp.feed(
        format!("\nBURNER-{TOKEN}-END\n").as_bytes(),
        &mut |_: &[u8]| {},
    );
    sp.feed(b"after the end\n", &mut |b: &[u8]| {
        panic!("{:?} after the end", String::from_utf8_lossy(b))
    });
    sp.finish(&mut |b: &[u8]| assert!(b.is_empty(), "{b:?} after the end"));

    let mut m = Markers::new(TOKEN);
    let whole = m.feed(body);
    let mut m = Markers::new(TOKEN);
    let split: Vec<u8> = pieces.iter().flat_map(|p| m.feed(p)).collect();
    assert_eq!(whole, split, "the shell's console, cut");
    assert!(subsequence(body, &whole), "the markers made bytes up");
    // a whole end record ends it, whatever came before
    let mut m = Markers::new(TOKEN);
    m.feed(body);
    m.feed(format!("\nBURNER-{TOKEN}-END0;").as_bytes());
    assert_eq!(m.feed(b"after the end"), b"", "output after the end record");
    // what's held is only ever the start of a record: bytes that can't be
    // in one let all of it out, unless it ended
    let mut m = Markers::new(TOKEN);
    m.feed(body);
    let after = m.feed(&[0; 32]);
    assert!(after.is_empty() || after.ends_with(&[0; 32]), "{after:?}");
}

/// the halt line only ever holds guest text back: what it lets out and then
/// releases is what came in, byte for byte
pub fn halt_line(data: &[u8]) {
    let (pieces, body) = cuts(data);
    let mut h = HaltLine::default();
    let mut out: Vec<u8> = pieces.iter().flat_map(|p| h.feed(p)).collect();
    out.extend(h.release());
    assert_eq!(out, body);
}

/// a dns message as the reader and macnet parse it: every name in the
/// escaped form the collector checks again, no more records than the cap
pub fn dns(data: &[u8]) {
    if let Ok(q) = crate::dns::parse_query(data) {
        assert!(crate::dns::shown_name_ok(&q.name), "{:?}", q.name);
    }
    if let Ok(a) = crate::dns::parse_response(data) {
        assert!(crate::dns::shown_name_ok(&a.name), "{:?}", a.name);
        assert!(a.records.len() <= 16);
        for r in &a.records {
            if let crate::dns::Data::Cname(n) = r {
                assert!(crate::dns::shown_name_ok(n), "{n:?}");
            }
        }
    }
    // burner's own resolver: what it rebuilds is the same question, nothing
    // more, and the answers it makes or passes on parse back as answers to it
    if let Ok(q) = crate::dns::parse_question(data) {
        assert!(crate::dns::shown_name_ok(&q.name), "{:?}", q.name);
        assert!((512..=crate::dns::UDP_MAX).contains(&q.udp_max));
        let up = crate::dns::build_query(0x5151, &q.labels, q.qtype);
        let back = crate::dns::parse_question(&up).expect("burner's own query parses");
        assert_eq!(
            (&back.labels, &back.name, back.qtype, back.qclass),
            (&q.labels, &q.name, q.qtype, 1)
        );
        let mine = crate::dns::build_answer(&q, true, 3, &[Ipv4Addr::new(172, 29, 217, 1)], 5);
        let r = crate::dns::parse_response(&mine).expect("burner's own answer parses");
        assert_eq!((r.id, r.qtype, &r.name), (q.id, q.qtype, &q.name));
        for max in [512, q.udp_max, 65535] {
            if let Some(a) = crate::dns::answer_for_guest(data, q.id, &q, max) {
                assert!(a.len() <= max, "{} over {max}", a.len());
                assert_eq!(&a[..2], &q.id.to_be_bytes());
            }
        }
    }
    for d in [DnsInfo::query(data, 7), DnsInfo::response(data)] {
        assert!(d.malformed == d.name.is_none());
        let line = netlog::Line::Answer {
            dst: Ipv4Addr::new(9, 9, 9, 9),
            sport: 1,
            dns: d,
        };
        let s = serde_json::to_string(&line).expect("it serializes");
        assert!(s.len() > LINE_CAP || netlog::accept_line(&s) == Some(line));
    }
}

/// one read from the nflog socket: never more lines than messages, and
/// every line the collector takes back as the reader meant it, or one too
/// long that it counts as invalid
pub fn nflog_batch(data: &[u8]) {
    let mut out = Vec::new();
    crate::nflog::parse_batch(data, &mut out);
    let (mut b, mut msgs) = (data, 0);
    while b.len() >= 16 {
        let len = u32::from_ne_bytes(b[..4].try_into().expect("4 bytes")) as usize;
        if len < 16 || len > b.len() {
            break;
        }
        msgs += 1;
        b = b.get((len + 3) & !3..).unwrap_or(&[]);
    }
    assert!(
        out.len() <= msgs,
        "{} lines from {msgs} messages",
        out.len()
    );
    for l in out {
        let s = serde_json::to_string(&l).expect("it serializes");
        assert!(
            s.len() > LINE_CAP || netlog::accept_line(&s) == Some(l),
            "{s}"
        );
    }
}

/// one line of burner's text: no control character at all, so a guest's
/// or a far end's words can't start a line of their own or move the cursor
fn one_line(l: &str) {
    assert!(
        !l.chars()
            .any(|c| c.is_control() || ('\u{80}'..='\u{9f}').contains(&c)),
        "{l:?}"
    );
}

/// a log's words, as the summary and burner log print them
fn log_words(log: &NetLog) {
    for l in netlog::summary_lines(log)
        .iter()
        .chain(&netlog::report_lines(log))
    {
        one_line(l);
    }
    for l in netlog::table(log).lines() {
        one_line(l);
    }
}

/// lines as a producer (the reader, macnet) writes them, folded into a run's
/// log: it serializes and reads back strictly, stays under the file cap,
/// its counts add up to its rows, and its words are one line each
pub fn producer_lines(data: &[u8]) {
    let Some((&flags, data)) = data.split_first() else {
        return;
    };
    let mode = if flags & 1 == 0 {
        Mode::Web
    } else {
        Mode::Open
    };
    let platform = if flags & 2 == 0 {
        Platform::Linux
    } else {
        Platform::Mac
    };
    let model = Model::new(&Config::default(), mode, platform, Vec::new());
    let t0 = Instant::now();
    let mut c = Collector::new(model, Ipv4Addr::new(172, 29, 217, 2), t0);
    let mut n = 0;
    for line in data.split(|&b| b == b'\n') {
        n += 1;
        match std::str::from_utf8(line) {
            Ok(s) => c.take(s, t0 + Duration::from_millis(n)),
            Err(_) => c.invalid += 1,
        }
    }
    let check = match (flags >> 2) & 3 {
        0 => netlog::Check::Linux(None),
        1 => netlog::Check::Mac(true),
        2 => netlog::Check::Mac(false),
        _ => netlog::Check::Linux(Some(NetCounts {
            tries: c.tries_seen,
            over: 0,
            up: c.up_seen,
            down: c.down_seen,
        })),
    };
    let log = c.finish(
        "burner-000000000000",
        mode.name(),
        "linux",
        Some(0),
        0,
        t0 + Duration::from_millis(n + 1),
        check,
    );
    let bytes = serde_json::to_vec(&log).expect("it serializes");
    assert!(bytes.len() <= FILE_CAP);
    let back: NetLog = serde_json::from_slice(&bytes).expect("it reads back strictly");
    assert_eq!(back, log);
    let sum = |f: &dyn Fn(&Event) -> bool| -> u64 {
        log.events.iter().filter(|e| f(e)).map(|e| e.count).sum()
    };
    let s = &log.summary;
    assert_eq!(
        sum(&|e| e.kind == Kind::Conn && e.verdict == Verdict::Allowed),
        s.allowed
    );
    assert_eq!(
        sum(&|e| e.verdict == Verdict::Blocked) + log.not_itemized,
        s.blocked_attempts
    );
    assert_eq!(
        log.events
            .iter()
            .filter(|e| e.verdict == Verdict::Blocked)
            .count() as u64,
        s.blocked
    );
    assert_eq!(sum(&|e| e.kind == Kind::Dns), s.dns);
    assert_eq!(sum(&|e| e.verdict == Verdict::Unknown), s.unknown);
    for e in &log.events {
        for n in e.names.iter().chain(&e.name) {
            assert!(crate::dns::shown_name_ok(n), "{n:?}");
        }
    }
    log_words(&log);
}

/// the nonce the -H seeds use
const NONCE: &str = "0123456789abcdef0123456789abcdef";

/// a far end's stderr (or a shell's stream) through the -H client's record
/// finder: the same however it's cut, and with no marker in it the bytes
/// come out as they went in
pub fn remote_frames(data: &[u8]) {
    let Some((&flags, data)) = data.split_first() else {
        return;
    };
    let (pieces, body) = cuts(data);
    let run = |parts: &[&[u8]]| {
        let mut f = if flags & 1 == 0 {
            Frames::new(NONCE)
        } else {
            Frames::lines(NONCE)
        };
        let (mut out, mut recs) = (Vec::new(), Vec::new());
        for p in parts {
            f.feed(p, &mut out, &mut recs);
        }
        f.finish(&mut out);
        (out, recs, f.broken)
    };
    let whole = run(&[body]);
    assert_eq!(whole, run(&pieces), "the far end's stream, cut");
    let marker = format!("burner-{NONCE} ");
    if !body.windows(marker.len()).any(|w| w == marker.as_bytes()) {
        assert_eq!(whole.0, body);
        assert!(whole.1.is_empty() && whole.2.is_none());
    }
}

/// no DEL and no C1 control anywhere in a json value, keys included
fn no_c1(v: &Value) {
    let ok = |s: &str| {
        assert!(
            !s.chars()
                .any(|c| c == '\u{7f}' || ('\u{80}'..='\u{9f}').contains(&c)),
            "{s:?}"
        )
    };
    match v {
        Value::String(s) => ok(s),
        Value::Array(a) => a.iter().for_each(no_c1),
        Value::Object(o) => o.iter().for_each(|(k, v)| {
            ok(k);
            no_c1(v)
        }),
        _ => {}
    }
}

/// json from a far end, as the -H client takes it: what it passes on to
/// --json is an object with no C1 or DEL in it and the host it named; a
/// connection log read from it stays under the file cap and prints one
/// line per line; a run record's head prints without controls
pub fn remote_envelope(data: &[u8]) {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    if let Some(j) = crate::remote::client::forward_json(s, "far") {
        let v: Value = serde_json::from_str(&j).expect("what it passes on is json");
        assert!(v.is_object() && v["host"] == "far", "{j}");
        no_c1(&v);
    }
    let Ok(v) = serde_json::from_str::<Value>(s) else {
        return;
    };
    for v in [&v, &v["result"], &v["result"]["network"]] {
        if let Some(log) = NetLog::lenient(v) {
            let size = serde_json::to_vec(&log).expect("it serializes").len();
            assert!(size <= FILE_CAP || log.events.is_empty(), "{size}");
            log_words(&log);
        }
    }
    if let Some(h) = crate::runlog::lenient_head(v) {
        for (t, max) in [
            (Some(&h.burner), 32),
            (h.host.as_ref(), 255),
            (Some(&h.img), 64),
            (Some(&h.net), 16),
            (h.tag.as_ref(), 64),
            (Some(&h.outcome), 32),
            (Some(&h.command), 300),
        ] {
            let Some(t) = t else { continue };
            assert!(t.chars().count() <= max, "{t:?}");
            assert!(
                !t.chars().any(|c| (c.is_control() && c != '\n' && c != '\t')
                    || ('\u{80}'..='\u{9f}').contains(&c)),
                "{t:?}"
            );
        }
        assert!(!h.command.contains('\n'), "{:?}", h.command);
    }
}

/// macOS: a frame from the guest as macnet first sorts it, against a
/// reading of the raw bytes of its own: only ipv4 from the guest's address
/// with no fragment bits gets anywhere, tcp passes only on a known flow, a
/// syn is a pure syn, udp passes only to port 53. the first byte picks
/// which flows count as known. a no-op elsewhere, nightly runs it on macos
pub fn macnet_classify(data: &[u8]) {
    #[cfg(target_os = "macos")]
    {
        use crate::macnet::net::{Key, Verdict as V, classify};
        use crate::netmodel::Proto;
        let Some((&k, frame)) = data.split_first() else {
            return;
        };
        let guest = Ipv4Addr::new(172, 29, 217, 2);
        let known = |key: &Key| match k % 3 {
            0 => false,
            1 => true,
            _ => key.2 == 443,
        };
        let v = classify(frame, guest, known);
        let be = |b: &[u8], at: usize| -> u16 { u16::from_be_bytes([b[at], b[at + 1]]) };
        match v {
            V::Drop => return,
            V::Arp => {
                assert_eq!(&frame[12..14], &[8, 6]);
                return;
            }
            _ => {}
        }
        assert_eq!(&frame[12..14], &[8, 0], "{v:?} for another ethertype");
        let ip = &frame[14..];
        assert!(ip[0] >> 4 == 4 && ip[0] & 15 >= 5, "{v:?}: {:#x}", ip[0]);
        let ihl = usize::from(ip[0] & 15) * 4;
        assert_eq!(ip[12..16], guest.octets(), "{v:?} not from the guest");
        assert_eq!(be(ip, 6) & 0x3fff, 0, "{v:?} for a fragment");
        let total = usize::from(be(ip, 2));
        assert!(total >= ihl && total <= ip.len());
        let l4 = &ip[ihl..total];
        let dst = Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]);
        match (v, ip[9]) {
            (V::Pass, 6) => assert!(known(&(be(l4, 0), dst, be(l4, 2)))),
            (V::Syn(key), 6) => {
                assert_eq!(key, (be(l4, 0), dst, be(l4, 2)));
                assert!(!known(&key));
                assert_eq!(l4[13] & 0x17, 0x02, "flags {:#x}", l4[13]);
                // and smoltcp, which gets the syn replayed, reads it the
                // same: header and checksums good, the same ports
                use smoltcp::phy::ChecksumCapabilities;
                use smoltcp::wire::{IpAddress, Ipv4Packet, Ipv4Repr, TcpPacket, TcpRepr};
                let caps = ChecksumCapabilities::default();
                let p = Ipv4Packet::new_checked(ip).expect("smoltcp takes the ip header");
                let r = Ipv4Repr::parse(&p, &caps).expect("smoltcp takes the ip header");
                let t = TcpPacket::new_checked(p.payload()).expect("smoltcp takes the tcp header");
                let tr = TcpRepr::parse(
                    &t,
                    &IpAddress::Ipv4(r.src_addr),
                    &IpAddress::Ipv4(r.dst_addr),
                    &caps,
                )
                .expect("smoltcp takes the tcp header");
                assert_eq!((tr.src_port, r.dst_addr, tr.dst_port), key);
            }
            (V::Pass, 17) => assert_eq!(be(l4, 2), 53),
            (V::Refuse(Proto::Udp, d, sp, dp), 17) => {
                assert_eq!((d, sp, dp), (dst, be(l4, 0), be(l4, 2)));
                assert_ne!(dp, 53);
            }
            (V::Refuse(Proto::Icmp, d, 0, 0), 1) => assert!(d == dst && l4[0] == 8),
            (v, p) => panic!("{v:?} for protocol {p}"),
        }
    }
    #[cfg(not(target_os = "macos"))]
    let _ = data;
}

/// burner's resolver driven by a guest and an upstream at once: each step
/// is an op byte, a big-endian u16 length and that many bytes. op 0 a guest query
/// (udp or tcp, from a port), 1 an upstream's message, 2 an answer made from
/// the last query burner sent with these bytes after it, 3 time passing.
/// what goes upstream is always a query burner built, what goes to the
/// guest fits its transport, nothing runs past the in-flight cap, and every
/// log line reads back
pub fn resolver(data: &[u8]) {
    use crate::resolver::{From, IN_FLIGHT, Out, Policy, Resolver};
    let gw = Ipv4Addr::new(172, 29, 217, 1);
    let t0 = Instant::now();
    let mut now = t0;
    let mut r = Resolver::new(Policy::Forward { upstreams: 3 }, gw, 0x1234, t0);
    let mut last: Option<(usize, Vec<u8>)> = None;
    let mut at = 0;
    while at + 3 <= data.len() {
        let (op, len) = (
            data[at],
            usize::from(u16::from_be_bytes([data[at + 1], data[at + 2]])),
        );
        let body = &data[at + 3..(at + 3 + len).min(data.len())];
        at += 3 + len;
        let (outs, lines) = match op % 4 {
            0 => r.guest_query(
                From {
                    port: u16::from(op >> 3),
                    tcp: op & 4 != 0,
                },
                body,
                now,
            ),
            1 => r
                .upstream_answer(usize::from(op >> 2) % 3, body, now)
                .map_or((Vec::new(), Vec::new()), |(o, l)| (vec![o], vec![l])),
            2 => {
                let Some((up, q)) = &last else { continue };
                let mut a = q.clone();
                a[2] |= 0x80;
                a[3] = (a[3] & 0xf0) | (op >> 4);
                a.extend_from_slice(body);
                r.upstream_answer(*up, &a, now)
                    .map_or((Vec::new(), Vec::new()), |(o, l)| (vec![o], vec![l]))
            }
            _ => {
                now += Duration::from_millis(u64::from(op) * 40);
                r.tick(now)
            }
        };
        assert!(r.in_flight() <= IN_FLIGHT);
        for o in outs {
            match o {
                Out::Upstream { upstream, bytes } => {
                    assert!(upstream < 3);
                    let q = crate::dns::parse_question(&bytes).expect("burner's own query");
                    // the room it offers: udp's, or more for a guest on tcp
                    assert!(
                        [crate::dns::UDP_MAX as u16, crate::dns::TCP_UPSTREAM]
                            .iter()
                            .any(|&u| bytes
                                == crate::dns::build_query_for(q.id, &q.labels, q.qtype, u)),
                        "{bytes:02x?}"
                    );
                    last = Some((upstream, bytes));
                }
                Out::Guest { to, bytes } => {
                    let max = if to.tcp { 65535 } else { crate::dns::UDP_MAX };
                    assert!(bytes.len() <= max, "{} to {to:?}", bytes.len());
                    assert!(bytes.len() >= 12 && bytes[2] & 0x80 != 0, "not an answer");
                }
            }
        }
        for l in lines {
            let s = serde_json::to_string(&l).expect("it serializes");
            assert!(
                s.len() > LINE_CAP || netlog::accept_line(&s) == Some(l),
                "{s}"
            );
        }
    }
}

/// a line fake mode writes always fits and reads back: none is ever lost
/// to the size cap, whatever the guest sent
fn fits_and_reads_back(l: netlog::Line) {
    let s = serde_json::to_string(&l).expect("it serializes");
    assert!(
        s.len() <= LINE_CAP,
        "{} bytes: {}",
        s.len(),
        &s[..200.min(s.len())]
    );
    assert_eq!(netlog::accept_line(&s), Some(l), "{s}");
}

/// a line reads back as written, or is too long and counted as invalid
fn reads_back(l: netlog::Line) {
    let s = serde_json::to_string(&l).expect("it serializes");
    assert!(
        s.len() > LINE_CAP || netlog::accept_line(&s) == Some(l),
        "{s}"
    );
}

/// fake mode's dns: whatever the guest asks, the answer is burner's own,
/// to that question, and nothing goes upstream
pub fn fake_dns(data: &[u8]) {
    use crate::resolver::{From, Out, Policy, Resolver};
    let gw = Ipv4Addr::new(172, 29, 217, 1);
    let t0 = Instant::now();
    let mut r = Resolver::new(Policy::Fake { gateway: gw }, gw, 1, t0);
    let from = From {
        port: 4000,
        tcp: data.first().is_some_and(|b| b & 1 == 1),
    };
    let (outs, lines) = r.guest_query(from, data, t0);
    assert_eq!(r.in_flight(), 0);
    for o in outs {
        let Out::Guest { bytes, .. } = o else {
            panic!("fake mode asked upstream")
        };
        if let Ok(q) = crate::dns::parse_question(data) {
            let a = crate::dns::parse_response(&bytes).expect("burner's own answer");
            assert_eq!((a.id, a.qtype, &a.name), (q.id, q.qtype, &q.name));
            for rec in &a.records {
                assert_eq!(*rec, crate::dns::Data::A(gw));
            }
        }
    }
    lines.into_iter().for_each(reads_back);
}

/// an http stream as burner's own parser reads it, then the guest
/// stopping: the same requests and the same raw bytes however it's cut,
/// each one a line the collector takes back
pub fn http_request(data: &[u8]) {
    use crate::fakenet::http::Http;
    let (pieces, body) = cuts(data);
    let mut h = Http::default();
    let whole = h.feed(body);
    let mut h2 = Http::default();
    let (mut split, mut split_raw) = (Vec::new(), Vec::new());
    let mut closed = false;
    for p in &pieces {
        let r = h2.feed(p);
        split.extend(r.done);
        split_raw.extend(r.raw);
        closed |= r.close;
    }
    assert!(whole.close || !closed);
    let (mut done, mut raw) = (whole.done, whole.raw);
    let end = h.end();
    assert!(end.close);
    done.extend(end.done);
    raw.extend(end.raw);
    let end = h2.end();
    split.extend(end.done);
    split_raw.extend(end.raw);
    assert_eq!(
        (&done, &raw),
        (&split, &split_raw),
        "where the reads were cut changed the requests"
    );
    assert!(done.len() <= netlog::REQUESTS);
    assert!(raw.len() <= 24 << 10);
    for (req, host, _) in done {
        fits_and_reads_back(netlog::Line::Http {
            sport: 1,
            dst: Ipv4Addr::new(172, 29, 217, 1),
            port: 80,
            host,
            req,
        });
    }
}

/// a tls hello: whatever it holds, the name and protocols come out escaped
pub fn client_hello(data: &[u8]) {
    let Some(tls) = crate::fakenet::tls::hello(data) else {
        return;
    };
    assert!(!tls.decrypted && tls.alpn.len() <= 8);
    fits_and_reads_back(netlog::Line::Tls {
        sport: 1,
        dst: Ipv4Addr::new(172, 29, 217, 1),
        port: 443,
        tls,
    });
}

/// a guest's tls client and a session with the run's CA, the handshake
/// done between them in memory
fn shaken() -> (rustls::ClientConnection, crate::fakenet::Session) {
    use std::sync::Arc;
    let ca = fuzz_ca();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.cert().clone()).expect("the CA's cert");
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("tls versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    let name = "h.example".try_into().expect("a name");
    let mut c = rustls::ClientConnection::new(Arc::new(cfg), name).expect("a client");
    let t0 = Instant::now();
    let (mut s, _) =
        crate::fakenet::Session::with_ca(1, Ipv4Addr::new(203, 0, 113, 9), 443, t0, Some(ca));
    while c.is_handshaking() {
        let mut up = Vec::new();
        while c.wants_write() {
            c.write_tls(&mut up).expect("client records");
        }
        let st = s.input(&up, t0);
        let mut rd = &st.out[..];
        while !rd.is_empty() && c.read_tls(&mut rd).is_ok_and(|n| n > 0) {}
        c.process_new_packets().expect("the handshake");
    }
    (c, s)
}

/// http inside tls ended with the run's CA, after a real handshake: the
/// records cut anywhere, the same requests and raw bytes as the plain
/// reader gets from the same bytes. the first byte, if odd, also flips a
/// byte of the records somewhere (where, its other bits say): then
/// whatever comes out still reads back, and it's never more than the
/// clean records give
pub fn fake_tls(data: &[u8]) {
    use std::io::Write;
    let Some((&flip, data)) = data.split_first() else {
        return;
    };
    let (pieces, body) = cuts(data);
    // what the plain reader makes of the same bytes, the guest then closing
    let mut h = crate::fakenet::http::Http::default();
    let mut want = h.feed(body);
    let end = h.end();
    want.done.extend(end.done);
    want.raw.extend(end.raw);
    let (mut c, mut s) = shaken();
    c.writer().write_all(body).expect("plaintext in");
    let mut ct = Vec::new();
    while c.wants_write() {
        c.write_tls(&mut ct).expect("records");
    }
    if flip & 1 == 1 && !ct.is_empty() {
        let at = (usize::from(flip >> 1) * ct.len() / 128).min(ct.len() - 1);
        ct[at] ^= 0x40;
    }
    // the records cut at the same fractions as the plaintext's pieces
    let mut cut_at: Vec<usize> = Vec::new();
    let mut n = 0;
    for p in &pieces {
        n += p.len();
        cut_at.push(n * ct.len() / body.len().max(1));
    }
    let t0 = Instant::now();
    let mut lines = Vec::new();
    let mut from = 0;
    for &to in &cut_at {
        let to = to.clamp(from, ct.len());
        let st = s.input(&ct[from..to], t0);
        lines.extend(st.lines);
        from = to;
        if s.closed() {
            break;
        }
    }
    if !s.closed() && from < ct.len() {
        lines.extend(s.input(&ct[from..], t0).lines);
    }
    lines.extend(s.done(t0));
    let reqs: Vec<netlog::Request> = lines
        .iter()
        .filter_map(|l| match l {
            netlog::Line::Http { req, .. } => Some(req.clone()),
            _ => None,
        })
        .collect();
    let firsts: Vec<String> = lines
        .iter()
        .filter_map(|l| match l {
            netlog::Line::First { bytes, .. } => Some(bytes.clone()),
            _ => None,
        })
        .collect();
    let want_reqs: Vec<netlog::Request> = want.done.into_iter().map(|d| d.0).collect();
    if flip & 1 == 0 {
        assert_eq!(reqs, want_reqs, "the requests inside tls");
        let want_raw: Vec<String> = (!want.raw.is_empty())
            .then(|| crate::guesttext::escape(&want.raw[..want.raw.len().min(512)]))
            .into_iter()
            .collect();
        assert_eq!(firsts, want_raw, "the raw bytes inside tls");
    } else {
        assert!(
            reqs.len() <= want_reqs.len().max(1),
            "more requests than were sent"
        );
    }
    lines.into_iter().for_each(fits_and_reads_back);
}

/// one CA for every fake_session input: making one is the slow part
fn fuzz_ca() -> std::sync::Arc<crate::fakenet::ca::Ca> {
    static CA: std::sync::OnceLock<std::sync::Arc<crate::fakenet::ca::Ca>> =
        std::sync::OnceLock::new();
    CA.get_or_init(|| {
        let m = crate::fakenet::ca::make("burner-0123456789ab", 600).expect("a CA");
        std::sync::Arc::new(crate::fakenet::ca::Ca::from_secret(&m.secret).expect("its secret"))
    })
    .clone()
}

/// a whole caught connection, in pieces, with fake=sni and with the run's
/// CA: the same lines however it's cut (and with sni, the same answer: the
/// CA's handshake has randomness of its own), it never answers before the
/// guest sent something, and every line reads back
pub fn fake_session(data: &[u8]) {
    use crate::fakenet::Session;
    let (pieces, body) = cuts(data);
    let t0 = Instant::now();
    let with_ca = |parts: &[&[u8]]| {
        let (mut s, caught) = Session::with_ca(
            40000,
            Ipv4Addr::new(172, 29, 217, 1),
            443,
            t0,
            Some(fuzz_ca()),
        );
        let (mut out, mut lines) = (Vec::new(), vec![caught]);
        for p in parts {
            let st = s.input(p, t0);
            out.extend(st.out);
            lines.extend(st.lines);
            if st.close {
                break;
            }
        }
        lines.extend(
            s.done(t0)
                .into_iter()
                .filter(|l| !matches!(l, netlog::Line::Bytes { .. })),
        );
        (out, lines)
    };
    let (out, lines) = with_ca(&[body]);
    assert_eq!(lines, with_ca(&pieces).1, "cut differently, with the CA");
    assert!(
        !body.is_empty() || out.is_empty(),
        "burner spoke first, with the CA"
    );
    lines.into_iter().for_each(fits_and_reads_back);
    let run = |parts: &[&[u8]]| {
        let (mut s, caught) = Session::new(40000, Ipv4Addr::new(172, 29, 217, 1), 443, t0);
        let (mut out, mut lines) = (Vec::new(), vec![caught]);
        for p in parts {
            let st = s.input(p, t0);
            out.extend(st.out);
            lines.extend(st.lines);
            if st.close {
                break;
            }
        }
        if !s.closed() {
            let st = s.eof(t0);
            out.extend(st.out);
            lines.extend(st.lines);
        }
        // once it's closed, all that's left is its byte counts (which do
        // depend on the reads: what came with the last one was received)
        let done = s.done(t0);
        assert!(matches!(&done[..], [netlog::Line::Bytes { .. }]));
        (out, lines)
    };
    let (out, lines) = run(&[body]);
    assert_eq!(
        (out.clone(), lines.clone()),
        run(&pieces),
        "cut differently"
    );
    assert!(!body.is_empty() || out.is_empty(), "burner spoke first");
    lines.into_iter().for_each(fits_and_reads_back);
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    /// the host targets on stable, without libFuzzer: each seed mutated at
    /// random for BURNER_SOAK rounds a target (2000 if unset), from
    /// BURNER_SOAK_SEED, only BURNER_SOAK_TARGET if set. not coverage
    /// guided, a quick look before the nightly runs.
    /// `cargo test -p burnervm --lib soak -- --ignored`
    #[test]
    #[ignore]
    fn soak() {
        let rounds: usize = std::env::var("BURNER_SOAK")
            .ok()
            .and_then(|n| n.parse().ok())
            .unwrap_or(2000);
        let only = std::env::var("BURNER_SOAK_TARGET").ok();
        let mut x: u64 = std::env::var("BURNER_SOAK_SEED")
            .ok()
            .and_then(|n| n.parse().ok())
            .unwrap_or(0x9e37_79b9_7f4a_7c15)
            | 1;
        let mut rnd = move |n: usize| -> usize {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x % n.max(1) as u64) as usize
        };
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fuzz/seeds");
        for (name, check) in super::TARGETS {
            if only.as_deref().is_some_and(|o| o != *name) {
                continue;
            }
            let mut seeds: Vec<Vec<u8>> = std::fs::read_dir(dir.join(name))
                .unwrap()
                .map(|e| std::fs::read(e.unwrap().path()).unwrap())
                .collect();
            seeds.sort();
            for _ in 0..rounds {
                let mut d = seeds[rnd(seeds.len())].clone();
                for _ in 0..1 + rnd(8) {
                    let at = rnd(d.len() + 1);
                    match rnd(6) {
                        0 if !d.is_empty() => {
                            let i = at.min(d.len() - 1);
                            d[i] ^= 1 << rnd(8)
                        }
                        1 => d.insert(at, rnd(256) as u8),
                        2 if at < d.len() => {
                            d.remove(at);
                        }
                        3 => {
                            let o = &seeds[rnd(seeds.len())];
                            let from = rnd(o.len() + 1);
                            let to = from + rnd(o.len() - from + 1);
                            d.splice(at..at, o[from..to].iter().copied());
                        }
                        4 if !d.is_empty() => {
                            let i = at.min(d.len() - 1);
                            d[i] = b"\0\n\x1b[;0123456789?:mBbu"[rnd(21)]
                        }
                        _ => d.truncate(at),
                    }
                }
                if std::panic::catch_unwind(|| check(&d)).is_err() {
                    panic!("{name}: fails on {:02x?}", d);
                }
            }
        }
    }
}
