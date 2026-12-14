//! burner's own dns for a VM, with no sockets in it: queries the guest sent
//! its gateway come in as bytes, and what goes back to the guest or out to
//! an upstream resolver goes out as bytes. linux's gateway process and
//! macnet drive the same core, so one fuzz target covers both.
//!
//! guest bytes never go upstream: each question is parsed and a fresh query
//! of burner's own is built from its labels and type, with burner's id. an
//! answer goes back to the guest only when it matches that id and question,
//! with the guest's id put back. every query is logged before anything goes
//! upstream, every answer as it goes back

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use crate::dns::{self, Question, Refusal};
use crate::netlog::{DnsInfo, Line};
use crate::netmodel::{Reason, Verdict};

/// answers in flight at once, per VM
pub const IN_FLIGHT: usize = 64;
/// how long an upstream gets before the next is asked, and SERVFAIL after
/// the last
pub const UPSTREAM_WAIT: Duration = Duration::from_secs(3);
/// queries a second that go upstream, and the burst before that bites
pub const RATE: f64 = 20.0;
pub const BURST: f64 = 50.0;
/// at most this many upstreams
pub const UPSTREAMS: usize = 3;
/// what a faked A answer lives for
const FAKE_TTL: u32 = 5;
/// answers kept per VM, so a name asked again within its ttl takes no
/// token: docker asks A and AAAA for the same two names for every layer
pub const CACHE_ENTRIES: usize = 256;
/// the longest an answer is kept, whatever its ttl says
pub const CACHE_TTL: Duration = Duration::from_secs(300);
/// an answer bigger than this isn't kept, so the cache stays under 1M
const CACHE_BYTES: usize = 4096;

/// what the resolver does with a question
#[derive(Clone, Debug, PartialEq)]
pub enum Policy {
    /// ask the upstreams, in order, `n` of them
    Forward { upstreams: usize },
    /// --net fake: answer every name with the VM's gateway, ask nobody
    Fake { gateway: Ipv4Addr },
}

/// where a guest's query came from: its port, and whether over tcp (a
/// stream the driver keeps)
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct From {
    pub port: u16,
    pub tcp: bool,
}

/// something for the driver to send
#[derive(Clone, Debug, PartialEq)]
pub enum Out {
    /// to the guest, where its query came from
    Guest { to: From, bytes: Vec<u8> },
    /// to upstream number `upstream`
    Upstream { upstream: usize, bytes: Vec<u8> },
}

/// a cached answer: upstream's bytes as they came at `got`, under the
/// ticket they came with, until `until`
struct Cached {
    bytes: Vec<u8>,
    ticket: u16,
    got: Instant,
    until: Instant,
}

/// a question as the cache keys it: its labels in lowercase and its type.
/// class is always IN by the time anything is cached
type CacheKey = (Vec<Vec<u8>>, u16);

fn cache_key(q: &Question) -> CacheKey {
    (
        q.labels.iter().map(|l| l.to_ascii_lowercase()).collect(),
        q.qtype,
    )
}

struct Pending {
    from: From,
    q: Question,
    rd: bool,
    /// the most the guest takes back
    max: usize,
    upstream: usize,
    asked: Instant,
}

/// one VM's resolver
pub struct Resolver {
    policy: Policy,
    /// the address the guest asks, for the log's rows
    gateway: Ipv4Addr,
    pending: HashMap<u16, Pending>,
    cache: HashMap<CacheKey, Cached>,
    tokens: f64,
    filled: Instant,
    /// burner's query ids: a keyed hash of a counter, with keys the OS's
    /// random gave this process, so one id seen upstream says nothing of
    /// the next
    ids: std::collections::hash_map::RandomState,
    next_id: u64,
    /// what the host and the firewall keep a VM from, besides net::SPECIAL:
    /// an answer holding one of these addresses never reaches the guest
    blocked: Vec<(u32, u8)>,
}

/// whether a VM can't reach `ip`: the same blocked ranges as the firewall
/// (net::SPECIAL, and `blocked` from the host's addresses and routes), and
/// for ipv6 the local and special ranges, with an address that carries an
/// ipv4 one (v4-mapped, nat64) judged by that
pub fn unreachable(ip: IpAddr, blocked: &[(u32, u8)]) -> bool {
    match ip {
        IpAddr::V4(a) => {
            crate::net::special(a).is_some()
                || blocked
                    .iter()
                    .any(|&(n, p)| u32::from(a) & crate::config::mask(p) == n)
        }
        IpAddr::V6(a) => v6_unreachable(a, blocked),
    }
}

fn v6_unreachable(a: Ipv6Addr, blocked: &[(u32, u8)]) -> bool {
    let s = a.segments();
    let v4 = |hi: u16, lo: u16| {
        unreachable(
            IpAddr::V4(Ipv4Addr::new(
                (hi >> 8) as u8,
                hi as u8,
                (lo >> 8) as u8,
                lo as u8,
            )),
            blocked,
        )
    };
    // ::a.b.c.d (and so :: and ::1, which read as 0.0.0.x)
    if s[..6] == [0; 6] {
        return v4(s[6], s[7]);
    }
    // ::ffff:a.b.c.d
    if s[..5] == [0; 5] && s[5] == 0xffff {
        return v4(s[6], s[7]);
    }
    // 64:ff9b::/96 is nat64's, judged by the address inside it; 64:ff9b:1::/48
    // is local-use
    if s[0] == 0x64 && s[1] == 0xff9b {
        return if s[2] == 0 && s[3..6] == [0; 3] {
            v4(s[6], s[7])
        } else {
            s[2] == 1
        };
    }
    // fe80::/10 link-local, fc00::/7 unique local, ff00::/8 multicast
    s[0] & 0xffc0 == 0xfe80 || s[0] & 0xfe00 == 0xfc00 || s[0] & 0xff00 == 0xff00
}

impl Resolver {
    /// `seed` starts burner's query ids: random from the driver, so an
    /// upstream on the path can't guess them
    pub fn new(policy: Policy, gateway: Ipv4Addr, seed: u16, now: Instant) -> Resolver {
        Resolver {
            policy,
            gateway,
            pending: HashMap::new(),
            cache: HashMap::new(),
            tokens: BURST,
            filled: now,
            ids: std::collections::hash_map::RandomState::new(),
            next_id: u64::from(seed),
            blocked: Vec::new(),
        }
    }

    /// the ranges besides net::SPECIAL that no answer may hold an address in
    pub fn set_blocked(&mut self, nets: &[(Ipv4Addr, u8)]) {
        self.blocked = nets
            .iter()
            .map(|&(n, p)| (u32::from(n) & crate::config::mask(p), p))
            .collect();
    }

    pub fn in_flight(&self) -> usize {
        self.pending.len()
    }

    fn line(&self, from: From, verdict: Verdict, reason: Option<Reason>, d: DnsInfo) -> Line {
        Line::Dns {
            dst: self.gateway,
            sport: from.port,
            verdict,
            reason,
            dns: d,
        }
    }

    fn answer_line(&self, from: From, bytes: &[u8]) -> Line {
        Line::Answer {
            dst: self.gateway,
            sport: from.port,
            dns: DnsInfo::response(bytes),
        }
    }

    /// a ticket no pending query has
    fn ticket(&mut self) -> u16 {
        use std::hash::BuildHasher;
        loop {
            self.next_id = self.next_id.wrapping_add(1);
            let t = self.ids.hash_one(self.next_id) as u16;
            if !self.pending.contains_key(&t) {
                return t;
            }
        }
    }

    /// what a pending query asks upstream: more room for a guest on tcp
    fn query(p: &Pending, ticket: u16) -> Vec<u8> {
        let udp = if p.from.tcp {
            dns::TCP_UPSTREAM
        } else {
            dns::UDP_MAX as u16
        };
        dns::build_query_for(ticket, &p.q.labels, p.q.qtype, udp)
    }

    fn take_token(&mut self, now: Instant) -> bool {
        let dt = now.saturating_duration_since(self.filled).as_secs_f64();
        self.tokens = (self.tokens + dt * RATE).min(BURST);
        self.filled = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// a query the guest sent its gateway. `max` is what the transport
    /// takes back (65535 over tcp); over udp the guest's own offer narrows
    /// it. what to send, and the log's lines, written before any of it goes
    pub fn guest_query(&mut self, from: From, b: &[u8], now: Instant) -> (Vec<Out>, Vec<Line>) {
        let q = match dns::parse_question(b) {
            Ok(q) => q,
            Err((id, why)) => {
                let d = DnsInfo::query(b, id.unwrap_or(0));
                // burner answers it either way, but under fake nothing is
                // allowed out, and the log mustn't say otherwise
                let verdict = match self.policy {
                    Policy::Forward { .. } => Verdict::Allowed,
                    Policy::Fake { .. } => Verdict::Faked,
                };
                let lines = vec![self.line(from, verdict, None, d)];
                // a message with no id gets nothing: there's nothing to answer
                let out = id.map(|id| {
                    let rcode = match why {
                        Refusal::Format => 1,
                        Refusal::Opcode => 4,
                    };
                    Out::Guest {
                        to: from,
                        bytes: dns::bare_answer(id, rcode),
                    }
                });
                return (out.into_iter().collect(), lines);
            }
        };
        let rd = dns::rd(b);
        let info = DnsInfo {
            id: q.id,
            name: Some(q.name.clone()),
            qtype: Some(q.qtype),
            ..DnsInfo::default()
        };
        let max = if from.tcp { 65535 } else { q.udp_max };
        let upstreams = match self.policy {
            Policy::Forward { upstreams } => upstreams,
            Policy::Fake { gateway } => {
                let bytes = fake_answer(&q, rd, gateway);
                let lines = vec![
                    self.line(from, Verdict::Faked, None, info),
                    self.answer_line(from, &bytes),
                ];
                return (vec![Out::Guest { to: from, bytes }], lines);
            }
        };
        // what the host's resolver answers from its own tables or the LAN is
        // nothing the guest should learn from it
        if local_only(&q.labels) {
            let bytes = dns::build_answer(&q, rd, 3, &[], 0);
            let lines = vec![
                self.line(from, Verdict::Blocked, Some(Reason::Host), info),
                self.answer_line(from, &bytes),
            ];
            return (vec![Out::Guest { to: from, bytes }], lines);
        }
        // class IN only, the only one anybody's resolver answers usefully
        if q.qclass != 1 || upstreams == 0 {
            let bytes = dns::build_answer(&q, rd, if q.qclass != 1 { 4 } else { 2 }, &[], 0);
            let lines = vec![
                self.line(from, Verdict::Allowed, None, info),
                self.answer_line(from, &bytes),
            ];
            return (vec![Out::Guest { to: from, bytes }], lines);
        }
        // a guest asking again with the same id and port: the answer to the
        // first one serves both
        if self.pending.values().any(|p| {
            p.from == from
                && p.q.id == q.id
                && p.q.labels == q.labels
                && p.q.qtype == q.qtype
                && p.q.qclass == q.qclass
        }) {
            return (Vec::new(), Vec::new());
        }
        // a name answered before and still within its ttl: the same answer
        // again, from here, and no token. what the guest gets is still
        // logged as an answer, like one from upstream
        if let Some(bytes) = self.cached(&q, max, now) {
            let lines = vec![
                self.line(from, Verdict::Allowed, None, info),
                self.answer_line(from, &bytes),
            ];
            return (vec![Out::Guest { to: from, bytes }], lines);
        }
        if self.pending.len() >= IN_FLIGHT || !self.take_token(now) {
            return (
                Vec::new(),
                vec![self.line(from, Verdict::Blocked, Some(Reason::Rate), info)],
            );
        }
        let ticket = self.ticket();
        let p = Pending {
            from,
            q,
            rd,
            max,
            upstream: 0,
            asked: now,
        };
        let bytes = Self::query(&p, ticket);
        self.pending.insert(ticket, p);
        (
            vec![Out::Upstream { upstream: 0, bytes }],
            vec![self.line(from, Verdict::Allowed, None, info)],
        )
    }

    /// what upstream number `upstream` sent back. anything that isn't the
    /// answer to a query in flight there is dropped
    pub fn upstream_answer(
        &mut self,
        upstream: usize,
        b: &[u8],
        now: Instant,
    ) -> Option<(Out, Vec<Line>)> {
        let ticket = u16::from_be_bytes([*b.first()?, *b.get(1)?]);
        let p = self.pending.get(&ticket)?;
        if p.upstream != upstream {
            return None;
        }
        let whole = dns::answer_for_guest(b, ticket, &p.q, p.max)?;
        // an address the VM can't reach is nothing it should be told: what
        // holds one is taken out, and the guest gets what's left. what was
        // taken out is never kept
        let blocked = &self.blocked;
        let scrubbed = dns::scrub(b, &|ip| unreachable(ip, blocked)).ok()?;
        let (bytes, kept) = match &scrubbed {
            dns::Scrub::Clean => (whole, Some(b)),
            dns::Scrub::Stripped(v) => {
                (dns::answer_for_guest(v, ticket, &p.q, p.max)?, Some(&v[..]))
            }
            dns::Scrub::Empty => (dns::build_answer(&p.q, p.rd, 3, &[], 0), None),
        };
        let p = self.pending.remove(&ticket)?;
        if let Some(k) = kept {
            self.keep(&p.q, k, ticket, now);
        }
        let mut lines = vec![self.answer_line(p.from, &bytes)];
        if scrubbed != dns::Scrub::Clean {
            let d = DnsInfo {
                id: p.q.id,
                name: Some(p.q.name.clone()),
                qtype: Some(p.q.qtype),
                ..DnsInfo::default()
            };
            lines.push(self.line(p.from, Verdict::Blocked, Some(Reason::Special), d));
        }
        Some((Out::Guest { to: p.from, bytes }, lines))
    }

    /// queries whose upstream took too long: the next one is asked, and
    /// after the last the guest gets SERVFAIL
    pub fn tick(&mut self, now: Instant) -> (Vec<Out>, Vec<Line>) {
        let Policy::Forward { upstreams } = self.policy else {
            return (Vec::new(), Vec::new());
        };
        let late: Vec<u16> = self
            .pending
            .iter()
            .filter(|(_, p)| now.saturating_duration_since(p.asked) >= UPSTREAM_WAIT)
            .map(|(t, _)| *t)
            .collect();
        let (mut out, mut lines) = (Vec::new(), Vec::new());
        for t in late {
            let Some(mut p) = self.pending.remove(&t) else {
                continue;
            };
            if p.upstream + 1 < upstreams {
                p.upstream += 1;
                p.asked = now;
                // a new ticket: a late answer from the last one is no answer
                let ticket = self.ticket();
                out.push(Out::Upstream {
                    upstream: p.upstream,
                    bytes: Self::query(&p, ticket),
                });
                self.pending.insert(ticket, p);
            } else {
                let bytes = dns::build_answer(&p.q, p.rd, 2, &[], 0);
                lines.push(self.answer_line(p.from, &bytes));
                out.push(Out::Guest { to: p.from, bytes });
            }
        }
        (out, lines)
    }

    /// the cached answer to `q` for a guest that takes `max`: its id and
    /// its question's case put back, and the ttls aged by the time it was
    /// kept, rounded up, so the guest never keeps it past what upstream
    /// said. an expired one goes
    fn cached(&mut self, q: &Question, max: usize, now: Instant) -> Option<Vec<u8>> {
        let k = cache_key(q);
        let c = self.cache.get(&k)?;
        if now >= c.until {
            self.cache.remove(&k);
            return None;
        }
        let kept = now.saturating_duration_since(c.got);
        let secs = kept.as_secs() + u64::from(kept.subsec_nanos() > 0);
        let aged = dns::aged(&c.bytes, u32::try_from(secs).unwrap_or(u32::MAX))?;
        dns::answer_for_guest(&aged, c.ticket, q, max)
    }

    /// an upstream's answer to `q`, kept for its ttl (CACHE_TTL at most)
    /// when it's one worth keeping. a full cache drops what's expired, then
    /// the entry closest to expiring
    fn keep(&mut self, q: &Question, b: &[u8], ticket: u16, now: Instant) {
        if b.len() > CACHE_BYTES {
            return;
        }
        let Some(ttl) = dns::cache_ttl(b) else {
            return;
        };
        let ttl = Duration::from_secs(u64::from(ttl)).min(CACHE_TTL);
        if ttl.is_zero() {
            return;
        }
        let k = cache_key(q);
        if !self.cache.contains_key(&k) && self.cache.len() >= CACHE_ENTRIES {
            self.cache.retain(|_, c| c.until > now);
            if self.cache.len() >= CACHE_ENTRIES
                && let Some(old) = self
                    .cache
                    .iter()
                    .min_by_key(|(_, c)| c.until)
                    .map(|(k, _)| k.clone())
            {
                self.cache.remove(&old);
            }
        }
        self.cache.insert(
            k,
            Cached {
                bytes: b.to_vec(),
                ticket,
                got: now,
                until: now + ttl,
            },
        );
    }

    /// whether a query from there is still waiting for its answer
    pub fn waiting(&self, from: From) -> bool {
        self.pending.values().any(|p| p.from == from)
    }

    /// a guest's tcp stream closed: what it still waits for is dropped
    pub fn closed(&mut self, from: From) {
        self.pending.retain(|_, p| p.from != from);
    }
}

/// names the host's own resolver answers from its tables, the LAN or a
/// vpn: a single label (it may be the host's name, or go out as llmnr), the
/// reserved local zones, and reverse lookups of private addresses
fn local_only(labels: &[Vec<u8>]) -> bool {
    let l: Vec<String> = labels
        .iter()
        .map(|x| String::from_utf8_lossy(x).to_ascii_lowercase())
        .collect();
    let l: Vec<&str> = l.iter().map(String::as_str).collect();
    if l.len() == 1 || matches!(l.last(), Some(&("local" | "localhost" | "internal"))) {
        return true;
    }
    if l.ends_with(&["home", "arpa"]) {
        return true;
    }
    if l.ends_with(&["in-addr", "arpa"]) {
        let o: Vec<Option<u8>> = l[..l.len() - 2]
            .iter()
            .rev()
            .map(|x| x.parse().ok())
            .collect();
        return matches!(
            o[..],
            [Some(0 | 10 | 127), ..]
                | [Some(192), Some(168), ..]
                | [Some(169), Some(254), ..]
                | [Some(172), Some(16..=31), ..]
                | [Some(100), Some(64..=127), ..]
        );
    }
    if l.ends_with(&["ip6", "arpa"]) {
        let n: Vec<&str> = l[..l.len() - 2].iter().rev().copied().collect();
        return matches!(
            n[..],
            ["f", "c" | "d", ..] | ["f", "e", "8" | "9" | "a" | "b", ..]
        ) || (n.len() == 32 && n[..31].iter().all(|x| *x == "0") && n[31] == "1");
    }
    false
}

/// fake mode's answer to any question: A gets the gateway, PTR NXDOMAIN, ANY
/// NOTIMP, everything else NOERROR with nothing in it. built from the parsed
/// question, never from the guest's bytes
pub fn fake_answer(q: &Question, rd: bool, gateway: Ipv4Addr) -> Vec<u8> {
    match (q.qclass, q.qtype) {
        (1, 1) => dns::build_answer(q, rd, 0, &[gateway], FAKE_TTL),
        (1, 12) => dns::build_answer(q, rd, 3, &[], 0),
        (c, t) if c != 1 || t == 255 => dns::build_answer(q, rd, 4, &[], 0),
        _ => dns::build_answer(q, rd, 0, &[], 0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::tests::{query, response};

    const GW: Ipv4Addr = Ipv4Addr::new(172, 29, 217, 1);
    const U: From = From {
        port: 5000,
        tcp: false,
    };

    fn fwd(n: usize) -> Resolver {
        Resolver::new(Policy::Forward { upstreams: n }, GW, 77, Instant::now())
    }

    /// the one query that went upstream, and its ticket
    fn asked(out: &[Out]) -> (usize, Vec<u8>, u16) {
        match out {
            [Out::Upstream { upstream, bytes }] => (
                *upstream,
                bytes.clone(),
                u16::from_be_bytes([bytes[0], bytes[1]]),
            ),
            o => panic!("{o:?}"),
        }
    }

    /// the name a PTR lookup of this ip6 address asks
    fn ptr6(a: &str) -> String {
        let ip: std::net::Ipv6Addr = a.parse().unwrap();
        let nibbles: Vec<String> = ip
            .octets()
            .iter()
            .flat_map(|b| [b >> 4, b & 15])
            .map(|n| format!("{n:x}"))
            .collect();
        nibbles.iter().rev().cloned().collect::<Vec<_>>().join(".") + ".ip6.arpa"
    }

    #[test]
    fn names_of_the_host_and_its_lan_stay_here() {
        let t0 = Instant::now();
        let mut local = vec![
            ("_gateway".to_string(), 1),
            ("_outbound".into(), 1),
            ("myhost".into(), 1),
            ("myhost".into(), 28),
            ("printer.local".into(), 1),
            ("x.localhost".into(), 1),
            ("db.internal".into(), 1),
            ("nas.home.arpa".into(), 1),
            ("5.1.168.192.in-addr.arpa".into(), 12),
            ("9.0.0.10.in-addr.arpa".into(), 12),
            ("9.0.16.172.in-addr.arpa".into(), 12),
            ("9.0.31.172.in-addr.arpa".into(), 12),
            ("9.0.64.100.in-addr.arpa".into(), 12),
            ("9.0.127.100.in-addr.arpa".into(), 12),
            ("9.0.254.169.in-addr.arpa".into(), 12),
            ("1.0.0.127.in-addr.arpa".into(), 12),
            ("1.0.0.0.in-addr.arpa".into(), 12),
        ];
        for a in ["::1", "fd00::5", "fc00::1", "fe80::1", "febf::1"] {
            local.push((ptr6(a), 12));
        }
        for (name, qtype) in local {
            let mut r = fwd(1);
            let (out, lines) = r.guest_query(U, &query(7, &name, qtype), t0);
            assert!(
                matches!(&out[..], [Out::Guest { bytes, .. }] if bytes[3] & 15 == 3),
                "{name}: {out:?}"
            );
            assert_eq!(r.in_flight(), 0, "{name}");
            assert!(
                matches!(
                    &lines[0],
                    Line::Dns {
                        verdict: Verdict::Blocked,
                        ..
                    }
                ),
                "{name}"
            );
        }
        // what is public still goes out
        for (name, qtype) in [
            ("example.com".to_string(), 1),
            ("8.8.8.8.in-addr.arpa".into(), 12),
            ("9.0.15.172.in-addr.arpa".into(), 12),
            ("9.0.32.172.in-addr.arpa".into(), 12),
            ("9.0.63.100.in-addr.arpa".into(), 12),
            ("9.0.128.100.in-addr.arpa".into(), 12),
            ("localhost.example.org".into(), 1),
            (ptr6("2606:4700::1111"), 12),
        ] {
            let mut r = fwd(1);
            let (out, _) = r.guest_query(U, &query(7, &name, qtype), t0);
            assert!(
                matches!(&out[..], [Out::Upstream { .. }]),
                "{name}: {out:?}"
            );
        }
    }

    #[test]
    fn a_question_goes_upstream_rebuilt() {
        let mut r = fwd(2);
        let t0 = Instant::now();
        let mut q = query(0x4242, "github.com", 1);
        q[11] = 1;
        q.extend([0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 8, 0, 8, 0, 4, 0, 1, 24, 0]);
        q.extend(b"junk");
        let (out, lines) = r.guest_query(U, &q, t0);
        let (up, bytes, ticket) = asked(&out);
        assert_eq!(up, 0);
        assert_ne!(ticket, 0x4242);
        // exactly burner's query: no ECS, no junk
        assert_eq!(
            bytes,
            dns::build_query(ticket, &[b"github".to_vec(), b"com".to_vec()], 1)
        );
        match &lines[..] {
            [
                Line::Dns {
                    dst,
                    sport,
                    verdict,
                    dns,
                    ..
                },
            ] => {
                assert_eq!((*dst, *sport, *verdict), (GW, 5000, Verdict::Allowed));
                assert_eq!((dns.id, dns.name.as_deref()), (0x4242, Some("github.com")));
            }
            l => panic!("{l:?}"),
        }
        // a late or wrong answer is dropped: another upstream, another id,
        // another name
        let ans = response(ticket, "github.com", &[[140, 82, 112, 3]]);
        assert!(r.upstream_answer(1, &ans, t0).is_none());
        assert!(
            r.upstream_answer(0, &response(ticket ^ 1, "github.com", &[]), t0)
                .is_none()
        );
        assert!(
            r.upstream_answer(0, &response(ticket, "gitlab.com", &[]), t0)
                .is_none()
        );
        let (o, lines) = r.upstream_answer(0, &ans, t0).unwrap();
        let [line] = &lines[..] else { panic!() };
        let Out::Guest { to, bytes } = o else {
            panic!()
        };
        assert_eq!(to, U);
        assert_eq!(&bytes[..2], &[0x42, 0x42]);
        match line {
            Line::Answer { dns, .. } => assert_eq!(dns.answers.len(), 2),
            l => panic!("{l:?}"),
        }
        // answered once: the same again is nobody's
        assert!(r.upstream_answer(0, &ans, t0).is_none());
        assert_eq!(r.in_flight(), 0);
    }

    #[test]
    fn slow_upstreams_then_servfail() {
        let mut r = fwd(2);
        let t0 = Instant::now();
        let (out, _) = r.guest_query(U, &query(9, "a.example", 1), t0);
        let (_, _, first) = asked(&out);
        assert!(r.tick(t0 + Duration::from_secs(1)).0.is_empty());
        let (out, _) = r.tick(t0 + UPSTREAM_WAIT);
        let (up, _, second) = asked(&out);
        assert_eq!(up, 1);
        assert_ne!(first, second);
        // the first upstream's answer is too late now
        assert!(
            r.upstream_answer(0, &response(first, "a.example", &[]), t0)
                .is_none()
        );
        let (out, lines) = r.tick(t0 + UPSTREAM_WAIT * 2);
        match &out[..] {
            [Out::Guest { bytes, .. }] => {
                let a = dns::parse_response(bytes).unwrap();
                assert_eq!((a.id, a.rcode), (9, 2));
            }
            o => panic!("{o:?}"),
        }
        assert_eq!(lines.len(), 1);
        assert_eq!(r.in_flight(), 0);
    }

    #[test]
    fn limits() {
        let mut r = fwd(1);
        let t0 = Instant::now();
        // the burst, then the rate: the rest are logged as blocked, rate
        let mut up = 0;
        let mut rated = 0;
        for i in 0..60u16 {
            let (out, lines) = r.guest_query(
                From {
                    port: 1000 + i,
                    tcp: false,
                },
                &query(i, "x.y", 1),
                t0,
            );
            up += out.len();
            if matches!(
                &lines[..],
                [Line::Dns {
                    verdict: Verdict::Blocked,
                    reason: Some(Reason::Rate),
                    ..
                }]
            ) {
                rated += 1;
            }
        }
        assert_eq!((up, rated), (50, 10));
        // never more than 64 in flight, however much time passes
        let mut r = fwd(1);
        for i in 0..100u16 {
            let at = t0 + Duration::from_millis(100 * u64::from(i));
            r.guest_query(
                From {
                    port: 2000 + i,
                    tcp: false,
                },
                &query(i, "x.y", 1),
                at,
            );
            r.pending.values_mut().for_each(|p| p.asked = at);
        }
        assert_eq!(r.in_flight(), IN_FLIGHT);
        // the same query again while it's out is no second query, but
        // another type with the same id and port is
        let mut r = fwd(1);
        assert_eq!(r.guest_query(U, &query(1, "x.y", 1), t0).0.len(), 1);
        assert_eq!(r.guest_query(U, &query(1, "x.y", 1), t0).0.len(), 0);
        assert_eq!(r.guest_query(U, &query(1, "x.y", 28), t0).0.len(), 1);
        assert_eq!(r.in_flight(), 2);
    }

    /// a guest's query answered from upstream once, with `ips` (ttl 60)
    fn answered(r: &mut Resolver, from: From, id: u16, name: &str, at: Instant) {
        let (out, _) = r.guest_query(from, &query(id, name, 1), at);
        let (_, _, t) = asked(&out);
        r.upstream_answer(0, &response(t, name, &[[140, 82, 112, 3]]), at)
            .unwrap();
    }

    #[test]
    fn a_name_asked_again_comes_from_the_cache() {
        let mut r = fwd(1);
        let t0 = Instant::now();
        answered(&mut r, U, 1, "registry-1.docker.io", t0);
        let tokens = r.tokens;
        // again, another id and port, another case: from the cache, the
        // guest's id put back, logged as asked and answered, no token taken
        let other = From {
            port: 5001,
            tcp: false,
        };
        let (out, lines) = r.guest_query(other, &query(7, "Registry-1.Docker.IO", 1), t0);
        let Some(Out::Guest { to, bytes }) = out.first() else {
            panic!("{out:?}")
        };
        assert_eq!((*to, out.len()), (other, 1));
        let a = dns::parse_response(bytes).unwrap();
        assert_eq!(a.id, 7);
        assert!(
            a.records
                .contains(&dns::Data::A(Ipv4Addr::new(140, 82, 112, 3)))
        );
        assert!(matches!(
            &lines[..],
            [
                Line::Dns {
                    verdict: Verdict::Allowed,
                    ..
                },
                Line::Answer { .. }
            ]
        ));
        assert_eq!(r.tokens, tokens);
        assert_eq!(r.in_flight(), 0);
        // another type is another question
        assert_eq!(
            asked(
                &r.guest_query(U, &query(8, "registry-1.docker.io", 28), t0)
                    .0
            )
            .0,
            0
        );
    }

    #[test]
    fn hits_take_no_token_however_many() {
        let mut r = fwd(1);
        let t0 = Instant::now();
        answered(&mut r, U, 1, "a.example", t0);
        // far past the burst, at one instant: every one served
        for i in 0..500u16 {
            let (out, _) = r.guest_query(
                From {
                    port: 1000 + i,
                    tcp: false,
                },
                &query(i, "a.example", 1),
                t0,
            );
            assert!(matches!(&out[..], [Out::Guest { .. }]), "{i}");
        }
        // and the bucket is as the first lookup left it: 49 more go
        // upstream, then the rate limit
        let mut up = 0;
        for i in 0..60u16 {
            let (out, _) = r.guest_query(U, &query(i, &format!("n{i}.example"), 1), t0);
            up += out.len();
        }
        assert_eq!(up, 49);
    }

    #[test]
    fn cached_answers_expire() {
        let mut r = fwd(1);
        let t0 = Instant::now();
        answered(&mut r, U, 1, "a.example", t0);
        let hit = |r: &mut Resolver, at| {
            matches!(
                &r.guest_query(U, &query(2, "a.example", 1), at).0[..],
                [Out::Guest { .. }]
            )
        };
        // the answer's ttl is 60
        assert!(hit(&mut r, t0 + Duration::from_secs(59)));
        assert!(!hit(&mut r, t0 + Duration::from_secs(60)));
        // never past CACHE_TTL, whatever the ttl says
        let mut r = fwd(1);
        let (out, _) = r.guest_query(U, &query(1, "b.example", 1), t0);
        let (_, _, t) = asked(&out);
        let mut ans = response(t, "b.example", &[[1, 2, 3, 4]]);
        let n = ans.len();
        // the A record's ttl, then the cname's: a day each
        ans[n - 10..n - 6].copy_from_slice(&86400u32.to_be_bytes());
        let c = ans.len() - 16 - 12;
        ans[c..c + 4].copy_from_slice(&86400u32.to_be_bytes());
        assert_eq!(dns::cache_ttl(&ans), Some(86400));
        r.upstream_answer(0, &ans, t0).unwrap();
        let hit = |r: &mut Resolver, at| {
            matches!(
                &r.guest_query(U, &query(2, "b.example", 1), at).0[..],
                [Out::Guest { .. }]
            )
        };
        assert!(hit(&mut r, t0 + CACHE_TTL - Duration::from_secs(1)));
        assert!(!hit(&mut r, t0 + CACHE_TTL));
    }

    #[test]
    fn the_cache_is_capped() {
        let mut r = fwd(1);
        let mut t = Instant::now();
        for i in 0..CACHE_ENTRIES as u16 + 10 {
            // a second apart, past the rate's refill
            t += Duration::from_millis(100);
            answered(&mut r, U, i, &format!("n{i}.example"), t);
            assert!(r.cache.len() <= CACHE_ENTRIES);
        }
        assert_eq!(r.cache.len(), CACHE_ENTRIES);
        // the oldest went first, the newest are there
        assert!(
            !r.cache
                .contains_key(&(vec![b"n0".to_vec(), b"example".to_vec()], 1))
        );
        let last = format!("n{}", CACHE_ENTRIES + 9);
        assert!(
            r.cache
                .contains_key(&(vec![last.into_bytes(), b"example".to_vec()], 1))
        );
    }

    #[test]
    fn what_isnt_cached() {
        let t0 = Instant::now();
        let again = |r: &mut Resolver| r.guest_query(U, &query(2, "a.example", 1), t0).0;
        // SERVFAIL, a cut answer, a ttl of 0, an answer with no records
        for edit in [
            (|a: &mut Vec<u8>| a[3] = 0x82) as fn(&mut Vec<u8>),
            |a| a[2] |= 0x02,
            |a| {
                let n = a.len();
                a[n - 10..n - 6].fill(0);
            },
            |a| {
                a[6..8].fill(0);
            },
        ] {
            let mut r = fwd(1);
            let (out, _) = r.guest_query(U, &query(1, "a.example", 1), t0);
            let (_, _, t) = asked(&out);
            let mut ans = response(t, "a.example", &[[1, 2, 3, 4]]);
            edit(&mut ans);
            let _ = r.upstream_answer(0, &ans, t0);
            assert!(matches!(&again(&mut r)[..], [Out::Upstream { .. }]));
        }
        // the upstream's own timeout: SERVFAIL from burner, nothing kept
        let mut r = fwd(1);
        r.guest_query(U, &query(1, "a.example", 1), t0);
        r.tick(t0 + UPSTREAM_WAIT);
        assert!(r.cache.is_empty());
        // a rate-limited query is still refused as before, cache or not
        let mut r = fwd(1);
        r.tokens = 0.0;
        let (out, lines) = r.guest_query(U, &query(1, "c.example", 1), t0);
        assert!(out.is_empty());
        assert!(matches!(
            &lines[..],
            [Line::Dns {
                reason: Some(Reason::Rate),
                ..
            }]
        ));
    }

    /// NXDOMAIN with a SOA in authority: ttl 3600, minimum 30
    fn nxdomain(id: u16, name: &str) -> Vec<u8> {
        let mut a = query(id, name, 1);
        a[2] = 0x81;
        a[3] = 0x83;
        a[9] = 1;
        a.extend([0xc0, 12, 0, 6, 0, 1, 0, 0, 0x0e, 0x10, 0, 22]);
        a.extend([0, 0]); // mname, rname: the root
        a.extend(1u32.to_be_bytes());
        a.extend(7200u32.to_be_bytes());
        a.extend(900u32.to_be_bytes());
        a.extend(86400u32.to_be_bytes());
        a.extend(30u32.to_be_bytes());
        a
    }

    /// a guest that caches what it gets for its ttl: until when it would
    /// keep this answer, got at `at`
    fn kept_until(bytes: &[u8], at: Instant) -> Instant {
        let negative = bytes[3] & 0xf == 3;
        let t = dns::tests::ttls(bytes);
        // rfc 2308: a negative answer lives for min(SOA ttl, SOA minimum)
        let secs = if negative {
            *t.iter().min().unwrap()
        } else {
            *t.iter().max().unwrap()
        };
        at + Duration::from_secs(u64::from(secs))
    }

    #[test]
    fn hits_say_what_is_left_of_the_ttl() {
        let mut r = fwd(1);
        let t0 = Instant::now();
        answered(&mut r, U, 1, "a.example", t0);
        let hit = |r: &mut Resolver, at| match &r.guest_query(U, &query(2, "a.example", 1), at).0[..]
        {
            [Out::Guest { bytes, .. }] => bytes.clone(),
            o => panic!("{o:?}"),
        };
        // both records said 60 at t0
        for (after, left) in [(0, 60), (20_000, 40), (59_000, 1), (59_500, 0)] {
            let at = t0 + Duration::from_millis(after);
            let b = hit(&mut r, at);
            assert_eq!(dns::tests::ttls(&b), [left, left], "{after}ms");
            assert!(kept_until(&b, at) <= t0 + Duration::from_secs(60));
        }
        // a negative answer: the SOA's ttl and its minimum both aged, so a
        // guest keeps it no longer than upstream's 30 s
        let (out, _) = r.guest_query(U, &query(3, "nope.example", 1), t0);
        let (_, _, t) = asked(&out);
        r.upstream_answer(0, &nxdomain(t, "nope.example"), t0)
            .unwrap();
        let (out, _) = r.guest_query(
            U,
            &query(4, "nope.example", 1),
            t0 + Duration::from_secs(29),
        );
        let [Out::Guest { bytes, .. }] = &out[..] else {
            panic!("{out:?}")
        };
        assert_eq!(dns::tests::ttls(bytes), [3600 - 29, 1]);
        assert!(kept_until(bytes, t0 + Duration::from_secs(29)) <= t0 + Duration::from_secs(30));
    }

    #[test]
    fn answers_carry_each_guests_own_case() {
        let mut r = fwd(1);
        let t0 = Instant::now();
        // upstream answers in its own case: the guest still gets its own
        let (out, _) = r.guest_query(U, &query(1, "Registry-1.Docker.io", 1), t0);
        let (_, _, t) = asked(&out);
        let (o, _) = r
            .upstream_answer(0, &response(t, "registry-1.docker.io", &[[1, 2, 3, 4]]), t0)
            .unwrap();
        let Out::Guest { bytes, .. } = o else {
            panic!()
        };
        let q = query(1, "Registry-1.Docker.io", 1);
        assert_eq!(&bytes[12..q.len()], &q[12..]);
        // and from the cache, each 0x20 guest its own question back
        for (i, name) in [
            "rEgIsTrY-1.dOcKeR.Io",
            "REGISTRY-1.DOCKER.IO",
            "registry-1.docker.io",
        ]
        .iter()
        .enumerate()
        {
            let q = query(10 + i as u16, name, 1);
            let (out, _) = r.guest_query(U, &q, t0);
            let [Out::Guest { bytes, .. }] = &out[..] else {
                panic!("{out:?}")
            };
            assert_eq!(&bytes[12..q.len()], &q[12..], "{name}");
            assert_eq!(dns::parse_response(bytes).unwrap().records.len(), 2);
        }
    }

    #[test]
    fn negative_answers_keep_the_soa_minimum() {
        let a = nxdomain(1, "nope.example");
        assert_eq!(dns::cache_ttl(&a), Some(30));
        // a query is no answer
        assert_eq!(dns::cache_ttl(&query(1, "a.example", 1)), None);
    }

    #[test]
    fn what_burner_answers_itself() {
        let mut r = fwd(1);
        let t0 = Instant::now();
        let ans = |out: Vec<Out>| match &out[..] {
            [Out::Guest { bytes, .. }] => bytes.clone(),
            o => panic!("{o:?}"),
        };
        // garbage with an id: FORMERR; without one, nothing
        let (out, lines) = r.guest_query(U, b"\x12\x34\x01\x00junk", t0);
        assert_eq!(&ans(out)[..4], &[0x12, 0x34, 0x80, 0x81]);
        assert!(matches!(&lines[..], [Line::Dns { dns, .. }] if dns.malformed));
        assert!(r.guest_query(U, b"x", t0).0.is_empty());
        // another opcode: NOTIMP
        let mut q = query(3, "a.b", 1);
        q[2] |= 1 << 3;
        assert_eq!(ans(r.guest_query(U, &q, t0).0)[3] & 0xf, 4);
        // class CH: NOTIMP, asked of nobody
        let mut q = query(4, "version.bind", 16);
        let n = q.len();
        q[n - 1] = 3;
        assert_eq!(ans(r.guest_query(U, &q, t0).0)[3] & 0xf, 4);
        // no upstream at all: SERVFAIL
        let mut r = fwd(0);
        assert_eq!(ans(r.guest_query(U, &query(5, "a.b", 1), t0).0)[3] & 0xf, 2);
    }

    #[test]
    fn too_big_for_udp_comes_back_cut() {
        let mut r = fwd(1);
        let t0 = Instant::now();
        let (out, _) = r.guest_query(U, &query(1, "big.example", 1), t0);
        let (_, _, t) = asked(&out);
        let ips: Vec<[u8; 4]> = (0..60).map(|i| [93, 184, 216, i]).collect();
        let (o, _) = r
            .upstream_answer(0, &response(t, "big.example", &ips), t0)
            .unwrap();
        let Out::Guest { bytes, .. } = o else {
            panic!()
        };
        assert!(bytes.len() <= 512 && bytes[2] & 2 != 0);
        // over tcp it fits
        let tcp = From {
            port: 6000,
            tcp: true,
        };
        let (out, _) = r.guest_query(tcp, &query(2, "big.example", 1), t0);
        let (_, _, t) = asked(&out);
        let (o, _) = r
            .upstream_answer(0, &response(t, "big.example", &ips), t0)
            .unwrap();
        let Out::Guest { bytes, .. } = o else {
            panic!()
        };
        assert!(bytes.len() > 512 && bytes[2] & 2 == 0);
        // a stream that closed takes its question with it
        let (out, _) = r.guest_query(tcp, &query(3, "c.example", 1), t0);
        assert_eq!(out.len(), 1);
        r.closed(tcp);
        assert_eq!(r.in_flight(), 0);
    }

    #[test]
    fn fake_answers_every_name() {
        let mut r = Resolver::new(Policy::Fake { gateway: GW }, GW, 1, Instant::now());
        let t0 = Instant::now();
        let ask = |r: &mut Resolver, t: u16| {
            let (out, lines) = r.guest_query(U, &query(7, "anything.example", t), t0);
            assert!(matches!(
                &lines[0],
                Line::Dns {
                    verdict: Verdict::Faked,
                    ..
                }
            ));
            match &out[..] {
                [Out::Guest { bytes, .. }] => dns::parse_response(bytes).unwrap(),
                o => panic!("{o:?}"),
            }
        };
        let a = ask(&mut r, 1);
        assert_eq!((a.rcode, a.records.clone()), (0, vec![dns::Data::A(GW)]));
        for (t, rcode) in [(28, 0), (65, 0), (15, 0), (16, 0), (12, 3), (255, 4)] {
            let a = ask(&mut r, t);
            assert_eq!((a.rcode, a.records.len()), (rcode, 0), "type {t}");
        }
        assert_eq!(r.in_flight(), 0);
        assert!(r.tick(t0 + Duration::from_secs(60)).0.is_empty());
        // a malformed one too: answered FORMERR, logged as faked
        let (out, lines) = r.guest_query(U, b"\x12\x34\x01\x00junk", t0);
        assert!(matches!(&out[..], [Out::Guest { bytes, .. }] if bytes[3] & 0xf == 1));
        assert!(matches!(
            &lines[..],
            [Line::Dns {
                verdict: Verdict::Faked,
                dns,
                ..
            }] if dns.malformed
        ));
    }

    #[test]
    fn what_a_vm_cant_reach_is_not_told_to_it() {
        let blocked = [(u32::from(Ipv4Addr::new(203, 0, 114, 0)), 24)];
        for (ip, no) in [
            ("10.1.2.3", true),
            ("172.16.0.1", true),
            ("172.31.255.255", true),
            ("172.32.0.1", false),
            ("192.168.0.9", true),
            ("127.0.0.1", true),
            ("169.254.169.254", true),
            ("100.64.0.1", true),
            ("100.128.0.1", false),
            ("0.1.2.3", true),
            ("224.0.0.251", true),
            ("203.0.114.9", true),
            ("8.8.8.8", false),
            ("1.1.1.1", false),
            ("fe80::1", true),
            ("fc00::1", true),
            ("fd12:3456::1", true),
            ("ff02::fb", true),
            ("::1", true),
            ("::", true),
            ("::ffff:10.0.0.1", true),
            ("::ffff:8.8.8.8", false),
            ("::ffff:203.0.114.9", true),
            ("64:ff9b::a00:1", true),
            ("64:ff9b::808:808", false),
            ("64:ff9b:1::1", true),
            ("2606:4700:4700::1111", false),
            ("2001:4860:4860::8888", false),
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            assert_eq!(unreachable(ip, &blocked), no, "{ip}");
        }
    }

    use crate::dns::tests::{Rr, reply};

    /// a name asked and answered by `ans`, built from its ticket: what the
    /// guest got and the lines
    fn through(
        r: &mut Resolver,
        name: &str,
        at: Instant,
        ans: impl Fn(u16) -> Vec<u8>,
    ) -> (Vec<u8>, Vec<Line>) {
        let (out, _) = r.guest_query(U, &query(0x4242, name, 1), at);
        let (_, _, t) = asked(&out);
        let (o, lines) = r.upstream_answer(0, &ans(t), at).unwrap();
        let Out::Guest { bytes, .. } = o else {
            panic!()
        };
        (bytes, lines)
    }

    fn blocked_rows(lines: &[Line]) -> usize {
        lines
            .iter()
            .filter(|l| {
                matches!(
                    l,
                    Line::Dns { verdict: Verdict::Blocked, reason: Some(Reason::Special), dns, .. }
                        if dns.name.as_deref() == Some("db.corp.example")
                )
            })
            .count()
    }

    #[test]
    fn an_answer_of_private_addresses_is_nxdomain_and_logged() {
        let mut r = fwd(1);
        let t0 = Instant::now();
        let n = "db.corp.example";
        let (bytes, lines) = through(&mut r, n, t0, |t| {
            reply(
                t,
                n,
                &[Rr::A([10, 0, 0, 5]), Rr::A([192, 168, 1, 5])],
                &[],
                &[],
            )
        });
        let a = crate::dns::parse_response(&bytes).unwrap();
        assert_eq!((a.id, a.rcode, a.records.len()), (0x4242, 3, 0));
        assert_eq!(blocked_rows(&lines), 1);
        match &lines[0] {
            Line::Answer { dns, .. } => assert_eq!((dns.rcode, dns.answers.len()), (Some(3), 0)),
            l => panic!("{l:?}"),
        }
        // nothing of it kept: asked again, it goes upstream again
        let (out, _) = r.guest_query(U, &query(9, n, 1), t0);
        asked(&out);
    }

    #[test]
    fn a_cname_chain_into_a_private_address_is_nxdomain() {
        let mut r = fwd(1);
        let n = "db.corp.example";
        let (bytes, lines) = through(&mut r, n, Instant::now(), |t| {
            reply(
                t,
                n,
                &[Rr::Cname("x"), Rr::Cname("y"), Rr::A([172, 20, 0, 9])],
                &[],
                &[],
            )
        });
        assert_eq!(crate::dns::parse_response(&bytes).unwrap().rcode, 3);
        assert_eq!(blocked_rows(&lines), 1);
        let (bytes, _) = through(&mut r, "v6.corp.example", Instant::now(), |t| {
            reply(t, "v6.corp.example", &[Rr::Aaaa("fd00::7")], &[], &[])
        });
        assert_eq!(crate::dns::parse_response(&bytes).unwrap().rcode, 3);
    }

    #[test]
    fn a_mixed_answer_keeps_what_is_public_and_only_that_is_cached() {
        let mut r = fwd(1);
        let t0 = Instant::now();
        let n = "db.corp.example";
        let (bytes, lines) = through(&mut r, n, t0, |t| {
            reply(
                t,
                n,
                &[
                    Rr::A([10, 0, 0, 5]),
                    Rr::A([93, 184, 216, 34]),
                    Rr::Aaaa("fe80::1"),
                    Rr::Aaaa("2606:2800::1"),
                ],
                &[],
                &[Rr::A([10, 9, 9, 9])],
            )
        });
        let a = crate::dns::parse_response(&bytes).unwrap();
        assert_eq!(a.rcode, 0);
        assert_eq!(
            a.records,
            [
                crate::dns::Data::A(Ipv4Addr::new(93, 184, 216, 34)),
                crate::dns::Data::Aaaa("2606:2800::1".parse().unwrap()),
            ]
        );
        assert_eq!(bytes[10..12], [0, 0]);
        assert_eq!(blocked_rows(&lines), 1);
        match &lines[0] {
            Line::Answer { dns, .. } => assert_eq!(dns.answers.len(), 2),
            l => panic!("{l:?}"),
        }
        // the cache serves the stripped one, with no second row
        let (out, lines) = r.guest_query(U, &query(2, n, 1), t0 + Duration::from_secs(1));
        let [Out::Guest { bytes, .. }] = &out[..] else {
            panic!("{out:?}")
        };
        assert_eq!(crate::dns::parse_response(bytes).unwrap().records.len(), 2);
        assert_eq!(blocked_rows(&lines), 0);
    }

    #[test]
    fn a_public_answer_goes_through_as_it_came() {
        let mut r = fwd(1);
        let n = "github.com";
        let (bytes, lines) = through(&mut r, n, Instant::now(), |t| {
            reply(t, n, &[Rr::Cname("x"), Rr::A([140, 82, 112, 3])], &[], &[])
        });
        let a = crate::dns::parse_response(&bytes).unwrap();
        assert_eq!((a.rcode, a.records.len()), (0, 2));
        assert!(matches!(&lines[..], [Line::Answer { .. }]));
    }

    #[test]
    fn the_hosts_own_ranges_count_too() {
        let mut r = fwd(1);
        r.set_blocked(&[(Ipv4Addr::new(93, 184, 216, 0), 24)]);
        let n = "db.corp.example";
        let (bytes, lines) = through(&mut r, n, Instant::now(), |t| {
            reply(t, n, &[Rr::A([93, 184, 216, 34])], &[], &[])
        });
        assert_eq!(crate::dns::parse_response(&bytes).unwrap().rcode, 3);
        assert_eq!(blocked_rows(&lines), 1);
    }
}
