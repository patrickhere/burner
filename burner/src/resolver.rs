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
use std::net::Ipv4Addr;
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
const RATE: f64 = 20.0;
const BURST: f64 = 50.0;
/// at most this many upstreams
pub const UPSTREAMS: usize = 3;
/// what a faked A answer lives for
const FAKE_TTL: u32 = 5;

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
    tokens: f64,
    filled: Instant,
    /// burner's query ids: a keyed hash of a counter, with keys the OS's
    /// random gave this process, so one id seen upstream says nothing of
    /// the next
    ids: std::collections::hash_map::RandomState,
    next_id: u64,
}

impl Resolver {
    /// `seed` starts burner's query ids: random from the driver, so an
    /// upstream on the path can't guess them
    pub fn new(policy: Policy, gateway: Ipv4Addr, seed: u16, now: Instant) -> Resolver {
        Resolver {
            policy,
            gateway,
            pending: HashMap::new(),
            tokens: BURST,
            filled: now,
            ids: std::collections::hash_map::RandomState::new(),
            next_id: u64::from(seed),
        }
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
        _now: Instant,
    ) -> Option<(Out, Line)> {
        let ticket = u16::from_be_bytes([*b.first()?, *b.get(1)?]);
        let p = self.pending.get(&ticket)?;
        if p.upstream != upstream {
            return None;
        }
        let bytes = dns::answer_for_guest(b, ticket, &p.q, p.max)?;
        let p = self.pending.remove(&ticket)?;
        let line = self.answer_line(p.from, &bytes);
        Some((Out::Guest { to: p.from, bytes }, line))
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

    /// whether a query from there is still waiting for its answer
    pub fn waiting(&self, from: From) -> bool {
        self.pending.values().any(|p| p.from == from)
    }

    /// a guest's tcp stream closed: what it still waits for is dropped
    pub fn closed(&mut self, from: From) {
        self.pending.retain(|_, p| p.from != from);
    }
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
        let (o, line) = r.upstream_answer(0, &ans, t0).unwrap();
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
        let ips: Vec<[u8; 4]> = (0..60).map(|i| [10, 0, 0, i]).collect();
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
}
