//! linux: `burner __gateway`, one per run with a network, started by burner
//! run the way the network log's reader is: a uid of its own for the VM, a
//! syscall allowlist, rlimits, killed with the run. it answers the guest's
//! dns at the VM's own gateway address through resolver.rs, and asks
//! upstream on sockets root connected before it started. it can't open,
//! bind or connect a socket itself, so it can only talk to its own VM's
//! wire and send dns to the resolvers root picked.
//!
//! fds: 0 /dev/null, 1 the pipe its log lines go down, 3 udp bound to the
//! gateway's port 53 on the VM's tap, 4 a tcp listener the same, 5 in fake
//! mode a tcp listener on the gateway's FAKE_PORT that every tcp connection
//! from the tap is redirected to, 6.. one udp socket connected to each
//! upstream's port 53 (none in fake mode, which asks nobody), and in fake
//! mode with the run's CA, 7 the pipe its key comes down once, read and
//! closed before the filter goes on. log lines are written
//! blocking, before what they say goes anywhere: a run that stops reading
//! them stops its dns, never gets a lookup it didn't log

use std::io;
use std::net::Ipv4Addr;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use crate::resolver::{From, Out, Policy, Resolver};

pub const GATEWAY_ARG: &str = "__gateway";

/// the guest's udp dns
const UDP: i32 = 3;
/// the guest's tcp dns
const TCP: i32 = 4;
/// fake mode's caught connections
const FAKE: i32 = 5;
/// caught connections open at once: what the fd limit leaves
const CAUGHT: usize = 32;
/// linux's getsockopt for a redirected connection's destination
const SO_ORIGINAL_DST: libc::c_int = 80;

/// burner run's SIGTERM at the end of the run: say what every caught
/// connection was in the middle of, then go
static TERM: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

extern "C" fn on_term(_: libc::c_int) {
    TERM.store(true, std::sync::atomic::Ordering::SeqCst);
}

/// one connection fake mode caught
struct Caught {
    fd: i32,
    s: crate::fakenet::Session,
    out: Vec<u8>,
    /// done once out is sent
    closing: bool,
}

/// where a redirected connection was headed
fn original_dst(fd: i32) -> Option<(Ipv4Addr, u16)> {
    // SAFETY: a zeroed sockaddr_in is valid
    let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut len = size_of::<libc::sockaddr_in>() as libc::socklen_t;
    // SAFETY: getsockopt into a live sockaddr_in of its size
    let r = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_IP,
            SO_ORIGINAL_DST,
            (&mut sa as *mut libc::sockaddr_in).cast(),
            &mut len,
        )
    };
    (r == 0).then(|| {
        (
            Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr)),
            u16::from_be(sa.sin_port),
        )
    })
}

/// a connection queued on listener `fd`, and where it came from
fn accept(fd: i32) -> Option<(i32, libc::sockaddr_in)> {
    // SAFETY: a zeroed sockaddr_in is valid
    let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut len = size_of::<libc::sockaddr_in>() as libc::socklen_t;
    // SAFETY: accept4 into a live address
    let c = unsafe {
        libc::accept4(
            fd,
            (&mut sa as *mut libc::sockaddr_in).cast(),
            &mut len,
            libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
        )
    };
    (c >= 0).then_some((c, sa))
}

/// a connection just accepted that isn't kept, closed. the guest's (a
/// stream whose questions go unread, a caught connection with no row) is a
/// record lost, so the log can't say it's whole; anyone else's is nothing
fn refuse(fd: i32, from_guest: bool) -> Option<crate::netlog::Line> {
    // SAFETY: closing the fd accept just gave us
    unsafe { libc::close(fd) };
    from_guest.then_some(crate::netlog::Line::Lost { n: 1 })
}
/// the first upstream; the rest follow
const UP0: i32 = 6;
/// fake mode with the run's CA: the pipe its key comes down
pub const KEY: i32 = 7;
/// web and open: the pipe the ranges its answers may not hold come down,
/// closed at its end
pub const BLOCKED: i32 = 9;
/// the most the blocked ranges may take: key_pipe sizes the pipe for it
pub const BLOCKED_MAX: usize = 32 << 10;
/// tcp streams from the guest at once, and how long one may idle
const STREAMS: usize = 8;
const STREAM_IDLE: Duration = Duration::from_secs(10);
/// what a tcp stream may hold unread or unsent
const STREAM_BUF: usize = 2 + 65535;

/// the messages the guest's streams get taken apart per second, all of
/// them together: the filter holds datagrams to the same rate, but once a
/// stream is open it sees none of what goes over it
struct Budget {
    tokens: f64,
    at: Instant,
}

impl Budget {
    fn new(now: Instant) -> Budget {
        Budget {
            tokens: f64::from(crate::net::GW_DNS_BURST),
            at: now,
        }
    }

    /// the whole messages out of a stream's input, taken off its front: the
    /// ones the budget allows, and how many it didn't
    fn messages(&mut self, inb: &mut Vec<u8>, now: Instant) -> (Vec<Vec<u8>>, u64) {
        let (mut msgs, mut dropped, mut at) = (Vec::new(), 0, 0);
        while inb.len() - at >= 2 {
            let want = usize::from(u16::from_be_bytes([inb[at], inb[at + 1]]));
            if inb.len() - at < 2 + want {
                break;
            }
            if self.take(now) {
                msgs.push(inb[at + 2..at + 2 + want].to_vec());
            } else {
                dropped += 1;
            }
            at += 2 + want;
        }
        inb.drain(..at);
        (msgs, dropped)
    }

    fn take(&mut self, now: Instant) -> bool {
        let dt = now.saturating_duration_since(self.at).as_secs_f64();
        self.at = now;
        let top = f64::from(crate::net::GW_DNS_BURST);
        self.tokens = (self.tokens + dt * f64::from(crate::net::GW_DNS_PPS)).min(top);
        if self.tokens < 1.0 {
            return false;
        }
        self.tokens -= 1.0;
        true
    }
}

/// the gateway's syscalls, all of them. sendto to the guest's udp socket
/// may carry the guest's address; every other socket is connected, so
/// sendto there carries none. nothing opens, binds, connects, execs, forks
/// or signals anything but itself
pub fn allow_list(pid: u32) -> Vec<libc::sock_filter> {
    use crate::seccomp::{BASE, Cond, Filter};
    let f =
        Filter::new()
            .plain(BASE)
            .plain(&[libc::SYS_recvfrom, libc::SYS_close, libc::SYS_ppoll]);
    // poll is ppoll on aarch64, its own call on x86_64
    #[cfg(target_arch = "x86_64")]
    let f = f.plain(&[libc::SYS_poll]);
    f.arg_in(libc::SYS_write, 0, &[1, 2])
        .arg_in(libc::SYS_accept4, 0, &[TCP as u32, FAKE as u32])
        // a caught connection's destination before the redirect:
        // SO_ORIGINAL_DST, nothing else
        .any_of(
            libc::SYS_getsockopt,
            &[&[
                Cond::In(1, vec![libc::SOL_IP as u32]),
                Cond::In(2, vec![SO_ORIGINAL_DST as u32]),
            ]],
        )
        .any_of(
            libc::SYS_sendto,
            &[&[Cond::In(0, vec![UDP as u32])], &[Cond::Null(4)]],
        )
        .arg_in(libc::SYS_tgkill, 0, &[pid])
        .no_exec_memory()
        .build()
}

/// a stream from the guest over tcp: two-byte lengths, then messages
struct Stream {
    fd: i32,
    from: From,
    inb: Vec<u8>,
    out: Vec<u8>,
    last: Instant,
    /// the guest is done sending (a half close): the stream ends once its
    /// answers are out
    eof: bool,
}

/// every fd this process has is one of `want`, by /proc/self/fd (the
/// listing's own fd aside). false when that can't be read
fn only_these_fds(want: &[i32]) -> bool {
    let Ok(rd) = std::fs::read_dir("/proc/self/fd") else {
        return false;
    };
    for e in rd {
        let Ok(e) = e else { return false };
        let Some(fd) = e.file_name().to_str().and_then(|n| n.parse::<i32>().ok()) else {
            return false;
        };
        if want.contains(&fd) {
            continue;
        }
        // the directory this is reading, and nothing else
        let link = std::fs::read_link(e.path()).unwrap_or_default();
        let s = link.to_string_lossy();
        if !(s.starts_with("/proc/") && s.ends_with("/fd")) {
            return false;
        }
    }
    true
}

/// reads of a socket that's going before what's left on it is called lost
const DRAIN_READS: usize = 64;

/// what's still queued on a caught connection that's going, through its
/// session; past DRAIN_READS, a record lost
fn drain_caught(c: &mut Caught, buf: &mut [u8], now: Instant) -> Vec<crate::netlog::Line> {
    let mut lines = Vec::new();
    for _ in 0..DRAIN_READS {
        match recv(c.fd, buf, None) {
            Got::Bytes(len) => lines.extend(c.s.input(&buf[..len], now).lines),
            Got::End => {
                if !c.s.closed() {
                    lines.extend(c.s.eof(now).lines);
                }
                return lines;
            }
            Got::Again => return lines,
        }
    }
    lines.push(crate::netlog::Line::Lost { n: 1 });
    lines
}

/// what's still queued on a dns stream that's going: each whole question
/// asked (and logged); past DRAIN_READS, a record lost
fn drain_stream(
    s: &mut Stream,
    r: &mut Resolver,
    budget: &mut Budget,
    buf: &mut [u8],
    now: Instant,
) -> Vec<crate::netlog::Line> {
    let mut lines = Vec::new();
    let mut reads = 0;
    loop {
        let (msgs, dropped) = budget.messages(&mut s.inb, now);
        for msg in msgs {
            lines.extend(r.guest_query(s.from, &msg, now).1);
        }
        if dropped > 0 {
            lines.push(crate::netlog::Line::Lost { n: dropped });
        }
        if s.eof {
            return lines;
        }
        if reads == DRAIN_READS {
            lines.push(crate::netlog::Line::Lost { n: 1 });
            return lines;
        }
        let room = STREAM_BUF.saturating_sub(s.inb.len()).min(buf.len());
        match recv(s.fd, &mut buf[..room.max(1)], None) {
            Got::Bytes(len) => {
                reads += 1;
                s.inb.extend_from_slice(&buf[..len]);
            }
            _ => return lines,
        }
    }
}

/// reads at the end, across every socket, before what's left is called lost
const LAST_READS: usize = 4096;

/// burner run's SIGTERM, the VM gone: what's still queued on every socket
/// (a question, a new connection, a request's last bytes) read and logged
/// as if it had come in time, then every caught connection's last words and
/// its bytes. nothing more can come, so this ends; past LAST_READS what's
/// left is a record lost
#[allow(clippy::too_many_arguments)]
fn last_words(
    guest: Ipv4Addr,
    fake: Option<&Option<std::sync::Arc<crate::fakenet::ca::Ca>>>,
    r: &mut Resolver,
    budget: &mut Budget,
    caught: &mut Vec<Caught>,
    streams: &mut Vec<Stream>,
    buf: &mut [u8],
    now: Instant,
) -> Vec<crate::netlog::Line> {
    use crate::netlog::Line;
    let mut lines = Vec::new();
    // what's been read (or accepted); at LAST_READS the rest is lost
    let mut reads = 0usize;
    let more = |reads: &mut usize| *reads < LAST_READS;
    let from_guest =
        |sa: &libc::sockaddr_in| Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr)) == guest;
    // questions over udp
    while more(&mut reads) {
        // SAFETY: a zeroed sockaddr_in is valid
        let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        // a datagram of nothing reads as 0, which isn't an end here: the
        // next one may be a question
        let len = match recv(UDP, buf, Some(&mut sa)) {
            Got::Bytes(len) => len,
            Got::End => 0,
            Got::Again => break,
        };
        reads += 1;
        if len > 0 && from_guest(&sa) {
            let from = From {
                port: u16::from_be(sa.sin_port),
                tcp: false,
            };
            lines.extend(r.guest_query(from, &buf[..len], now).1);
        }
    }
    // streams and caught connections nobody accepted yet
    while more(&mut reads) {
        let Some((fd, sa)) = accept(TCP) else { break };
        reads += 1;
        if from_guest(&sa) && streams.len() < STREAMS {
            streams.push(Stream {
                fd,
                from: From {
                    port: u16::from_be(sa.sin_port),
                    tcp: true,
                },
                inb: Vec::new(),
                out: Vec::new(),
                last: now,
                eof: false,
            });
        } else {
            lines.extend(refuse(fd, from_guest(&sa)));
        }
    }
    if let Some(ca) = fake {
        while more(&mut reads) {
            let Some((fd, sa)) = accept(FAKE) else { break };
            reads += 1;
            match original_dst(fd).filter(|_| caught.len() < CAUGHT && from_guest(&sa)) {
                Some((dst, port)) => {
                    let (s, line) = crate::fakenet::Session::with_ca(
                        u16::from_be(sa.sin_port),
                        dst,
                        port,
                        now,
                        ca.clone(),
                    );
                    lines.push(line);
                    caught.push(Caught {
                        fd,
                        s,
                        out: Vec::new(),
                        closing: false,
                    });
                }
                None => lines.extend(refuse(fd, from_guest(&sa))),
            }
        }
    }
    // what's queued on each stream and each caught connection
    for s in streams.iter_mut() {
        while more(&mut reads) {
            // no more than fits, each whole message taken out as it comes
            let room = STREAM_BUF.saturating_sub(s.inb.len()).min(buf.len());
            let Got::Bytes(len) = recv(s.fd, &mut buf[..room.max(1)], None) else {
                break;
            };
            reads += 1;
            s.inb.extend_from_slice(&buf[..len]);
            let (msgs, dropped) = budget.messages(&mut s.inb, now);
            for msg in msgs {
                lines.extend(r.guest_query(s.from, &msg, now).1);
            }
            if dropped > 0 {
                lines.push(Line::Lost { n: dropped });
            }
        }
    }
    for c in caught.iter_mut() {
        while !c.s.closed() && more(&mut reads) {
            match recv(c.fd, buf, None) {
                Got::Bytes(len) => {
                    reads += 1;
                    lines.extend(c.s.input(&buf[..len], now).lines);
                }
                Got::End => lines.extend(c.s.eof(now).lines),
                Got::Again => break,
            }
        }
        lines.extend(c.s.done(now));
    }
    if reads >= LAST_READS {
        lines.push(Line::Lost { n: 1 });
    } else {
        // all of it: the log can be whole
        lines.push(Line::End);
    }
    lines
}

/// the ranges on BLOCKED, one a.b.c.d/p to a line, read to the end and
/// closed. None for one that doesn't read or parse whole
fn read_blocked() -> Option<Vec<(Ipv4Addr, u8)>> {
    let mut v = vec![0u8; BLOCKED_MAX + 1];
    let mut n = 0;
    loop {
        // SAFETY: read into the rest of a live buffer
        let r = unsafe { libc::read(BLOCKED, v[n..].as_mut_ptr().cast(), v.len() - n) };
        match r {
            0 => break,
            r if r > 0 => {
                n += r as usize;
                if n > BLOCKED_MAX {
                    return None;
                }
            }
            _ if errno() == libc::EINTR => {}
            _ => return None,
        }
    }
    // SAFETY: closing the pipe, which is ours
    unsafe { libc::close(BLOCKED) };
    parse_blocked(std::str::from_utf8(&v[..n]).ok()?)
}

/// a.b.c.d/p to a line
fn parse_blocked(text: &str) -> Option<Vec<(Ipv4Addr, u8)>> {
    text.lines()
        .map(|l| {
            let (ip, p) = l.split_once('/')?;
            let p: u8 = p.parse().ok()?;
            (p <= 32).then_some((ip.parse().ok()?, p))
        })
        .collect()
}

/// everything on KEY to its end, no more than the CA's pipe ever carries
fn read_key() -> Option<zeroize::Zeroizing<Vec<u8>>> {
    use crate::fakenet::ca::SECRET_MAX;
    let mut v = zeroize::Zeroizing::new(vec![0u8; SECRET_MAX + 1]);
    let mut n = 0;
    loop {
        // SAFETY: read into the rest of a live buffer
        let r = unsafe { libc::read(KEY, v[n..].as_mut_ptr().cast(), v.len() - n) };
        match r {
            0 => break,
            r if r > 0 => {
                n += r as usize;
                if n > SECRET_MAX {
                    return None;
                }
            }
            _ if errno() == libc::EINTR => {}
            _ => return None,
        }
    }
    v.truncate(n);
    Some(v)
}

fn errno() -> i32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// every byte of b to fd 1, blocking
fn write_all(mut b: &[u8]) -> bool {
    while !b.is_empty() {
        // SAFETY: write from a live slice
        let n = unsafe { libc::write(1, b.as_ptr().cast(), b.len()) };
        if n < 0 {
            if errno() == libc::EINTR {
                continue;
            }
            return false;
        }
        b = &b[n as usize..];
    }
    true
}

fn log(lines: &[crate::netlog::Line]) -> bool {
    lines.iter().all(|l| match serde_json::to_string(l) {
        Ok(mut s) => {
            s.push('\n');
            write_all(s.as_bytes())
        }
        Err(_) => true,
    })
}

/// a datagram to the guest's port, from the gateway's
fn to_guest_udp(guest: Ipv4Addr, port: u16, b: &[u8]) {
    let sa = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: port.to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from_ne_bytes(guest.octets()),
        },
        sin_zero: [0; 8],
    };
    // SAFETY: sendto from a live slice to a live address
    unsafe {
        libc::sendto(
            UDP,
            b.as_ptr().cast(),
            b.len(),
            libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
            (&sa as *const libc::sockaddr_in).cast(),
            size_of::<libc::sockaddr_in>() as u32,
        );
    }
}

/// a datagram or bytes on a connected socket
fn send(fd: i32, b: &[u8]) -> isize {
    // SAFETY: sendto from a live slice, no address
    unsafe {
        libc::sendto(
            fd,
            b.as_ptr().cast(),
            b.len(),
            libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
            std::ptr::null(),
            0,
        )
    }
}

/// what one recv gave: bytes, nothing yet, or the end
enum Got {
    Bytes(usize),
    Again,
    End,
}

fn recv(fd: i32, buf: &mut [u8], from: Option<&mut libc::sockaddr_in>) -> Got {
    let mut len = size_of::<libc::sockaddr_in>() as libc::socklen_t;
    let (sa, lp) = match from {
        Some(f) => ((f as *mut libc::sockaddr_in).cast(), &mut len as *mut _),
        None => (std::ptr::null_mut(), std::ptr::null_mut()),
    };
    // SAFETY: recvfrom into a buffer and address we own
    let n = unsafe {
        libc::recvfrom(
            fd,
            buf.as_mut_ptr().cast(),
            buf.len(),
            libc::MSG_DONTWAIT,
            sa,
            lp,
        )
    };
    match n {
        0 => Got::End,
        n if n > 0 => Got::Bytes(n as usize),
        _ => match errno() {
            libc::EAGAIN | libc::EINTR => Got::Again,
            // a datagram socket reports an earlier send's icmp error here
            libc::ECONNREFUSED | libc::EHOSTUNREACH | libc::ENETUNREACH => Got::Again,
            _ => Got::End,
        },
    }
}

/// the socket fd has the type and family it should: checked before the
/// filter, so a wrong fd layout fails at once instead of serving nothing
fn sock_is(fd: i32, ty: i32) -> bool {
    let get = |opt: i32| -> Option<i32> {
        let mut v: libc::c_int = 0;
        let mut len = size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: getsockopt writes one int into a live local
        let r = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                opt,
                (&mut v as *mut libc::c_int).cast(),
                &mut len,
            )
        };
        (r == 0).then_some(v)
    };
    get(libc::SO_TYPE) == Some(ty)
}

/// child side. args: the guest's address, how many upstreams, the mode
pub fn child_main(guest: Ipv4Addr, gateway: Ipv4Addr, upstreams: usize, mode: &str) -> ExitCode {
    // SAFETY: geteuid has no preconditions
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("burner: {GATEWAY_ARG} is internal and never runs as root");
        return ExitCode::from(2);
    }
    let fake = matches!(mode, "fake" | "fake=sni");
    // fake on its own is fake with the run's CA, which comes on KEY
    let with_ca = mode == "fake";
    let policy = match mode {
        "web" | "open" => Policy::Forward { upstreams },
        _ if fake => Policy::Fake { gateway },
        _ => return ExitCode::from(2),
    };
    let ups: Vec<i32> = (0..upstreams.min(crate::resolver::UPSTREAMS) as i32)
        .map(|i| UP0 + i)
        .collect();
    if !sock_is(UDP, libc::SOCK_DGRAM)
        || !sock_is(TCP, libc::SOCK_STREAM)
        || (fake && (!sock_is(FAKE, libc::SOCK_STREAM) || upstreams != 0))
        || !ups.iter().all(|&u| sock_is(u, libc::SOCK_DGRAM))
        || upstreams > crate::resolver::UPSTREAMS
    {
        eprintln!("burner: {GATEWAY_ARG} is internal, run by burner run");
        return ExitCode::from(2);
    }
    // nothing open but what burner run gave it: an fd it inherited past
    // those (a socket the caller left open) would be one more way out, and
    // the filter can't tell one socket from another
    let mut want: Vec<i32> = vec![0, 1, 2, UDP, TCP];
    if fake {
        want.push(FAKE);
    }
    if with_ca {
        want.push(KEY);
    }
    want.extend(&ups);
    if !fake {
        want.push(BLOCKED);
    }
    if !only_these_fds(&want) {
        eprintln!("burner: {GATEWAY_ARG} has an fd it wasn't given, refusing to run");
        return ExitCode::from(2);
    }
    // exec made it dumpable again: nothing else may attach to it or read
    // its memory, the CA's key in it
    // SAFETY: prctl with plain integer arguments
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return ExitCode::from(2);
    }
    let ca = if with_ca {
        let secret = read_key();
        // SAFETY: closing the key's pipe, which is ours
        unsafe { libc::close(KEY) };
        match secret.and_then(|s| crate::fakenet::ca::Ca::from_secret(&s)) {
            Some(ca) => Some(std::sync::Arc::new(ca)),
            None => {
                eprintln!("burner: {GATEWAY_ARG} didn't get the run's CA");
                return ExitCode::from(2);
            }
        }
    } else {
        None
    };
    // everything it needs up front, before the filter: the seed for its
    // query ids, buffers, the maps' keys
    let mut seed = [0u8; 2];
    // SAFETY: getrandom into a live local
    if unsafe { libc::getrandom(seed.as_mut_ptr().cast(), 2, 0) } != 2 {
        return ExitCode::from(2);
    }
    let now = Instant::now();
    let mut r = Resolver::new(policy, gateway, u16::from_ne_bytes(seed), now);
    if !fake {
        let Some(nets) = read_blocked() else {
            eprintln!("burner: {GATEWAY_ARG} didn't get the blocked ranges");
            return ExitCode::from(2);
        };
        r.set_blocked(&nets);
    }
    let mut buf = vec![0u8; 65536];
    let mut streams: Vec<Stream> = Vec::with_capacity(STREAMS);
    let mut budget = Budget::new(Instant::now());
    let mut caught: Vec<Caught> = Vec::with_capacity(CAUGHT);
    let mut fds: Vec<libc::pollfd> = Vec::with_capacity(8 + STREAMS);
    // SAFETY: a handler that only stores to an atomic, set before the filter
    unsafe { libc::signal(libc::SIGTERM, on_term as *const () as libc::sighandler_t) };
    let mut prog = allow_list(std::process::id());
    if crate::seccomp::install(&mut prog).is_err() {
        return ExitCode::from(2);
    }
    if !write_all(crate::run::netlog_ready().as_bytes()) {
        return ExitCode::SUCCESS;
    }
    loop {
        fds.clear();
        let ev = |fd: i32, out: bool| libc::pollfd {
            fd,
            events: libc::POLLIN | if out { libc::POLLOUT } else { 0 },
            revents: 0,
        };
        fds.push(ev(UDP, false));
        fds.push(ev(TCP, false));
        for &u in &ups {
            fds.push(ev(u, false));
        }
        for s in &streams {
            let mut p = ev(s.fd, !s.out.is_empty());
            if s.eof {
                p.events &= !libc::POLLIN;
            }
            fds.push(p);
        }
        if fake {
            fds.push(ev(FAKE, false));
        }
        for c in &caught {
            let mut p = ev(c.fd, !c.out.is_empty());
            if c.closing {
                p.events &= !libc::POLLIN;
            }
            fds.push(p);
        }
        // SAFETY: poll over a live array of pollfds
        let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, 250) };
        if n < 0 && errno() != libc::EINTR {
            return ExitCode::from(1);
        }
        let now = Instant::now();
        if TERM.load(std::sync::atomic::Ordering::SeqCst) {
            // the run is ending, its VM gone: what's still queued, then
            // every caught connection's last words and its bytes, so the
            // log can say it's whole
            let lines = last_words(
                guest,
                fake.then_some(&ca),
                &mut r,
                &mut budget,
                &mut caught,
                &mut streams,
                &mut buf,
                now,
            );
            log(&lines);
            return ExitCode::SUCCESS;
        }
        let ready = |i: usize| fds[i].revents != 0;
        // streams accepted below have no poll entry until the next round
        let polled = streams.len();
        let mut outs: Vec<Out> = Vec::new();
        // the guest over udp: from its own address only
        if ready(0) {
            for _ in 0..64 {
                let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
                match recv(UDP, &mut buf, Some(&mut sa)) {
                    Got::Bytes(len) => {
                        if Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr)) != guest {
                            continue;
                        }
                        let from = From {
                            port: u16::from_be(sa.sin_port),
                            tcp: false,
                        };
                        let (o, lines) = r.guest_query(from, &buf[..len], now);
                        if !log(&lines) {
                            return ExitCode::SUCCESS;
                        }
                        outs.extend(o);
                    }
                    _ => break,
                }
            }
        }
        // a new tcp stream from the guest
        if ready(1)
            && let Some((fd, sa)) = accept(TCP)
        {
            let from_guest = Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr)) == guest;
            if streams.len() >= STREAMS || !from_guest {
                if let Some(lost) = refuse(fd, from_guest)
                    && !log(&[lost])
                {
                    return ExitCode::SUCCESS;
                }
            } else {
                streams.push(Stream {
                    fd,
                    from: From {
                        port: u16::from_be(sa.sin_port),
                        tcp: true,
                    },
                    inb: Vec::new(),
                    out: Vec::new(),
                    last: now,
                    eof: false,
                });
            }
        }
        // upstreams' answers
        for (k, &u) in ups.iter().enumerate() {
            if !ready(2 + k) {
                continue;
            }
            for _ in 0..64 {
                match recv(u, &mut buf, None) {
                    Got::Bytes(len) => {
                        if let Some((o, lines)) = r.upstream_answer(k, &buf[..len], now) {
                            if !log(&lines) {
                                return ExitCode::SUCCESS;
                            }
                            outs.push(o);
                        }
                    }
                    _ => break,
                }
            }
        }
        // the guest's streams: whole messages out of what came in, what's
        // waiting to go back
        let base = 2 + ups.len();
        let mut gone: Vec<usize> = Vec::new();
        for (j, s) in streams.iter_mut().enumerate() {
            let rev = if j < polled { fds[base + j].revents } else { 0 };
            if rev & libc::POLLOUT != 0 && !s.out.is_empty() {
                let n = send(s.fd, &s.out);
                if n > 0 {
                    s.out.drain(..n as usize);
                    s.last = now;
                } else if n < 0 && !matches!(errno(), libc::EAGAIN | libc::EINTR) {
                    gone.push(j);
                    continue;
                }
            }
            if rev & libc::POLLERR != 0 {
                gone.push(j);
                continue;
            }
            if !s.eof && rev & (libc::POLLIN | libc::POLLHUP) != 0 {
                // never more than fits: a whole message always does, and
                // what's read is taken apart below, so the rest comes next
                // round
                let room = STREAM_BUF.saturating_sub(s.inb.len()).min(buf.len());
                if room > 0 {
                    match recv(s.fd, &mut buf[..room], None) {
                        Got::Bytes(len) => {
                            s.inb.extend_from_slice(&buf[..len]);
                            s.last = now;
                        }
                        Got::Again => {}
                        Got::End => s.eof = true,
                    }
                }
            }
            // past the budget a message is dropped unread, and counted lost
            let (msgs, dropped) = budget.messages(&mut s.inb, now);
            if dropped > 0 && !log(&[crate::netlog::Line::Lost { n: dropped }]) {
                return ExitCode::SUCCESS;
            }
            for msg in msgs {
                let (o, lines) = r.guest_query(s.from, &msg, now);
                if !log(&lines) {
                    return ExitCode::SUCCESS;
                }
                outs.extend(o);
            }
            if now.saturating_duration_since(s.last) >= STREAM_IDLE {
                gone.push(j);
            }
        }
        // fake mode: a new caught connection, what caught ones sent, what
        // goes back, and the ones that are done
        if fake {
            let base = 2 + ups.len() + polled;
            if fds[base].revents != 0 {
                for _ in 0..16 {
                    let Some((fd, sa)) = accept(FAKE) else { break };
                    let dst = original_dst(fd);
                    let from_guest = Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr)) == guest;
                    let Some((dst, port)) = dst.filter(|_| caught.len() < CAUGHT && from_guest)
                    else {
                        if let Some(lost) = refuse(fd, from_guest)
                            && !log(&[lost])
                        {
                            return ExitCode::SUCCESS;
                        }
                        continue;
                    };
                    let (s, line) = crate::fakenet::Session::with_ca(
                        u16::from_be(sa.sin_port),
                        dst,
                        port,
                        now,
                        ca.clone(),
                    );
                    if !log(std::slice::from_ref(&line)) {
                        return ExitCode::SUCCESS;
                    }
                    caught.push(Caught {
                        fd,
                        s,
                        out: Vec::new(),
                        closing: false,
                    });
                }
            }
            let known = fds.len() - base - 1;
            for (j, c) in caught.iter_mut().enumerate() {
                // one accepted just now has no poll entry yet
                let rev = if j < known {
                    fds[base + 1 + j].revents
                } else {
                    0
                };
                if rev & libc::POLLOUT != 0 && !c.out.is_empty() {
                    let n = send(c.fd, &c.out);
                    if n > 0 {
                        c.out.drain(..n as usize);
                    } else if n < 0 && !matches!(errno(), libc::EAGAIN | libc::EINTR) {
                        c.closing = true;
                        c.out.clear();
                    }
                }
                // what came this turn, then the clock: bytes that arrive as
                // a deadline runs out still count
                let (mut got, mut ended) = (0, false);
                if !c.closing && rev & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                    match recv(c.fd, &mut buf, None) {
                        Got::Bytes(len) => got = len,
                        Got::Again => {}
                        Got::End => ended = true,
                    }
                }
                let step = c.s.turn(&buf[..got], ended, now);
                if !log(&step.lines) {
                    return ExitCode::SUCCESS;
                }
                c.out.extend(step.out);
                c.closing |= step.close;
            }
            let mut j = 0;
            while j < caught.len() {
                if caught[j].closing && caught[j].out.is_empty() {
                    let mut c = caught.remove(j);
                    // what the guest sent before it went (a reset, a send
                    // that failed) is still read before its last words
                    let mut lines = drain_caught(&mut c, &mut buf, now);
                    lines.extend(c.s.done(now));
                    if !log(&lines) {
                        return ExitCode::SUCCESS;
                    }
                    // SAFETY: closing a caught connection's fd we own
                    unsafe { libc::close(c.fd) };
                } else {
                    j += 1;
                }
            }
        }
        let (o, lines) = r.tick(now);
        if !log(&lines) {
            return ExitCode::SUCCESS;
        }
        outs.extend(o);
        for o in outs {
            match o {
                Out::Upstream { upstream, bytes } => {
                    if let Some(&u) = ups.get(upstream) {
                        send(u, &bytes);
                    }
                }
                Out::Guest { to, bytes } if !to.tcp => to_guest_udp(guest, to.port, &bytes),
                Out::Guest { to, bytes } => {
                    if let Some(s) = streams.iter_mut().find(|s| s.from == to)
                        && s.out.len() + 2 + bytes.len() <= STREAM_BUF
                    {
                        s.out.extend((bytes.len() as u16).to_be_bytes());
                        s.out.extend(bytes);
                    }
                }
            }
        }
        // a stream the guest is done with ends once nothing more is owed it
        for (j, s) in streams.iter().enumerate() {
            if s.eof && s.out.is_empty() && !r.waiting(s.from) {
                gone.push(j);
            }
        }
        gone.sort_unstable();
        gone.dedup();
        for j in gone.into_iter().rev() {
            let mut s = streams.remove(j);
            // its questions still queued are read and logged first, however
            // it ended
            let lines = drain_stream(&mut s, &mut r, &mut budget, &mut buf, now);
            if !log(&lines) {
                return ExitCode::SUCCESS;
            }
            r.closed(s.from);
            // SAFETY: closing a stream fd we own
            unsafe { libc::close(s.fd) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::seccomp::tests::{attempt, refuses_the_basics};

    #[test]
    fn stream_messages_have_a_budget() {
        use crate::net::{GW_DNS_BURST, GW_DNS_PPS};
        let t0 = Instant::now();
        let mut b = Budget::new(t0);
        let burst = (0..GW_DNS_BURST * 2).filter(|_| b.take(t0)).count();
        assert_eq!(burst, GW_DNS_BURST as usize);
        let later = t0 + Duration::from_secs(1);
        let n = (0..GW_DNS_PPS * 3).filter(|_| b.take(later)).count();
        assert_eq!(n, GW_DNS_PPS as usize);
    }

    /// a socket that's going (an error, a reset, a failed send) still has
    /// what's queued on it read: a caught request's end, a dns question
    #[test]
    fn going_sockets_are_drained() {
        use crate::netlog::Line;
        let pair = || {
            use std::os::fd::IntoRawFd;
            let (a, b) = crate::sys::socketpair(libc::SOCK_STREAM | libc::SOCK_NONBLOCK).unwrap();
            [a.into_raw_fd(), b.into_raw_fd()]
        };
        let send = |fd: i32, b: &[u8]| unsafe {
            libc::write(fd, b.as_ptr().cast(), b.len());
            libc::close(fd);
        };
        let t0 = Instant::now();
        let mut buf = vec![0u8; 65536];
        let sp = pair();
        let (s, _) = crate::fakenet::Session::new(1, Ipv4Addr::new(203, 0, 113, 9), 80, t0);
        let mut c = Caught {
            fd: sp[0],
            s,
            out: Vec::new(),
            closing: true,
        };
        send(sp[1], b"GET /late HTTP/1.1\r\nHost: h\r\n");
        let lines = drain_caught(&mut c, &mut buf, t0);
        assert!(
            lines
                .iter()
                .any(|l| matches!(l, Line::Http { req, .. } if req.path == "/late" && req.cut)),
            "{lines:?}"
        );
        let sp = pair();
        let mut st = Stream {
            fd: sp[0],
            from: From { port: 5, tcp: true },
            inb: Vec::new(),
            out: Vec::new(),
            last: t0,
            eof: false,
        };
        let q = crate::dns::build_query(9, &[b"late".to_vec(), b"example".to_vec()], 1);
        let mut framed = (q.len() as u16).to_be_bytes().to_vec();
        framed.extend(q);
        send(sp[1], &framed);
        let mut r = Resolver::new(
            Policy::Fake {
                gateway: Ipv4Addr::LOCALHOST,
            },
            Ipv4Addr::LOCALHOST,
            1,
            t0,
        );
        let lines = drain_stream(&mut st, &mut r, &mut Budget::new(t0), &mut buf, t0);
        assert!(lines.iter().any(|l| matches!(l, Line::Dns { dns, .. } if dns.name.as_deref() == Some("late.example"))), "{lines:?}");
        // SAFETY: closing what the test opened
        unsafe {
            libc::close(c.fd);
            libc::close(st.fd);
        }
    }

    #[test]
    fn a_closing_stream_is_asked_within_the_budget() {
        use crate::netlog::Line;
        use std::os::fd::IntoRawFd;
        let (a, b) = crate::sys::socketpair(libc::SOCK_STREAM | libc::SOCK_NONBLOCK).unwrap();
        let (fd, other) = (a.into_raw_fd(), b.into_raw_fd());
        let t0 = Instant::now();
        let q = crate::dns::build_query(9, &[b"a".to_vec(), b"example".to_vec()], 1);
        let mut inb = Vec::new();
        for _ in 0..2000 {
            inb.extend((q.len() as u16).to_be_bytes());
            inb.extend(&q);
        }
        let mut st = Stream {
            fd,
            from: From { port: 5, tcp: true },
            inb,
            out: Vec::new(),
            last: t0,
            eof: true,
        };
        let mut r = Resolver::new(
            Policy::Fake {
                gateway: Ipv4Addr::LOCALHOST,
            },
            Ipv4Addr::LOCALHOST,
            1,
            t0,
        );
        let mut buf = vec![0u8; 65536];
        let lines = drain_stream(&mut st, &mut r, &mut Budget::new(t0), &mut buf, t0);
        let asked = lines
            .iter()
            .filter(|l| matches!(l, Line::Dns { .. }))
            .count();
        assert!(asked <= crate::net::GW_DNS_BURST as usize, "{asked}");
        assert!(lines.iter().any(|l| matches!(l, Line::Lost { .. })));
        // SAFETY: closing what the test opened
        unsafe {
            libc::close(fd);
            libc::close(other);
        }
    }

    /// what was queued when burner run said stop is read and logged: a
    /// caught connection's request, a question over udp
    #[test]
    fn last_words_read_whats_queued() {
        // in a child, whose fds 3 to 5 can be the gateway's own
        // SAFETY: the child sets up sockets, reads, and _exits; the parent
        // waits for it
        let st = unsafe {
            let pid = libc::fork();
            assert!(pid >= 0);
            if pid == 0 {
                // nothing of the test binary's open past stdio, so the fds
                // made here are the only ones and no other test's
                // listener is kept open by this child
                crate::seccomp::tests::close_from(3);
                let ok = (|| -> Option<bool> {
                    let sock = |ty: i32| {
                        let fd = libc::socket(libc::AF_INET, ty | libc::SOCK_NONBLOCK, 0);
                        (fd >= 0).then_some(fd)
                    };
                    let lo = libc::sockaddr_in {
                        sin_family: libc::AF_INET as libc::sa_family_t,
                        sin_port: 0,
                        sin_addr: libc::in_addr {
                            s_addr: u32::from(Ipv4Addr::LOCALHOST).to_be(),
                        },
                        sin_zero: [0; 8],
                    };
                    let sl = size_of::<libc::sockaddr_in>() as libc::socklen_t;
                    let u = sock(libc::SOCK_DGRAM)?;
                    libc::bind(u, (&lo as *const libc::sockaddr_in).cast(), sl);
                    libc::dup2(u, UDP);
                    for fd in [TCP, FAKE] {
                        let t = sock(libc::SOCK_STREAM)?;
                        libc::bind(t, (&lo as *const libc::sockaddr_in).cast(), sl);
                        libc::listen(t, 16);
                        libc::dup2(t, fd);
                    }
                    // a question from the "guest" (127.0.0.1) to udp 3
                    let mut at: libc::sockaddr_in = std::mem::zeroed();
                    let mut al = sl;
                    libc::getsockname(UDP, (&mut at as *mut libc::sockaddr_in).cast(), &mut al);
                    let q =
                        crate::dns::build_query(7, &[b"queued".to_vec(), b"example".to_vec()], 1);
                    let c = sock(libc::SOCK_DGRAM)?;
                    // an empty datagram first: it mustn't end the drain
                    libc::sendto(
                        c,
                        q.as_ptr().cast(),
                        0,
                        0,
                        (&at as *const libc::sockaddr_in).cast(),
                        sl,
                    );
                    libc::sendto(
                        c,
                        q.as_ptr().cast(),
                        q.len(),
                        0,
                        (&at as *const libc::sockaddr_in).cast(),
                        sl,
                    );
                    // one dns stream more than the gateway keeps
                    let mut tat: libc::sockaddr_in = std::mem::zeroed();
                    let mut tl = sl;
                    libc::getsockname(TCP, (&mut tat as *mut libc::sockaddr_in).cast(), &mut tl);
                    for _ in 0..=STREAMS {
                        let t = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
                        libc::connect(t, (&tat as *const libc::sockaddr_in).cast(), sl);
                    }
                    // a caught connection with half a request waiting
                    let sp = crate::sys::socketpair(libc::SOCK_STREAM | libc::SOCK_NONBLOCK)
                        .ok()
                        .map(|(a, b)| {
                            use std::os::fd::IntoRawFd;
                            [a.into_raw_fd(), b.into_raw_fd()]
                        })?;
                    let req = b"GET /queued HTTP/1.1\r\nHost: q.example\r\n";
                    libc::write(sp[1], req.as_ptr().cast(), req.len());
                    let t0 = Instant::now();
                    let (s, _) =
                        crate::fakenet::Session::new(1, Ipv4Addr::new(203, 0, 113, 9), 80, t0);
                    let mut caught = vec![Caught {
                        fd: sp[0],
                        s,
                        out: Vec::new(),
                        closing: false,
                    }];
                    let mut r = Resolver::new(
                        Policy::Fake {
                            gateway: Ipv4Addr::LOCALHOST,
                        },
                        Ipv4Addr::LOCALHOST,
                        1,
                        t0,
                    );
                    let mut buf = vec![0u8; 65536];
                    let lines = last_words(
                        Ipv4Addr::LOCALHOST,
                        Some(&None),
                        &mut r,
                        &mut Budget::new(t0),
                        &mut caught,
                        &mut Vec::new(),
                        &mut buf,
                        t0,
                    );
                    use crate::netlog::Line;
                    let http = lines.iter().any(
                        |l| matches!(l, Line::Http { req, .. } if req.path == "/queued" && req.cut),
                    );
                    let dns = lines.iter().any(|l| matches!(l, Line::Dns { dns, .. } if dns.name.as_deref() == Some("queued.example")));
                    let refused = lines
                        .iter()
                        .filter(|l| matches!(l, Line::Lost { .. }))
                        .count()
                        == 1;
                    let bytes = refused
                        && matches!(
                            &lines[lines.len().saturating_sub(2)..],
                            [Line::Bytes { .. }, Line::End]
                        );
                    Some(http && dns && bytes)
                })();
                libc::_exit(if ok == Some(true) { 0 } else { 5 });
            }
            crate::seccomp::tests::wait_child(pid)
        };
        assert_eq!(st, 0);
    }

    #[test]
    fn the_gateways_filter() {
        refuses_the_basics(&allow_list);
        let sys = -libc::SIGSYS;
        let sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        let to = |fd: i32, addr: bool| {
            move || unsafe {
                let p: *const libc::sockaddr = if addr {
                    (&sa as *const libc::sockaddr_in).cast()
                } else {
                    std::ptr::null()
                };
                libc::sendto(fd, b"x".as_ptr().cast(), 1, 0, p, 16);
            }
        };
        // the guest's udp socket with its address; connected ones without
        assert_eq!(attempt(&allow_list, &to(UDP, true)), 0);
        assert_eq!(attempt(&allow_list, &to(UP0, false)), 0);
        assert_eq!(attempt(&allow_list, &to(20, false)), 0);
        // an upstream socket aimed somewhere else: killed
        assert_eq!(attempt(&allow_list, &to(UP0, true)), sys);
        assert_eq!(attempt(&allow_list, &to(UP0 + 1, true)), sys);
        // accept on the dns listener only, log lines to fd 1 only. the
        // listener is the child's own, at TCP and nonblocking, so accept
        // comes straight back whatever else this test binary has open
        let listener = || unsafe {
            let t = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_NONBLOCK, 0);
            let lo = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: 0,
                sin_addr: libc::in_addr {
                    s_addr: u32::from(Ipv4Addr::LOCALHOST).to_be(),
                },
                sin_zero: [0; 8],
            };
            let sl = size_of::<libc::sockaddr_in>() as libc::socklen_t;
            if t < 0
                || libc::bind(t, (&lo as *const libc::sockaddr_in).cast(), sl) != 0
                || libc::listen(t, 1) != 0
                || libc::dup2(t, TCP) != TCP
            {
                libc::_exit(6);
            }
        };
        assert_eq!(
            crate::seccomp::tests::attempt_with(&allow_list, &listener, &|| unsafe {
                libc::accept4(TCP, std::ptr::null_mut(), std::ptr::null_mut(), 0);
            }),
            0
        );
        assert_eq!(
            attempt(&allow_list, &|| unsafe {
                libc::accept4(9, std::ptr::null_mut(), std::ptr::null_mut(), 0);
            }),
            sys
        );
        assert_eq!(
            attempt(&allow_list, &|| unsafe {
                libc::write(UDP, b"x".as_ptr().cast(), 1);
            }),
            sys
        );
        // the run's CA under the filter: a leaf made, a handshake, a request
        // answered inside it
        let m = crate::fakenet::ca::make("burner-0123456789ab", 60).unwrap();
        let ca = std::sync::Arc::new(crate::fakenet::ca::Ca::from_secret(&m.secret).unwrap());
        let tls = || {
            let (got, _) = crate::fakenet::tests::tls_run(
                ca.clone(),
                &[ca.cert()],
                "get.example.com",
                &[],
                b"GET / HTTP/1.1\r\n\r\n",
            );
            if !got.starts_with(b"HTTP/1.1 200 OK") {
                // SAFETY: leaving the forked child
                unsafe { libc::_exit(4) };
            }
        };
        assert_eq!(attempt(&allow_list, &tls), 0);
        for (what, nr) in [
            ("bind", libc::SYS_bind),
            ("listen", libc::SYS_listen),
            ("sendmsg", libc::SYS_sendmsg),
            ("setsockopt", libc::SYS_setsockopt),
        ] {
            assert_eq!(
                attempt(&allow_list, &|| unsafe {
                    libc::syscall(nr, UP0, 0, 0, 0);
                }),
                sys,
                "{what}"
            );
        }
    }

    #[test]
    fn the_blocked_ranges_come_down_whole_or_not_at_all() {
        assert_eq!(
            parse_blocked("10.0.0.0/8\n192.168.1.5/32\n"),
            Some(vec![
                (Ipv4Addr::new(10, 0, 0, 0), 8),
                (Ipv4Addr::new(192, 168, 1, 5), 32)
            ])
        );
        assert_eq!(parse_blocked(""), Some(Vec::new()));
        for bad in ["10.0.0.0", "10.0.0.0/33", "x/8", "10.0.0.0/8\nnope"] {
            assert_eq!(parse_blocked(bad), None, "{bad}");
        }
    }
}
