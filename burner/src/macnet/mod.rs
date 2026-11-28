//! `burner macnet`: the network for one VM on macOS. libkrun hands the guest's
//! virtio-net frames to one end of a unixgram socketpair, this process holds
//! the other end, acts as the guest's gateway and opens real host connections
//! only for what the policy allows. no root, no packet filter. burner run
//! starts it in the VMM's process group, so it goes when the VM does, and it
//! exits on its own once the VM's end of the socket closes.

pub(crate) mod net;
pub(crate) mod policy;
pub(crate) mod route;
pub(crate) mod sandbox;

use std::io;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, ExitCode, Stdio};

use clap::Args;

use crate::config::Config;
use crate::sys;
use policy::{Mode, Policy};

/// macos sizes a unix datagram socket's buffers for a few frames and caps a
/// datagram at 2k. both ends get room for bursts and for 64k datagrams
pub const SOCK_RCVBUF: libc::c_int = 4 << 20;
pub const SOCK_SNDBUF: libc::c_int = 64 << 10;

#[derive(Args)]
pub struct MacnetArgs {
    /// this process's end of a unixgram socketpair, one ethernet frame per datagram
    #[arg(long)]
    fd: i32,
    /// web: tcp 80 and 443. open: any tcp port but mail. dns to the resolvers in both
    #[arg(long)]
    mode: String,
    /// a dns server the guest may use (udp and tcp 53), repeatable
    #[arg(long)]
    resolver: Vec<Ipv4Addr>,
    /// a resolver burner's own dns asks for the guest's questions to the
    /// gateway, repeatable, at most 3. reached the way the mac's own
    /// lookups go, never as a guest destination
    #[arg(long)]
    upstream: Vec<Ipv4Addr>,
    /// an extra range the guest must never reach, repeatable
    #[arg(long)]
    block: Vec<String>,
    /// the public address net.block_public_ip found, blocked too
    #[arg(long)]
    public_ip: Option<Ipv4Addr>,
    /// the guest's address and prefix (what burner's ip= hands it)
    #[arg(long, default_value = "172.29.217.2/30")]
    guest: String,
    /// this process's address on the guest's network
    #[arg(long, default_value = "172.29.217.1")]
    gateway: Ipv4Addr,
    /// bytes a second each way, 0 for no limit
    #[arg(long, default_value_t = 0)]
    rate: u64,
    /// log every connection and refusal to stderr
    #[arg(short)]
    v: bool,
    /// write the connection log's events here, one JSON line each, never
    /// blocking: what doesn't fit is counted as lost
    #[arg(long)]
    events: Option<i32>,
    /// --net fake with the run's CA: a pipe its key comes down once, read
    /// and closed before the sandbox
    #[arg(long)]
    ca_key_fd: Option<i32>,
    /// run --expose: a unixgram socket burner run sends one end of a stream
    /// pair down for each connection to the VM's exposed port
    #[arg(long, requires = "expose_port")]
    expose_fd: Option<i32>,
    /// the VM's port those go to
    #[arg(long, requires = "expose_fd", value_parser = clap::value_parser!(u16).range(1..))]
    expose_port: Option<u16>,
}

pub struct Link {
    pub fd: i32,
    pub upstreams: Vec<Ipv4Addr>,
    pub guest: Ipv4Addr,
    pub prefix: u8,
    pub gateway: Ipv4Addr,
    pub rate: u64,
    pub verbose: bool,
    pub events: Option<i32>,
    /// fake mode: the run's CA, for the guest's tls
    pub ca: Option<std::sync::Arc<crate::fakenet::ca::Ca>>,
    /// run --expose: the socket connections come down, and the VM's port
    pub expose: Option<(i32, u16)>,
}

pub fn main(a: MacnetArgs) -> ExitCode {
    match start(a) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("burner net: {e}");
            ExitCode::from(1)
        }
    }
}

fn start(a: MacnetArgs) -> io::Result<()> {
    // 256 open files by default: fewer than the flows and dns sockets allowed
    nofile(1024);
    let bad = |what: &str| io::Error::new(io::ErrorKind::InvalidInput, what.to_string());
    let mode = Mode::parse(&a.mode).ok_or_else(|| bad("--mode must be web, open or fake"))?;
    let mut block = Vec::new();
    for b in &a.block {
        block.push(policy::parse_cidr(b).ok_or_else(|| bad("bad --block"))?);
    }
    let (ip, prefix) = policy::parse_cidr(&a.guest).ok_or_else(|| bad("bad --guest"))?;
    if !(1..=30).contains(&prefix) || !policy::inside(a.gateway, ip, prefix) || a.gateway == ip {
        return Err(bad(
            "--gateway must be another address on the --guest network",
        ));
    }
    let pol = Policy::new(mode, a.resolver, &block, a.public_ip, (ip, prefix));
    // the run's CA, read whole and its pipe closed before the sandbox
    let ca = match a.ca_key_fd {
        Some(_) if mode != Mode::Fake => return Err(bad("--ca-key-fd is for fake mode")),
        Some(fd) => {
            // no core file once the key is in here
            crate::fakenet::ca::no_dumps()?;
            let secret = read_key(fd);
            // SAFETY: closing the pipe we were handed
            unsafe { libc::close(fd) };
            let ca = secret
                .and_then(|s| crate::fakenet::ca::Ca::from_secret(&s))
                .ok_or_else(|| bad("--ca-key-fd didn't carry the run's CA"))?;
            Some(std::sync::Arc::new(ca))
        }
        None => None,
    };
    // fake mode opens nothing on the host at all, so its sandbox allows
    // nothing past the fds it has: no network either
    if mode == Mode::Fake {
        if !a.upstream.is_empty() {
            return Err(bad("fake mode asks no --upstream"));
        }
        sandbox::apply(sandbox::NOTHING)?;
    } else {
        sandbox::enter()?;
    }
    if a.upstream.len() > crate::resolver::UPSTREAMS {
        return Err(bad("at most 3 --upstream"));
    }
    let args = Link {
        fd: a.fd,
        upstreams: a.upstream,
        guest: ip,
        prefix,
        gateway: a.gateway,
        rate: a.rate,
        verbose: a.v,
        events: a.events,
        ca,
        expose: a.expose_fd.zip(a.expose_port),
    };
    net::run(&args, pol)
}

/// everything on fd to its end, no more than the CA's pipe ever carries
fn read_key(fd: i32) -> Option<zeroize::Zeroizing<Vec<u8>>> {
    use crate::fakenet::ca::SECRET_MAX;
    let mut v = zeroize::Zeroizing::new(vec![0u8; SECRET_MAX + 1]);
    let mut n = 0;
    loop {
        // SAFETY: read into the rest of a live buffer
        let r = unsafe { libc::read(fd, v[n..].as_mut_ptr().cast(), v.len() - n) };
        match r {
            0 => break,
            r if r > 0 => {
                n += r as usize;
                if n > SECRET_MAX {
                    return None;
                }
            }
            _ if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted => {}
            _ => return None,
        }
    }
    v.truncate(n);
    Some(v)
}

fn nofile(want: libc::rlim_t) {
    let mut r = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit and setrlimit on a live local
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut r) == 0 && r.rlim_cur < want {
            r.rlim_cur = want.min(r.rlim_max);
            libc::setrlimit(libc::RLIMIT_NOFILE, &r);
        }
    }
}

/// a running macnet. dropping it stops it and waits for it
pub struct Proc(Child);

impl Proc {
    pub fn id(&self) -> u32 {
        self.0.id()
    }
}

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// start macnet on its end of the pair, in the VMM's process group: whatever
/// stops the VM (teardown, burner kill, the reaper) signals that group. what it
/// says goes to `log`, the VM's log, never the caller's terminal. `upstreams`
/// is what upstreams() gave burner run, none under fake
#[allow(clippy::too_many_arguments)]
pub fn spawn(
    cfg: &Config,
    mode: crate::net::Mode,
    s: &crate::net::Slot,
    upstreams: &[Ipv4Addr],
    fd: OwnedFd,
    group: u32,
    log: std::fs::File,
    events: Option<OwnedFd>,
    expose: Option<(OwnedFd, u16)>,
) -> io::Result<Proc> {
    let raw = fd.as_raw_fd();
    let ev = events.as_ref().map(|e| e.as_raw_fd());
    let xfd = expose.as_ref().map(|(f, _)| f.as_raw_fd());
    let mut cmd = Command::new(sys::self_exe());
    cmd.arg("macnet")
        .args(["--fd", &raw.to_string(), "--mode", mode.name()])
        .args(["--guest", &format!("{}/30", s.guest)])
        .args(["--gateway", &s.host.to_string()])
        .args(["--rate", &cfg.net.rate.to_string()]);
    for r in &cfg.net.resolvers {
        cmd.args(["--resolver", &r.to_string()]);
    }
    for u in upstreams {
        cmd.args(["--upstream", &u.to_string()]);
    }
    if let Some(e) = ev {
        cmd.args(["--events", &e.to_string()]);
    }
    if let Some((f, port)) = &expose {
        cmd.args(["--expose-fd", &f.as_raw_fd().to_string()])
            .args(["--expose-port", &port.to_string()]);
    }
    // the run's CA: its key down a pipe once, and burner run's copy gone
    let key = match mode {
        crate::net::Mode::Fake => crate::fakenet::ca::take()
            .map(|m| key_pipe(&m.secret))
            .transpose()?,
        _ => None,
    };
    let kfd = key.as_ref().map(|k| k.as_raw_fd());
    if let Some(k) = kfd {
        cmd.args(["--ca-key-fd", &k.to_string()]);
    }
    for b in &cfg.net.block {
        cmd.args(["--block", b]);
    }
    // a stale answer from this same network still counts for an hour, as on
    // linux: the old address is more likely still the router's than not
    if cfg.net.block_public_ip {
        let (ip, _) = crate::net::public_ip(cfg).ok_or_else(|| {
            io::Error::other(
                "net.block_public_ip is on but there's no public address for this network",
            )
        })?;
        cmd.args(["--public-ip", &ip.to_string()]);
    }
    cmd.process_group(group as libc::pid_t);
    let fds = sys::open_fds()?;
    // SAFETY: close_strays and inherit only call fcntl and close
    unsafe {
        cmd.pre_exec(move || {
            let keep: Vec<RawFd> = std::iter::once(raw)
                .chain(ev)
                .chain(kfd)
                .chain(xfd)
                .collect();
            sys::close_strays(&fds, &keep);
            inherit(raw)?;
            kfd.map_or(Ok(()), inherit)?;
            xfd.map_or(Ok(()), inherit)?;
            ev.map_or(Ok(()), inherit)
        });
    }
    let child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(log)
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .current_dir("/")
        .spawn()?;
    drop(fd);
    drop(key);
    // macnet holds the write end now: the reader sees it close when macnet goes
    drop(events);
    drop(expose);
    Ok(Proc(child))
}

/// a pipe holding `secret` and nothing more: its read end (close-on-exec,
/// spawn clears that for the child), the write end closed
fn key_pipe(secret: &[u8]) -> io::Result<OwnedFd> {
    use std::io::Write;
    use std::os::fd::FromRawFd;
    let mut fds = [0; 2];
    // SAFETY: pipe into a live array of two
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: both fds are new and ours
    let (r, w) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    for f in [&r, &w] {
        // SAFETY: fcntl on an fd we own
        unsafe { libc::fcntl(f.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) };
    }
    // far less than a pipe holds, so this never waits on the reader
    std::fs::File::from(w).write_all(secret)?;
    Ok(r)
}

/// the resolvers macnet's own dns asks: net.dns's, ipv4 only, since the
/// guest's network has no ipv6 and macnet binds them to an interface the
/// ipv4 way
pub fn upstreams(cfg: &Config) -> io::Result<Vec<Ipv4Addr>> {
    let all = crate::net::dns_upstreams(cfg).map_err(|e| io::Error::other(format!("{e:#}")))?;
    let v4: Vec<Ipv4Addr> = all
        .iter()
        .filter_map(|a| match a {
            std::net::IpAddr::V4(a) => Some(*a),
            std::net::IpAddr::V6(_) => None,
        })
        .collect();
    if v4.is_empty() {
        return Err(io::Error::other(
            "this mac's resolvers are all ipv6, which burner's dns doesn't ask yet. set net.dns = \"resolvers\" in the config",
        ));
    }
    Ok(v4)
}

/// for doctor: start macnet the way burner run does, on a socket whose other
/// end is already closed. it has to get into its sandbox and its loop, see the
/// VM gone and exit cleanly
pub fn probe() -> Result<(), String> {
    let (vm_end, net_end) = pair().map_err(|e| e.to_string())?;
    drop(vm_end);
    let raw = net_end.as_raw_fd();
    let mut cmd = Command::new(sys::self_exe());
    cmd.args(["macnet", "-v", "--fd", &raw.to_string(), "--mode", "web"])
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .current_dir("/");
    let fds = sys::open_fds().map_err(|e| e.to_string())?;
    // SAFETY: close_strays and inherit only call fcntl and close
    unsafe {
        cmd.pre_exec(move || {
            sys::close_strays(&fds, &[raw]);
            inherit(raw)
        });
    }
    let out = sys::run_timeout(&mut cmd, None, std::time::Duration::from_secs(10))
        .map_err(|e| e.to_string())?;
    drop(net_end);
    let err = String::from_utf8_lossy(&out.stderr);
    if out.status.success() && err.contains("socket closed, exiting") {
        return Ok(());
    }
    Err(err
        .lines()
        .last()
        .map_or_else(|| format!("exited with {}", out.status), str::to_string))
}

/// the two ends of a VM's network, close-on-exec and with big enough buffers:
/// (the VMM's, macnet's)
pub fn pair() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut sv = [-1; 2];
    // SAFETY: socketpair fills two fds, owned right after
    let (a, b) = unsafe {
        if libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, sv.as_mut_ptr()) != 0 {
            return Err(io::Error::last_os_error());
        }
        (OwnedFd::from_raw_fd(sv[0]), OwnedFd::from_raw_fd(sv[1]))
    };
    for fd in [&a, &b] {
        let fd = fd.as_raw_fd();
        // SAFETY: fcntl on an fd we own
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
            return Err(io::Error::last_os_error());
        }
        setopt(fd, libc::SO_RCVBUF, SOCK_RCVBUF)?;
        setopt(fd, libc::SO_SNDBUF, SOCK_SNDBUF)?;
    }
    Ok((a, b))
}

/// the connection log's pipe: (burner run's read end, macnet's write end),
/// close-on-exec, and the write end never raises SIGPIPE
pub fn events_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut p = [-1; 2];
    // SAFETY: pipe fills two fds, owned right after
    let (r, w) = unsafe {
        if libc::pipe(p.as_mut_ptr()) != 0 {
            return Err(io::Error::last_os_error());
        }
        (OwnedFd::from_raw_fd(p[0]), OwnedFd::from_raw_fd(p[1]))
    };
    for fd in [r.as_raw_fd(), w.as_raw_fd()] {
        // SAFETY: fcntl on fds we own
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    // SAFETY: fcntl on an fd we own
    unsafe { libc::fcntl(w.as_raw_fd(), libc::F_SETNOSIGPIPE, 1) };
    Ok((r, w))
}

/// run --expose's socket: (burner run's end, macnet's), unix datagrams,
/// close-on-exec
pub fn expose_pair() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut sv = [-1; 2];
    // SAFETY: socketpair fills two fds, owned right after
    let (a, b) = unsafe {
        if libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, sv.as_mut_ptr()) != 0 {
            return Err(io::Error::last_os_error());
        }
        (OwnedFd::from_raw_fd(sv[0]), OwnedFd::from_raw_fd(sv[1]))
    };
    for fd in [&a, &b] {
        // SAFETY: fcntl on an fd we own
        if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    // SAFETY: fcntl on an fd we own
    unsafe { libc::fcntl(a.as_raw_fd(), libc::F_SETNOSIGPIPE, 1) };
    Ok((a, b))
}

/// one fd down a unix socket, with a byte so the datagram isn't empty
pub fn send_fd(sock: RawFd, fd: RawFd) -> io::Result<()> {
    let mut byte = *b"c";
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: 1,
    };
    // SAFETY: CMSG_SPACE only does arithmetic
    let space = unsafe { libc::CMSG_SPACE(size_of::<RawFd>() as u32) } as usize;
    let mut ctl = vec![0u8; space];
    // SAFETY: a msghdr over live buffers, the cmsg header written inside ctl
    unsafe {
        let mut m: libc::msghdr = std::mem::zeroed();
        m.msg_iov = &mut iov;
        m.msg_iovlen = 1;
        m.msg_control = ctl.as_mut_ptr().cast();
        m.msg_controllen = space as _;
        let c = libc::CMSG_FIRSTHDR(&m);
        (*c).cmsg_level = libc::SOL_SOCKET;
        (*c).cmsg_type = libc::SCM_RIGHTS;
        (*c).cmsg_len = libc::CMSG_LEN(size_of::<RawFd>() as u32) as _;
        std::ptr::write_unaligned(libc::CMSG_DATA(c).cast::<RawFd>(), fd);
        if libc::sendmsg(sock, &m, 0) != 1 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// the fd one datagram from send_fd carried, never waiting. Ok(None) when
/// there's nothing to read, Err when the socket's other end is gone. a
/// datagram with anything but one fd closes what it had and is skipped
pub fn recv_fd(sock: RawFd) -> io::Result<Option<OwnedFd>> {
    let mut byte = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: 1,
    };
    // room for a few, so extra ones are seen and closed, never left open
    // SAFETY: CMSG_SPACE only does arithmetic
    let space = unsafe { libc::CMSG_SPACE(4 * size_of::<RawFd>() as u32) } as usize;
    let mut ctl = vec![0u8; space];
    // SAFETY: a msghdr over live buffers; the cmsgs read are the kernel's
    unsafe {
        let mut m: libc::msghdr = std::mem::zeroed();
        m.msg_iov = &mut iov;
        m.msg_iovlen = 1;
        m.msg_control = ctl.as_mut_ptr().cast();
        m.msg_controllen = space as _;
        let n = libc::recvmsg(sock, &mut m, libc::MSG_DONTWAIT);
        if n < 0 {
            let e = io::Error::last_os_error();
            return match e.raw_os_error() {
                Some(libc::EAGAIN | libc::EINTR) => Ok(None),
                _ => Err(e),
            };
        }
        if n == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        let mut got: Vec<OwnedFd> = Vec::new();
        let mut c = libc::CMSG_FIRSTHDR(&m);
        while !c.is_null() {
            if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
                let data = libc::CMSG_DATA(c).cast::<RawFd>();
                let len = (*c).cmsg_len as usize - libc::CMSG_LEN(0) as usize;
                for i in 0..len / size_of::<RawFd>() {
                    got.push(OwnedFd::from_raw_fd(std::ptr::read_unaligned(data.add(i))));
                }
            }
            c = libc::CMSG_NXTHDR(&m, c);
        }
        let cut = m.msg_flags & libc::MSG_CTRUNC != 0;
        if got.len() == 1 && !cut {
            return Ok(got.pop());
        }
        Ok(None)
    }
}

/// for pre_exec: let exactly this fd through to the exec'd child
pub fn inherit(fd: RawFd) -> io::Result<()> {
    // SAFETY: fcntl is async-signal-safe and only touches the child's fd table
    if unsafe { libc::fcntl(fd, libc::F_SETFD, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn setopt(fd: RawFd, opt: libc::c_int, val: libc::c_int) -> io::Result<()> {
    // SAFETY: setsockopt reads one int from a live local
    let r = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            opt,
            (&val as *const libc::c_int).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
