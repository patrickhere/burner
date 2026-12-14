//! `burner run --expose PORT`: one port in the VM, reached from this host's
//! loopback for as long as the run lives. burner run listens on 127.0.0.1
//! and ::1 on a port the kernel picks and connects each caller through to the VM:
//! on linux straight to the guest over its tap, from the tap's gateway
//! address, on a mac through macnet, which opens the connection inside the
//! VM's network. the VM gets no new reach: nothing here lets it start a
//! connection, it only answers the ones that come in.
//!
//! the port is open to every process on this host, so it only takes
//! connections that name a secret first. the URL burner prints is
//! `http://TOKEN.localhost:PORT/`: a browser sends that name in the Host
//! header of every request, and a connection whose first request doesn't
//! is refused before anything reaches the VM. a name of its own, not
//! 127.0.0.1, so the page is an origin of its own in the browser too: the
//! cookies other services on 127.0.0.1 set aren't sent into the VM, and its
//! own aren't sent to them. it only reads the head of a connection's first
//! request, the rest goes through as it is, so it's for http and
//! websockets, not other protocols

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// the most a connection's first request head may be before it's refused
pub const HEAD_MAX: usize = 16 << 10;
/// how long a caller gets to send it
pub const HEAD_WAIT: Duration = Duration::from_secs(10);
/// connections through at once, the rest are refused until one ends
pub const CONNS: usize = 64;
/// hex characters in the secret: 96 bits
const TOKEN_HEX: usize = 24;

/// a connection into the VM, as the platform made it
pub trait Duplex: Read + Write + Send {
    /// another handle on the same connection, for the other direction
    fn split(&self) -> io::Result<Box<dyn Duplex>>;
    fn close(&self, how: Shutdown);
}

impl Duplex for TcpStream {
    fn split(&self) -> io::Result<Box<dyn Duplex>> {
        Ok(Box::new(self.try_clone()?))
    }
    fn close(&self, how: Shutdown) {
        let _ = self.shutdown(how);
    }
}

impl Duplex for std::os::unix::net::UnixStream {
    fn split(&self) -> io::Result<Box<dyn Duplex>> {
        Ok(Box::new(self.try_clone()?))
    }
    fn close(&self, how: Shutdown) {
        let _ = self.shutdown(how);
    }
}

/// what opens a connection to the VM's port
pub type Connect = Arc<dyn Fn() -> io::Result<Box<dyn Duplex>> + Send + Sync>;

/// what the first request's head says about the Host it names
#[derive(Debug, PartialEq, Eq)]
pub enum Head {
    /// the whole head is in, with the one Host it must have: what to pass on
    Ok,
    /// not the name, more than one Host, none, or not a request at all
    Refused,
    /// no blank line yet
    More,
}

/// the head so far, checked: exactly one Host header, and that is `want`
/// (ascii case aside). nothing else of the request matters here
pub fn check_head(buf: &[u8], want: &str) -> Head {
    let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        return if buf.len() >= HEAD_MAX {
            Head::Refused
        } else {
            Head::More
        };
    };
    if end + 4 > HEAD_MAX {
        return Head::Refused;
    }
    let Ok(head) = std::str::from_utf8(&buf[..end]) else {
        return Head::Refused;
    };
    let mut lines = head.split("\r\n");
    // a request line: METHOD TARGET HTTP/x
    let first = lines.next().unwrap_or("");
    let words: Vec<&str> = first.split(' ').collect();
    if words.len() != 3 || !words[2].starts_with("HTTP/") {
        return Head::Refused;
    }
    let mut hosts = lines.filter_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.eq_ignore_ascii_case("host").then(|| v.trim())
    });
    match (hosts.next(), hosts.next()) {
        (Some(h), None) if same(h, want) => Head::Ok,
        _ => Head::Refused,
    }
}

/// equal, ascii case aside, in time that doesn't depend on where they differ
fn same(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |d, (x, y)| {
        d | (x.to_ascii_lowercase() ^ y.to_ascii_lowercase())
    }) == 0
}

fn answer(status: &str, text: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n{text}",
        text.len()
    )
    .into_bytes()
}

const WRONG_NAME: &str =
    "burner: this port forwards into a VM and only takes the address burner printed for it\n";

/// an open forward. dropping it closes the port and every connection
/// through it
pub struct Forward {
    pub local: u16,
    pub vm: u16,
    pub token: String,
    stop: Arc<AtomicBool>,
    /// a handle on every connection through it, to close them with it
    open: Open,
    #[cfg(test)]
    busy: Arc<AtomicUsize>,
    accept: Option<JoinHandle<()>>,
    /// connections being served, each on a thread of its own
    workers: Arc<AtomicUsize>,
}

/// each with whether it has named the secret yet
type Open = Arc<Mutex<HashMap<u64, (TcpStream, bool)>>>;

impl Forward {
    /// the host name a request has to carry, with its port
    pub fn host(&self) -> String {
        host_name(&self.token, self.local)
    }

    /// what the browser opens
    pub fn url(&self) -> String {
        format!("http://{}/", self.host())
    }

    /// what burner run prints when the forward is up
    pub fn lines(&self) -> String {
        format!(
            "burner: forwarding http://127.0.0.1:{} -> vm:{}\nburner:   open {} (only that address gets through, the page is the VM's, treat it like any site you don't trust)\n",
            self.local,
            self.vm,
            self.url()
        )
    }
}

fn host_name(token: &str, port: u16) -> String {
    format!("{token}.localhost:{port}")
}

/// how long closing a forward waits for the connections still being served to
/// let go of their upstream connection
const WORKERS_WAIT: Duration = Duration::from_secs(5);

impl Drop for Forward {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        for (_, (s, _)) in self.open.lock().unwrap_or_else(|e| e.into_inner()).drain() {
            let _ = s.shutdown(Shutdown::Both);
        }
        if let Some(t) = self.accept.take() {
            let _ = t.join();
        }
        // a connection that was checked and is in the middle of reaching the
        // VM gets to see the stop and drop it, so nothing is still being
        // opened to the VM's address once the forward, and then its slot, are gone
        let until = Instant::now() + WORKERS_WAIT;
        while self.workers.load(Ordering::SeqCst) > 0 && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

/// linux: straight to the guest over its tap. the socket is bound to the
/// tap and to the tap's own address, and carries burner's mark: the filter
/// lets back in only the replies to connections with all three, so another
/// local process dialing the guest itself gets nothing. bound to the tap,
/// the connection can't leave by any other interface, whatever the routing
/// says: burner's own rule sends what comes from the VM subnet out the
/// uplink, and so would an unbound socket's packets from the gateway
#[cfg(target_os = "linux")]
pub fn linux_connect(s: &crate::net::Slot, port: u16) -> Connect {
    let (tap, host, guest) = (s.tap.clone(), s.host, s.guest);
    Arc::new(move || {
        let s = tap_connect(
            &tap,
            host,
            guest,
            port,
            crate::net::EXPOSE_MARK,
            Duration::from_secs(5),
        )?;
        let _ = s.set_nodelay(true);
        Ok(Box::new(s) as Box<dyn Duplex>)
    })
}

/// a tcp connection out `dev` only, from `src`, whose packets carry SO_MARK
/// `mark` from its first SYN, given `wait` to connect. the mark and the
/// device take CAP_NET_ADMIN and CAP_NET_RAW
#[cfg(target_os = "linux")]
fn tap_connect(
    dev: &str,
    src: std::net::Ipv4Addr,
    ip: std::net::Ipv4Addr,
    port: u16,
    mark: u32,
    wait: Duration,
) -> io::Result<TcpStream> {
    use std::os::fd::{FromRawFd, OwnedFd};
    fn opt(fd: i32, name: i32, v: *const libc::c_void, len: usize) -> io::Result<()> {
        // SAFETY: v points at len bytes the caller holds across the call
        let r = unsafe { libc::setsockopt(fd, libc::SOL_SOCKET, name, v, len as libc::socklen_t) };
        if r != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    fn sa(ip: std::net::Ipv4Addr, port: u16) -> libc::sockaddr_in {
        libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: port.to_be(),
            sin_addr: libc::in_addr {
                s_addr: u32::from(ip).to_be(),
            },
            sin_zero: [0; 8],
        }
    }
    let sl = std::mem::size_of::<libc::sockaddr_in>();
    // SAFETY: socket() makes a new fd, owned right after
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd is ours and open
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    opt(fd, libc::SO_MARK, (&mark as *const u32).cast(), 4)?;
    opt(fd, libc::SO_BINDTODEVICE, dev.as_ptr().cast(), dev.len())?;
    let from = sa(src, 0);
    // SAFETY: from is a whole sockaddr_in and the length is its own
    if unsafe { libc::bind(fd, (&from as *const libc::sockaddr_in).cast(), sl as _) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // a blocking connect gives up after SO_SNDTIMEO
    let tv = |d: Duration| libc::timeval {
        tv_sec: d.as_secs() as _,
        tv_usec: d.subsec_micros() as _,
    };
    let len = std::mem::size_of::<libc::timeval>();
    opt(
        fd,
        libc::SO_SNDTIMEO,
        (&tv(wait) as *const libc::timeval).cast(),
        len,
    )?;
    let to = sa(ip, port);
    // SAFETY: to is a whole sockaddr_in and the length is its own
    let r = unsafe { libc::connect(fd, (&to as *const libc::sockaddr_in).cast(), sl as _) };
    if r != 0 {
        let e = io::Error::last_os_error();
        return Err(match e.raw_os_error() {
            Some(libc::EINPROGRESS) | Some(libc::EAGAIN) => io::ErrorKind::TimedOut.into(),
            _ => e,
        });
    }
    opt(
        fd,
        libc::SO_SNDTIMEO,
        (&tv(Duration::ZERO) as *const libc::timeval).cast(),
        len,
    )?;
    Ok(TcpStream::from(owned))
}

/// macOS: burner run's end of the --expose socket, from launch until the
/// forward takes it
#[cfg(target_os = "macos")]
static MAC_CTL: Mutex<Option<std::os::fd::OwnedFd>> = Mutex::new(None);

#[cfg(target_os = "macos")]
pub fn hold_mac(fd: std::os::fd::OwnedFd) {
    *MAC_CTL.lock().unwrap_or_else(|e| e.into_inner()) = Some(fd);
}

/// macOS: each connection is one end of a stream pair, sent down the socket
/// to macnet, which opens the connection inside the VM's network. macnet
/// answers + on the pair once the guest took it, - when it didn't
#[cfg(target_os = "macos")]
pub fn mac_connect() -> io::Result<Connect> {
    use std::os::unix::net::UnixStream;
    let ctl = MAC_CTL
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
        .ok_or_else(|| io::Error::other("macnet has no --expose socket"))?;
    let ctl = Arc::new(Mutex::new(ctl));
    Ok(Arc::new(move || {
        // two steps in std on macOS
        let (ours, theirs) = crate::sys::unforked(UnixStream::pair)?;
        {
            let c = ctl.lock().unwrap_or_else(|e| e.into_inner());
            crate::macnet::send_fd(c.as_raw_fd(), theirs.as_raw_fd())?;
        }
        drop(theirs);
        ours.set_read_timeout(Some(Duration::from_secs(10)))?;
        let mut b = [0u8; 1];
        (&ours).read_exact(&mut b)?;
        if b[0] != b'+' {
            return Err(io::Error::from(io::ErrorKind::ConnectionRefused));
        }
        ours.set_read_timeout(None)?;
        Ok(Box::new(ours) as Box<dyn Duplex>)
    }))
}

/// a new secret for a forward
pub fn new_token() -> io::Result<String> {
    crate::sys::random_hex(TOKEN_HEX / 2)
}

/// 127.0.0.1 and ::1 on one port the kernel picks: TOKEN.localhost names
/// both, and a client may try either, so a local process mustn't be able
/// to hold the one burner didn't. a host with no ::1 has nothing to hold
fn listeners() -> io::Result<Vec<TcpListener>> {
    for _ in 0..16 {
        let v4 = TcpListener::bind(("127.0.0.1", 0))?;
        let port = v4.local_addr()?.port();
        match TcpListener::bind(("::1", port)) {
            Ok(v6) => return Ok(vec![v4, v6]),
            Err(e) if e.kind() == io::ErrorKind::AddrInUse => continue,
            Err(e) if e.raw_os_error() == Some(libc::EADDRNOTAVAIL) => return Ok(vec![v4]),
            Err(e) if e.raw_os_error() == Some(libc::EAFNOSUPPORT) => return Ok(vec![v4]),
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AddrInUse,
        "no port free on both 127.0.0.1 and ::1",
    ))
}

/// listen on 127.0.0.1 and ::1, a port the kernel picks, and pass every
/// connection whose first request names the forward's host on to `connect`
pub fn start(vm: u16, connect: Connect) -> io::Result<Forward> {
    let token = new_token()?;
    let ls = listeners()?;
    for l in &ls {
        l.set_nonblocking(true)?;
    }
    let local = ls[0].local_addr()?.port();
    let want = host_name(&token, local);
    let stop = Arc::new(AtomicBool::new(false));
    let open: Open = Arc::new(Mutex::new(HashMap::new()));
    let busy = Arc::new(AtomicUsize::new(0));
    #[cfg(test)]
    let counted = busy.clone();
    let (st, op) = (stop.clone(), open.clone());
    let workers = busy.clone();
    let accept = std::thread::spawn(move || {
        let mut next = 0u64;
        while !st.load(Ordering::SeqCst) {
            let mut p: Vec<libc::pollfd> = ls
                .iter()
                .map(|l| libc::pollfd {
                    fd: l.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                })
                .collect();
            // SAFETY: poll on pollfds of listeners we own
            unsafe { libc::poll(p.as_mut_ptr(), p.len() as libc::nfds_t, 200) };
            for l in &ls {
                let Ok((c, _)) = l.accept() else { continue };
                let full = || {
                    let _ = (&c).write_all(&answer(
                        "503 Service Unavailable",
                        "burner: too many connections through this forward\n",
                    ));
                };
                // a caller that hasn't named the secret yet gives up its
                // place to a new one: the oldest of them goes, and the new
                // one waits for its worker to end, so there are never more
                // than CONNS
                if busy.load(Ordering::SeqCst) >= CONNS {
                    let idle = {
                        let mut o = op.lock().unwrap_or_else(|e| e.into_inner());
                        let id = o.iter().filter(|(_, (_, ok))| !ok).map(|(i, _)| *i).min();
                        id.and_then(|i| o.remove(&i))
                    };
                    let Some((old, _)) = idle else {
                        full();
                        continue;
                    };
                    let _ = old.shutdown(Shutdown::Both);
                    let up = Instant::now() + Duration::from_secs(1);
                    while busy.load(Ordering::SeqCst) >= CONNS && Instant::now() < up {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    if busy.load(Ordering::SeqCst) >= CONNS {
                        full();
                        continue;
                    }
                }
                let Ok(keep) = c.try_clone() else { continue };
                next += 1;
                let id = next;
                op.lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(id, (keep, false));
                busy.fetch_add(1, Ordering::SeqCst);
                let (want, connect, st) = (want.clone(), connect.clone(), st.clone());
                let (b2, op2) = (busy.clone(), op.clone());
                let worker = std::thread::Builder::new().spawn(move || {
                    let named = || {
                        if let Some(e) = op2.lock().unwrap_or_else(|e| e.into_inner()).get_mut(&id)
                        {
                            e.1 = true;
                        }
                    };
                    let _ = serve(c, &want, &connect, &st, &named);
                    op2.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
                    b2.fetch_sub(1, Ordering::SeqCst);
                });
                if worker.is_err() {
                    op.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
                    busy.fetch_sub(1, Ordering::SeqCst);
                }
            }
        }
    });
    Ok(Forward {
        local,
        vm,
        token,
        stop,
        open,
        #[cfg(test)]
        busy: counted,
        accept: Some(accept),
        workers,
    })
}

/// one caller: its first request's head, checked, then both ways as it is
fn serve(
    c: TcpStream,
    want: &str,
    connect: &Connect,
    stop: &AtomicBool,
    named: &dyn Fn(),
) -> io::Result<()> {
    c.set_nonblocking(false)?;
    let _ = c.set_nodelay(true);
    let deadline = Instant::now() + HEAD_WAIT;
    let mut head = Vec::with_capacity(1024);
    let mut buf = [0u8; 4096];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() || stop.load(Ordering::SeqCst) {
            return Ok(());
        }
        c.set_read_timeout(Some(left))?;
        let n = (&c).read(&mut buf)?;
        if n == 0 {
            return Ok(());
        }
        head.extend_from_slice(&buf[..n]);
        match check_head(&head, want) {
            Head::More => continue,
            Head::Refused => {
                let _ = (&c).write_all(&answer("403 Forbidden", WRONG_NAME));
                let _ = c.shutdown(Shutdown::Both);
                return Ok(());
            }
            Head::Ok => break,
        }
    }
    named();
    c.set_read_timeout(None)?;
    let mut vm = match connect() {
        Ok(v) => v,
        Err(_) => {
            let _ = (&c).write_all(&answer(
                "502 Bad Gateway",
                "burner: nothing answered on that port in the VM (yet). it has to listen on 0.0.0.0, not 127.0.0.1\n",
            ));
            return Ok(());
        }
    };
    // the forward closed while this connected: nothing goes through, and the
    // connection to the VM is dropped here, before the forward's drop returns
    if stop.load(Ordering::SeqCst) {
        return Ok(());
    }
    vm.write_all(&head)?;
    let back = vm.split()?;
    let cr = c.try_clone()?;
    // the VM to the caller on a thread of its own, the caller to the VM here
    let down = std::thread::spawn(move || {
        let mut back = back;
        let mut cw = cr;
        let _ = io::copy(&mut back, &mut cw);
        let _ = cw.shutdown(Shutdown::Write);
        back.close(Shutdown::Read);
    });
    let mut cr = c.try_clone()?;
    let _ = io::copy(&mut cr, &mut vm);
    vm.close(Shutdown::Write);
    let _ = down.join();
    let _ = c.shutdown(Shutdown::Both);
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn closing_waits_for_a_connection_that_is_reaching_the_vm_and_drops_it() {
        use std::os::unix::net::UnixStream;
        use std::sync::mpsc;
        let (up_here, up_there) = UnixStream::pair().unwrap();
        let up_here = Mutex::new(Some(up_here));
        let (entered_tx, entered) = mpsc::channel::<()>();
        let (go_tx, go) = mpsc::channel::<()>();
        let (entered_tx, go) = (Mutex::new(entered_tx), Mutex::new(go));
        let connect: Connect = Arc::new(move || {
            // the connection is authorized and stuck on its way to the VM
            entered_tx.lock().unwrap().send(()).unwrap();
            go.lock().unwrap().recv().unwrap();
            let s = up_here.lock().unwrap().take().unwrap();
            Ok(Box::new(s) as Box<dyn Duplex>)
        });
        let f = start(80, connect).unwrap();
        let mut c = TcpStream::connect(("127.0.0.1", f.local)).unwrap();
        c.write_all(format!("GET / HTTP/1.1\r\nHost: {}\r\n\r\n", f.host()).as_bytes())
            .unwrap();
        entered.recv_timeout(Duration::from_secs(5)).unwrap();
        let t = Instant::now();
        let closer = std::thread::spawn(move || {
            drop(f);
            Instant::now()
        });
        std::thread::sleep(Duration::from_millis(200));
        assert!(
            !closer.is_finished(),
            "closed with a connection still opening"
        );
        go_tx.send(()).unwrap();
        let closed = closer.join().unwrap();
        assert!(closed.duration_since(t) >= Duration::from_millis(200));
        // the upstream connection was dropped, and the request never went on
        // macos refuses a timeout on a socket whose peer is gone, and the
        // read below ends at once without it
        let _ = up_there.set_read_timeout(Some(Duration::from_secs(5)));
        let mut got = Vec::new();
        let _ = (&up_there).read_to_end(&mut got);
        assert!(got.is_empty(), "the request reached the VM after the close");
        let _ = c.shutdown(Shutdown::Both);
    }

    use super::*;
    use std::net::TcpListener;

    const T: &str = "0123456789abcdef01234567.localhost:40000";

    #[test]
    fn heads() {
        let ok = format!("GET / HTTP/1.1\r\nHost: {T}\r\nUser-Agent: x\r\n\r\n");
        assert_eq!(check_head(ok.as_bytes(), T), Head::Ok);
        // the name in another case, with the body already behind it
        let up = format!(
            "POST /x HTTP/1.1\r\nhost:  {}\r\n\r\nbody",
            T.to_uppercase()
        );
        assert_eq!(check_head(up.as_bytes(), T), Head::Ok);
        assert_eq!(check_head(b"GET / HTTP/1.1\r\nHost: x", T), Head::More);
        for bad in [
            "GET / HTTP/1.1\r\nHost: 127.0.0.1:40000\r\n\r\n".to_string(),
            "GET / HTTP/1.1\r\nHost: localhost:40000\r\n\r\n".into(),
            // another token, one character off, or the port left out
            format!(
                "GET / HTTP/1.1\r\nHost: {}\r\n\r\n",
                T.replace("0123", "0124")
            ),
            "GET / HTTP/1.1\r\nHost: 0123456789abcdef01234567.localhost\r\n\r\n".into(),
            // no Host, two of them, the right one second
            "GET / HTTP/1.1\r\n\r\n".into(),
            format!("GET / HTTP/1.1\r\nHost: evil\r\nHost: {T}\r\n\r\n"),
            format!("GET / HTTP/1.1\r\nHost: {T}\r\nHost: {T}\r\n\r\n"),
            // not a request: another protocol, or junk
            format!("SSH-2.0-x\r\nHost: {T}\r\n\r\n"),
            "\x16\x03\x01\x00\r\n\r\n".into(),
        ] {
            assert_eq!(check_head(bad.as_bytes(), T), Head::Refused, "{bad:?}");
        }
        // a head that never ends is refused at the cap, not read forever
        let long = format!("GET / HTTP/1.1\r\nX: {}", "a".repeat(HEAD_MAX));
        assert_eq!(check_head(long.as_bytes(), T), Head::Refused);
        let past = format!(
            "GET / HTTP/1.1\r\nHost: {T}\r\nX: {}\r\n\r\n",
            "a".repeat(HEAD_MAX)
        );
        assert_eq!(check_head(past.as_bytes(), T), Head::Refused);
        assert!(same("AbC", "abc") && !same("abc", "abd") && !same("abc", "abcd"));
    }

    #[test]
    fn tokens_are_new_each_time() {
        let (a, b) = (new_token().unwrap(), new_token().unwrap());
        assert_eq!(a.len(), TOKEN_HEX);
        assert!(
            a.bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
        assert_ne!(a, b);
    }

    /// a stand-in VM port: answers every connection with what it read of
    /// the first request, then closes
    fn echo_vm() -> (u16, JoinHandle<()>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let t = std::thread::spawn(move || {
            for c in l.incoming().take(1) {
                let mut c = c.unwrap();
                let mut b = [0u8; 4096];
                let n = c.read(&mut b).unwrap();
                let body = format!("got {} bytes", n);
                let _ = c.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                );
            }
        });
        (port, t)
    }

    fn ask(port: u16, host: &str) -> String {
        let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        c.write_all(
            format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes(),
        )
        .unwrap();
        let mut s = String::new();
        let _ = c.read_to_string(&mut s);
        s
    }

    #[test]
    fn the_token_is_the_way_in() {
        let (vm_port, vm) = echo_vm();
        // the stand-in VM's port is only dialed while it's up: once it's
        // closed the connector refuses itself, so the 502 step never
        // depends on what else on this machine took the freed port
        let up = Arc::new(AtomicBool::new(true));
        let dialed = Arc::new(AtomicUsize::new(0));
        let connect: Connect = {
            let (up, dialed) = (up.clone(), dialed.clone());
            Arc::new(move || {
                dialed.fetch_add(1, Ordering::SeqCst);
                if !up.load(Ordering::SeqCst) {
                    return Err(io::Error::from(io::ErrorKind::ConnectionRefused));
                }
                Ok(Box::new(TcpStream::connect(("127.0.0.1", vm_port))?) as Box<dyn Duplex>)
            })
        };
        let f = start(3000, connect).unwrap();
        assert!(f.local > 1024 && f.local != vm_port);
        assert!(f.lines().starts_with(&format!(
            "burner: forwarding http://127.0.0.1:{} -> vm:3000\n",
            f.local
        )));
        assert!(
            f.url()
                .starts_with(&format!("http://{}.localhost:", f.token))
        );
        // 127.0.0.1 or a guessed name: refused, and nothing reached the VM
        for host in [
            format!("127.0.0.1:{}", f.local),
            host_name(&new_token().unwrap(), f.local),
        ] {
            let r = ask(f.local, &host);
            assert!(r.starts_with("HTTP/1.1 403"), "{r}");
            assert!(!r.contains(&f.token), "{r}");
        }
        assert_eq!(dialed.load(Ordering::SeqCst), 0);
        // the printed name: through to the VM and its answer back
        let r = ask(f.local, &f.host());
        assert!(
            r.starts_with("HTTP/1.1 200 OK") && r.contains("got "),
            "{r}"
        );
        vm.join().unwrap();
        assert_eq!(dialed.load(Ordering::SeqCst), 1);
        // nothing listening in the VM: a 502 that says why
        up.store(false, Ordering::SeqCst);
        let r = ask(f.local, &f.host());
        assert!(r.starts_with("HTTP/1.1 502"), "{r}");
        assert_eq!(dialed.load(Ordering::SeqCst), 2);
        // only loopback
        let addr = TcpStream::connect(("127.0.0.1", f.local))
            .unwrap()
            .peer_addr()
            .unwrap();
        assert!(addr.ip().is_loopback());
    }

    #[test]
    fn the_secret_is_held_on_both_loopbacks() {
        // a host with no ::1 has nothing for anyone to hold
        if let Err(e) = TcpListener::bind("[::1]:0") {
            assert!(
                matches!(
                    e.raw_os_error(),
                    Some(libc::EADDRNOTAVAIL | libc::EAFNOSUPPORT)
                ),
                "{e}"
            );
            return;
        }
        let connect: Connect = Arc::new(|| Err(io::Error::from(io::ErrorKind::ConnectionRefused)));
        let f = start(80, connect).unwrap();
        let mut c = TcpStream::connect(("::1", f.local)).expect("nothing listens on [::1]");
        c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
        let mut s = String::new();
        let _ = c.read_to_string(&mut s);
        assert!(s.starts_with("HTTP/1.1 403"), "{s}");
    }

    #[test]
    fn silent_callers_can_not_fill_the_forward() {
        let (vm_port, vm) = echo_vm();
        let connect: Connect = Arc::new(move || {
            Ok(Box::new(TcpStream::connect(("127.0.0.1", vm_port))?) as Box<dyn Duplex>)
        });
        let f = start(80, connect).unwrap();
        let idle: Vec<TcpStream> = (0..CONNS + 8)
            .map(|_| TcpStream::connect(("127.0.0.1", f.local)).unwrap())
            .collect();
        let up = Instant::now() + Duration::from_secs(10);
        while f.busy.load(Ordering::SeqCst) < CONNS && Instant::now() < up {
            std::thread::sleep(Duration::from_millis(10));
        }
        let r = ask(f.local, &f.host());
        assert!(r.starts_with("HTTP/1.1 200 OK"), "{r}");
        vm.join().unwrap();
        drop(idle);
    }

    #[test]
    fn evicting_never_runs_past_the_worker_limit() {
        let connect: Connect = Arc::new(|| Err(io::Error::from(io::ErrorKind::ConnectionRefused)));
        let f = start(80, connect).unwrap();
        let mut held: Vec<TcpStream> = Vec::new();
        for _ in 0..CONNS {
            held.push(TcpStream::connect(("127.0.0.1", f.local)).unwrap());
        }
        let up = Instant::now() + Duration::from_secs(10);
        while f.busy.load(Ordering::SeqCst) < CONNS && Instant::now() < up {
            std::thread::sleep(Duration::from_millis(10));
        }
        let (busy, stop, top) = (
            f.busy.clone(),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicUsize::new(0)),
        );
        let seen = {
            let (busy, stop, top) = (busy.clone(), stop.clone(), top.clone());
            std::thread::spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    top.fetch_max(busy.load(Ordering::SeqCst), Ordering::SeqCst);
                }
            })
        };
        for _ in 0..600 {
            held.push(TcpStream::connect(("127.0.0.1", f.local)).unwrap());
        }
        std::thread::sleep(Duration::from_millis(200));
        stop.store(true, Ordering::SeqCst);
        seen.join().unwrap();
        assert!(
            top.load(Ordering::SeqCst) <= CONNS,
            "{}",
            top.load(Ordering::SeqCst)
        );
    }

    #[test]
    fn closed_when_dropped() {
        // a VM that never answers: a connection stays open through it
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let vm_port = l.local_addr().unwrap().port();
        let connect: Connect = Arc::new(move || {
            Ok(Box::new(TcpStream::connect(("127.0.0.1", vm_port))?) as Box<dyn Duplex>)
        });
        let f = start(80, connect).unwrap();
        let port = f.local;
        let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
        c.write_all(format!("GET / HTTP/1.1\r\nHost: {}\r\n\r\n", f.host()).as_bytes())
            .unwrap();
        let (_held, _) = l.accept().unwrap();
        // the run ends: the port goes, and the open connection with it
        drop(f);
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut b = [0u8; 16];
        assert!(matches!(c.read(&mut b), Ok(0) | Err(_)));
        // a child another test forks or spawns at that moment holds a copy
        // of every fd for as long as it lives, this listener too. forked
        // test children close theirs and are gone in moments: the port
        // is refused once they are, and a forward that stayed open never is
        let refused = (0..100).any(|_| {
            TcpStream::connect(("127.0.0.1", port)).is_err()
                || (std::thread::sleep(Duration::from_millis(50)), false).1
        });
        assert!(refused, "the port still takes connections");
    }

    /// the forward's sockets carry burner's mark from the start, which is
    /// what the filter lets replies in by, and are bound to the tap and its
    /// address, so they leave by the tap or not at all. only root may set
    /// either: anyone else is refused, never handed a socket without them
    #[cfg(target_os = "linux")]
    #[test]
    fn linux_sockets_carry_the_mark() {
        use std::net::Ipv4Addr;
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let src = Ipv4Addr::new(127, 0, 0, 2);
        let mark = crate::net::EXPOSE_MARK;
        let wait = Duration::from_secs(5);
        let got = tap_connect("lo", src, Ipv4Addr::LOCALHOST, port, mark, wait);
        // SAFETY: geteuid can't fail
        if unsafe { libc::geteuid() } != 0 {
            assert_eq!(got.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
            return;
        }
        let s = got.unwrap();
        let get = |name: i32, buf: &mut [u8]| {
            let mut len = buf.len() as libc::socklen_t;
            // SAFETY: buf and len are ours and sized
            let r = unsafe {
                libc::getsockopt(
                    s.as_raw_fd(),
                    libc::SOL_SOCKET,
                    name,
                    buf.as_mut_ptr().cast(),
                    &mut len,
                )
            };
            assert_eq!(r, 0);
            buf[..len as usize].to_vec()
        };
        let mut m = [0u8; 4];
        assert_eq!(get(libc::SO_MARK, &mut m), mark.to_ne_bytes());
        let mut dev = [0u8; 16];
        let dev = get(libc::SO_BINDTODEVICE, &mut dev);
        assert_eq!(dev.split(|&b| b == 0).next().unwrap(), b"lo");
        // from the address it was given, not the one routing would pick
        assert_eq!(s.local_addr().unwrap().ip(), src);
        assert!(l.accept().is_ok());
    }
}
