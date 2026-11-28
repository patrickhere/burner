//! `burner run --expose PORT`: one port in the VM, reached from this host's
//! loopback for as long as the run lives. burner run listens on 127.0.0.1
//! on a port the kernel picks and connects each caller through to the VM:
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
    accept: Option<JoinHandle<()>>,
}

type Open = Arc<Mutex<HashMap<u64, TcpStream>>>;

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

impl Drop for Forward {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        for (_, s) in self.open.lock().unwrap_or_else(|e| e.into_inner()).drain() {
            let _ = s.shutdown(Shutdown::Both);
        }
        if let Some(t) = self.accept.take() {
            let _ = t.join();
        }
    }
}

/// linux: straight to the guest over its tap. the source is the tap's own
/// address, and the socket carries burner's mark: the filter lets back in
/// only the replies to connections with both, so another local process
/// dialing the guest itself gets nothing
#[cfg(target_os = "linux")]
pub fn linux_connect(guest: std::net::Ipv4Addr, port: u16) -> Connect {
    Arc::new(move || {
        let s = marked_connect(guest, port, crate::net::EXPOSE_MARK, Duration::from_secs(5))?;
        let _ = s.set_nodelay(true);
        Ok(Box::new(s) as Box<dyn Duplex>)
    })
}

/// a tcp connection whose packets carry SO_MARK `mark` from its first
/// SYN, given `wait` to connect. setting the mark takes CAP_NET_ADMIN
#[cfg(target_os = "linux")]
fn marked_connect(
    ip: std::net::Ipv4Addr,
    port: u16,
    mark: u32,
    wait: Duration,
) -> io::Result<TcpStream> {
    use std::os::fd::{FromRawFd, OwnedFd};
    fn opt<T>(fd: i32, name: i32, v: &T) -> io::Result<()> {
        // SAFETY: v lives across the call and the length is its own
        let r = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                name,
                (v as *const T).cast(),
                std::mem::size_of::<T>() as libc::socklen_t,
            )
        };
        if r != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    // SAFETY: socket() makes a new fd, owned right after
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd is ours and open
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    opt(fd, libc::SO_MARK, &mark)?;
    // a blocking connect gives up after SO_SNDTIMEO
    let tv = |d: Duration| libc::timeval {
        tv_sec: d.as_secs() as libc::time_t,
        tv_usec: d.subsec_micros() as libc::suseconds_t,
    };
    opt(fd, libc::SO_SNDTIMEO, &tv(wait))?;
    let sa = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: port.to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from(ip).to_be(),
        },
        sin_zero: [0; 8],
    };
    // SAFETY: sa is a whole sockaddr_in and the length is its own
    let r = unsafe {
        libc::connect(
            fd,
            (&sa as *const libc::sockaddr_in).cast(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    if r != 0 {
        let e = io::Error::last_os_error();
        return Err(match e.raw_os_error() {
            Some(libc::EINPROGRESS) | Some(libc::EAGAIN) => io::ErrorKind::TimedOut.into(),
            _ => e,
        });
    }
    opt(fd, libc::SO_SNDTIMEO, &tv(Duration::ZERO))?;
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
        let (ours, theirs) = UnixStream::pair()?;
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

/// listen on 127.0.0.1, a port the kernel picks, and pass every connection
/// whose first request names the forward's host on to `connect`
pub fn start(vm: u16, connect: Connect) -> io::Result<Forward> {
    let token = new_token()?;
    let l = TcpListener::bind(("127.0.0.1", 0))?;
    l.set_nonblocking(true)?;
    let local = l.local_addr()?.port();
    let want = host_name(&token, local);
    let stop = Arc::new(AtomicBool::new(false));
    let open: Open = Arc::new(Mutex::new(HashMap::new()));
    let busy = Arc::new(AtomicUsize::new(0));
    let (st, op) = (stop.clone(), open.clone());
    let accept = std::thread::spawn(move || {
        let mut next = 0u64;
        while !st.load(Ordering::SeqCst) {
            let mut p = libc::pollfd {
                fd: l.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: poll on one pollfd we own
            unsafe { libc::poll(&mut p, 1, 200) };
            let Ok((c, _)) = l.accept() else { continue };
            if busy.load(Ordering::SeqCst) >= CONNS {
                let _ = (&c).write_all(&answer(
                    "503 Service Unavailable",
                    "burner: too many connections through this forward\n",
                ));
                continue;
            }
            let Ok(keep) = c.try_clone() else { continue };
            next += 1;
            let id = next;
            op.lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(id, keep);
            busy.fetch_add(1, Ordering::SeqCst);
            let (want, connect, busy, st, op) = (
                want.clone(),
                connect.clone(),
                busy.clone(),
                st.clone(),
                op.clone(),
            );
            std::thread::spawn(move || {
                let _ = serve(c, &want, &connect, &st);
                op.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
                busy.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
    Ok(Forward {
        local,
        vm,
        token,
        stop,
        open,
        accept: Some(accept),
    })
}

/// one caller: its first request's head, checked, then both ways as it is
fn serve(c: TcpStream, want: &str, connect: &Connect, stop: &AtomicBool) -> io::Result<()> {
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
        assert!(TcpStream::connect(("127.0.0.1", port)).is_err());
    }

    /// the forward's sockets carry burner's mark from the start, which is
    /// what the filter lets replies in by. only root may set one: anyone
    /// else is refused, never handed an unmarked socket
    #[cfg(target_os = "linux")]
    #[test]
    fn linux_sockets_carry_the_mark() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let got = marked_connect(
            std::net::Ipv4Addr::LOCALHOST,
            port,
            crate::net::EXPOSE_MARK,
            Duration::from_secs(5),
        );
        // SAFETY: geteuid can't fail
        if unsafe { libc::geteuid() } != 0 {
            assert_eq!(got.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
            return;
        }
        let s = got.unwrap();
        let mut mark: u32 = 0;
        let mut len = std::mem::size_of::<u32>() as libc::socklen_t;
        // SAFETY: mark and len are ours and sized
        let r = unsafe {
            libc::getsockopt(
                s.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_MARK,
                (&mut mark as *mut u32).cast(),
                &mut len,
            )
        };
        assert_eq!((r, mark), (0, crate::net::EXPOSE_MARK));
        assert!(l.accept().is_ok());
    }
}
