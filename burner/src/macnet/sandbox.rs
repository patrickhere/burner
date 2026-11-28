//! macnet is the one part of burner on macOS that parses what the guest sends
//! and holds real sockets, so it runs under a seatbelt profile of its own:
//! outbound connections and the routing socket, nothing else. no files, no
//! processes, no mach services (so no resolving names either). a bug in the
//! frame parsing or tcp stack then gets the guest no files and no processes,
//! but still any address the mac can reach: the policy that keeps loopback,
//! the lan and vpns out runs in this same process

use std::ffi::{CStr, CString, c_char, c_int};
use std::io;

// in libSystem. deprecated, but still what the system's own daemons and
// sandbox-exec use
unsafe extern "C" {
    fn sandbox_init(profile: *const c_char, flags: u64, errorbuf: *mut *mut c_char) -> c_int;
    fn sandbox_free_error(errorbuf: *mut c_char);
}

const PROFILE: &str = r#"
(version 1)
(deny default)
; tcp and udp out, the policy picked where to already
; seatbelt can't take ranges, and a deny for localhost after this allow
; doesn't take, so loopback and the lan are the policy's job alone
(allow network-outbound (remote ip))
; route lookups
(allow system-socket (socket-domain AF_ROUTE))
; getifaddrs reads the interface list through sysctl
(allow sysctl-read (sysctl-name-prefix "net.routetable"))
"#;

/// nothing at all past the fds already open, for the result parser
pub const NOTHING: &str = "(version 1)\n(deny default)\n";

/// from here on this process can only do what PROFILE allows. there's no way back
pub fn enter() -> io::Result<()> {
    apply(PROFILE)
}

pub fn apply(profile: &str) -> io::Result<()> {
    let p = CString::new(profile).map_err(io::Error::other)?;
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: a NUL-terminated profile and an out pointer for the error,
    // freed with the function that goes with it
    let r = unsafe { sandbox_init(p.as_ptr(), 0, &mut err) };
    if r == 0 {
        return Ok(());
    }
    let msg = if err.is_null() {
        "unknown error".to_string()
    } else {
        // SAFETY: sandbox_init set err to a C string it allocated
        let m = unsafe { CStr::from_ptr(err) }
            .to_string_lossy()
            .into_owned();
        unsafe { sandbox_free_error(err) };
        m
    };
    Err(io::Error::other(format!("sandbox: {msg}")))
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::net::{Ipv4Addr, TcpStream};
    use std::process::Command;

    const CHILD: &str = "BURNER_SANDBOX_CHILD";

    fn attempt(out: &mut impl Write, what: &str, r: std::io::Result<()>) {
        let _ = writeln!(
            out,
            "{what}: {}",
            match r {
                Ok(()) => "allowed".to_string(),
                Err(e) => format!("denied ({e})"),
            }
        );
    }

    /// runs again as a child, sandboxed, and tries what a compromised macnet would
    #[test]
    fn sandbox_holds() {
        if let Some(which) = std::env::var_os(CHILD) {
            let home = std::env::var("HOME").unwrap();
            let mut o = std::io::stdout();
            // home is read before entering, the way macnet has its config by
            // then, and the log's pipe is open before it too
            let (_r, w) = super::super::events_pipe().unwrap();
            // --expose's socket, made before the sandbox like macnet's, and
            // a stream pair end sent down it from outside after
            let (ours, theirs) = super::super::expose_pair().unwrap();
            let sender = std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(200));
                let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
                use std::os::fd::AsRawFd;
                super::super::send_fd(ours.as_raw_fd(), b.as_raw_fd()).unwrap();
                drop(b);
                let mut got = [0u8; 1];
                use std::io::Read;
                (&a).read_exact(&mut got).map(|()| got[0])
            });
            // fake mode's macnet has no network at all
            if which == "fake" {
                super::apply(super::NOTHING).unwrap();
            } else {
                super::enter().unwrap();
            }
            attempt(&mut o, "write to an inherited pipe", {
                use std::os::fd::AsRawFd;
                // SAFETY: write from a live buffer to an fd we own
                let n = unsafe { libc::write(w.as_raw_fd(), b"x\n".as_ptr().cast(), 2) };
                if n == 2 {
                    Ok(())
                } else {
                    Err(std::io::Error::last_os_error())
                }
            });
            let passed = {
                use std::os::fd::AsRawFd;
                let mut got = None;
                for _ in 0..100 {
                    match super::super::recv_fd(theirs.as_raw_fd()) {
                        Ok(Some(fd)) => {
                            got = Some(fd);
                            break;
                        }
                        Ok(None) => std::thread::sleep(std::time::Duration::from_millis(20)),
                        Err(_) => break,
                    }
                }
                match got {
                    Some(fd) => {
                        let mut s = std::os::unix::net::UnixStream::from(fd);
                        s.write_all(b"+").and_then(|()| match sender.join() {
                            Ok(Ok(b'+')) => Ok(()),
                            _ => Err(std::io::Error::other("the other end read nothing")),
                        })
                    }
                    None => Err(std::io::Error::other("no fd came")),
                }
            };
            attempt(&mut o, "an fd down the expose socket", passed);
            attempt(
                &mut o,
                "list ~/.ssh",
                std::fs::read_dir(format!("{home}/.ssh")).map(drop),
            );
            attempt(
                &mut o,
                "read ~/.ssh/known_hosts",
                std::fs::read(format!("{home}/.ssh/known_hosts")).map(drop),
            );
            attempt(
                &mut o,
                "read /etc/passwd",
                std::fs::read("/etc/passwd").map(drop),
            );
            attempt(
                &mut o,
                "write /tmp",
                std::fs::write("/tmp/burner-sandbox-test", b"x"),
            );
            attempt(
                &mut o,
                "spawn /bin/sh",
                Command::new("/bin/sh")
                    .arg("-c")
                    .arg("true")
                    .status()
                    .map(drop),
            );
            attempt(
                &mut o,
                "unix socket to mDNSResponder",
                std::os::unix::net::UnixStream::connect("/var/run/mDNSResponder").map(drop),
            );
            attempt(
                &mut o,
                "route lookup",
                super::super::route::lookup(Ipv4Addr::UNSPECIFIED, true).map(drop),
            );
            attempt(
                &mut o,
                "interface list",
                super::super::policy::host_nets()
                    .map(drop)
                    .ok_or_else(|| std::io::Error::other("getifaddrs")),
            );
            let tcp = |ip: Ipv4Addr, port| {
                TcpStream::connect_timeout(&(ip, port).into(), std::time::Duration::from_secs(5))
                    .map(drop)
            };
            attempt(
                &mut o,
                "tcp to 1.1.1.1:443",
                tcp(Ipv4Addr::new(1, 1, 1, 1), 443),
            );
            let quad9 = Ipv4Addr::new(9, 9, 9, 9);
            attempt(
                &mut o,
                "udp to 9.9.9.9:53",
                super::super::route::check(quad9)
                    .map_err(std::io::Error::other)
                    .and_then(|i| super::super::net::dns_socket(quad9, i))
                    .and_then(|u| u.send(b"x"))
                    .map(drop),
            );
            attempt(
                &mut o,
                "a listening socket",
                std::net::TcpListener::bind("0.0.0.0:0").map(drop),
            );
            return;
        }
        let run = |which: &str| {
            let out = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "macnet::sandbox::tests::sandbox_holds",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(CHILD, which)
                .output()
                .unwrap();
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        // fake mode: no network, the pipe still works
        let fake = run("fake");
        eprintln!("{fake}");
        for denied in [
            "tcp to 1.1.1.1:443",
            "udp to 9.9.9.9:53",
            "a listening socket",
            "read /etc/passwd",
            "spawn /bin/sh",
        ] {
            assert!(
                fake.contains(&format!("{denied}: denied")),
                "fake: {denied}"
            );
        }
        assert!(fake.contains("write to an inherited pipe: allowed"));
        assert!(
            fake.contains("an fd down the expose socket: allowed"),
            "{fake}"
        );
        let text = run("1");
        eprintln!("{text}");
        for denied in [
            "list ~/.ssh",
            "read ~/.ssh/known_hosts",
            "read /etc/passwd",
            "write /tmp",
            "spawn /bin/sh",
            "unix socket to mDNSResponder",
            "a listening socket",
        ] {
            assert!(text.contains(&format!("{denied}: denied")), "{denied}");
        }
        for allowed in [
            "route lookup",
            "interface list",
            "udp to 9.9.9.9:53",
            "write to an inherited pipe",
            "an fd down the expose socket",
        ] {
            assert!(text.contains(&format!("{allowed}: allowed")), "{allowed}");
        }
        assert!(!text.contains("tcp to 1.1.1.1:443: denied (Operation not permitted"));
    }
}
