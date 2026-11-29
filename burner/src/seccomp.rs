//! linux: syscall allowlists for the helpers that read guest bytes (the
//! network log's reader, the result parser, the gateway process). each is
//! a classic BPF program built here: the arch checked, x32 refused, then one
//! block per allowed syscall, and anything not named kills the process.
//! only the low 32 bits of an argument are compared, which is the whole
//! value for an fd or a flag word; a pointer that must be null is checked
//! in both halves

use std::io;

#[cfg(target_arch = "x86_64")]
const ARCH: u32 = 0xc000_003e;
#[cfg(target_arch = "aarch64")]
const ARCH: u32 = 0xc000_00b7;

const LD: u16 = (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16;
const RET: u16 = (libc::BPF_RET | libc::BPF_K) as u16;
const JEQ: u16 = (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16;
const JA: u16 = (libc::BPF_JMP | libc::BPF_JA) as u16;
const AND: u16 = (libc::BPF_ALU | libc::BPF_AND | libc::BPF_K) as u16;

/// what every helper may do with no limit on the arguments: memory it
/// already has, signal handling on itself, the clock, random bytes, exit
pub const BASE: &[libc::c_long] = &[
    libc::SYS_brk,
    libc::SYS_munmap,
    libc::SYS_mremap,
    libc::SYS_madvise,
    libc::SYS_futex,
    libc::SYS_rt_sigreturn,
    libc::SYS_rt_sigprocmask,
    libc::SYS_rt_sigaction,
    libc::SYS_sigaltstack,
    libc::SYS_getpid,
    libc::SYS_gettid,
    libc::SYS_getrandom,
    libc::SYS_clock_gettime,
    libc::SYS_sched_yield,
    libc::SYS_restart_syscall,
    libc::SYS_exit,
    libc::SYS_exit_group,
];

fn st(code: u16, k: u32) -> libc::sock_filter {
    libc::sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

fn j(k: u32, jt: u8, jf: u8) -> libc::sock_filter {
    libc::sock_filter {
        code: JEQ,
        jt,
        jf,
        k,
    }
}

/// seccomp_data: nr at 0, arch at 4, each argument's low word from 16 and
/// its high word 4 after
fn arg(a: u32) -> u32 {
    16 + 8 * a
}

fn allow() -> libc::sock_filter {
    st(RET, libc::SECCOMP_RET_ALLOW)
}

fn kill() -> libc::sock_filter {
    st(RET, libc::SECCOMP_RET_KILL_PROCESS)
}

fn short(n: usize) -> u8 {
    u8::try_from(n).expect("a seccomp block over 255 instructions")
}

/// one condition on a syscall's argument
pub enum Cond {
    /// the low word is one of these
    In(u32, Vec<u32>),
    /// the whole argument is 0: a null pointer
    Null(u32),
}

/// an allowlist being built. `build` ends it with kill
pub struct Filter {
    p: Vec<libc::sock_filter>,
}

impl Default for Filter {
    fn default() -> Filter {
        Filter::new()
    }
}

impl Filter {
    /// the arch check, and on x86_64 the x32 refusal
    pub fn new() -> Filter {
        let p = vec![st(LD, 4), j(ARCH, 1, 0), kill(), st(LD, 0)];
        // x32 calls carry the same arch with a high bit set in the number
        #[cfg(target_arch = "x86_64")]
        let p = [
            p,
            vec![
                libc::sock_filter {
                    code: (libc::BPF_JMP | libc::BPF_JGE | libc::BPF_K) as u16,
                    jt: 0,
                    jf: 1,
                    k: 0x4000_0000,
                },
                kill(),
            ],
        ]
        .concat();
        Filter { p }
    }

    /// syscalls allowed whatever their arguments
    pub fn plain(mut self, nrs: &[libc::c_long]) -> Filter {
        for &nr in nrs {
            self.p.extend([j(nr as u32, 0, 1), allow()]);
        }
        self
    }

    /// a syscall allowed only when argument `a` is one of `ok`, killed
    /// otherwise
    pub fn arg_in(mut self, nr: libc::c_long, a: u32, ok: &[u32]) -> Filter {
        let n = short(ok.len());
        self.p.push(j(nr as u32, 0, n + 3));
        self.p.push(st(LD, arg(a)));
        for (i, &v) in ok.iter().enumerate() {
            self.p.push(j(v, n - i as u8, 0));
        }
        self.p.extend([kill(), allow()]);
        self
    }

    /// a syscall allowed when every condition of any one of `alts` holds,
    /// killed otherwise
    pub fn any_of(mut self, nr: libc::c_long, alts: &[&[Cond]]) -> Filter {
        let mut body: Vec<libc::sock_filter> = Vec::new();
        for alt in alts {
            // each failing check jumps to this alternative's end, the next
            // one's start; passing all of them reaches its allow
            let mut a: Vec<(libc::sock_filter, bool)> = Vec::new();
            for c in *alt {
                match c {
                    Cond::In(x, vals) => {
                        let n = vals.len();
                        a.push((st(LD, arg(*x)), false));
                        for (i, &v) in vals.iter().enumerate() {
                            // a match skips the rest of the values and the
                            // failing jump after them
                            a.push((j(v, short(n - i), 0), false));
                        }
                        a.push((st(JA, 0), true));
                    }
                    Cond::Null(x) => {
                        a.push((st(LD, arg(*x)), false));
                        a.push((j(0, 0, 2), false));
                        a.push((st(LD, arg(*x) + 4), false));
                        a.push((j(0, 1, 0), false));
                        a.push((st(JA, 0), true));
                    }
                }
            }
            a.push((allow(), false));
            let len = a.len();
            for (i, (mut ins, fails)) in a.into_iter().enumerate() {
                if fails {
                    ins.k = (len - i - 1) as u32;
                }
                body.push(ins);
            }
        }
        body.push(kill());
        self.p.push(j(nr as u32, 0, short(body.len())));
        self.p.extend(body);
        self
    }

    /// mmap and mprotect, never with PROT_EXEC
    pub fn no_exec_memory(mut self) -> Filter {
        for nr in [libc::SYS_mmap, libc::SYS_mprotect] {
            self.p.extend([
                j(nr as u32, 0, 5),
                st(LD, arg(2)),
                st(AND, libc::PROT_EXEC as u32),
                j(0, 1, 0),
                kill(),
                allow(),
            ]);
        }
        self
    }

    /// the program: everything not allowed above kills the process
    pub fn build(mut self) -> Vec<libc::sock_filter> {
        self.p.push(kill());
        self.p
    }
}

/// no new privileges, then the filter, on the calling thread
pub fn install(prog: &mut [libc::sock_filter]) -> io::Result<()> {
    let fprog = libc::sock_fprog {
        len: u16::try_from(prog.len()).map_err(|_| io::Error::other("seccomp program too long"))?,
        filter: prog.as_mut_ptr(),
    };
    // SAFETY: prctl with a filter that lives through the call
    unsafe {
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
            || libc::prctl(
                libc::PR_SET_SECCOMP,
                libc::SECCOMP_MODE_FILTER,
                &fprog as *const libc::sock_fprog,
            ) != 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// what a child under `prog` did when it ran `f`: its exit code, or the
    /// signal that killed it, negative. the child only installs the filter,
    /// makes raw syscalls and _exits
    pub(crate) fn attempt(prog: &dyn Fn(u32) -> Vec<libc::sock_filter>, f: &dyn Fn()) -> i32 {
        attempt_with(prog, &|| {}, f)
    }

    /// attempt, with `setup` run in the child before the filter goes on.
    /// the child starts with nothing open past stdio, whatever this test
    /// binary had open when it forked: a fd number a test names is the one
    /// setup made, never another test's socket (a listener's copy here
    /// would also keep that test's port open)
    pub(crate) fn attempt_with(
        prog: &dyn Fn(u32) -> Vec<libc::sock_filter>,
        setup: &dyn Fn(),
        f: &dyn Fn(),
    ) -> i32 {
        // SAFETY: the child only closes fds, runs setup's raw syscalls,
        // installs the filter, makes raw syscalls and _exits; the parent
        // waits for it
        unsafe {
            let pid = libc::fork();
            assert!(pid >= 0, "fork");
            if pid == 0 {
                close_from(3);
                setup();
                let mut p = prog(libc::getpid() as u32);
                if install(&mut p).is_err() {
                    libc::_exit(3);
                }
                f();
                libc::_exit(0);
            }
            wait_child(pid)
        }
    }

    /// closes every fd from `first` up, in a forked child
    pub(crate) unsafe fn close_from(first: i32) {
        // SAFETY: closing fds this process holds, none of them in use by
        // another thread in a forked child
        unsafe {
            if libc::syscall(libc::SYS_close_range, first as u32, u32::MAX, 0) != 0 {
                for fd in first..4096 {
                    libc::close(fd);
                }
            }
        }
    }

    /// how long a forked test child gets before it's killed and the test
    /// fails, so a child stuck in a syscall can't hang the whole run
    pub(crate) const CHILD_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

    /// the child's exit code, or the signal that killed it, negative. one
    /// that runs past CHILD_WAIT is killed and the test fails
    pub(crate) fn wait_child(pid: libc::pid_t) -> i32 {
        let deadline = std::time::Instant::now() + CHILD_WAIT;
        let mut st = 0;
        loop {
            // SAFETY: waiting for our own child
            let r = unsafe { libc::waitpid(pid, &mut st, libc::WNOHANG) };
            if r == pid {
                break;
            }
            if std::time::Instant::now() >= deadline {
                // SAFETY: our own child, then reaped
                unsafe {
                    libc::kill(pid, libc::SIGKILL);
                    libc::waitpid(pid, &mut st, 0);
                }
                panic!("a forked test child was still running after {CHILD_WAIT:?}");
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        if libc::WIFSIGNALED(st) {
            -libc::WTERMSIG(st)
        } else {
            libc::WEXITSTATUS(st)
        }
    }

    /// what every helper's filter must stop: files, sockets, signals and
    /// ptrace to another process, new programs, executable memory
    pub(crate) fn refuses_the_basics(prog: &dyn Fn(u32) -> Vec<libc::sock_filter>) {
        use std::ffi::CString;
        let parent = std::process::id() as libc::pid_t;
        let path = CString::new("/etc/hostname").unwrap();
        let sh = CString::new("/bin/true").unwrap();
        let sa = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: 53u16.to_be(),
            sin_addr: libc::in_addr {
                s_addr: u32::from_ne_bytes([1, 1, 1, 1]),
            },
            sin_zero: [0; 8],
        };
        for (what, f) in [
            (
                "openat",
                &(|| unsafe {
                    libc::syscall(
                        libc::SYS_openat,
                        libc::AT_FDCWD,
                        path.as_ptr(),
                        libc::O_RDONLY,
                    );
                }) as &dyn Fn(),
            ),
            ("openat2", &|| unsafe {
                let how = [0u64; 3];
                libc::syscall(
                    libc::SYS_openat2,
                    libc::AT_FDCWD,
                    path.as_ptr(),
                    how.as_ptr(),
                    24usize,
                );
            }),
            ("kill another", &|| unsafe {
                libc::kill(parent, 0);
            }),
            ("tgkill another", &|| unsafe {
                libc::syscall(libc::SYS_tgkill, parent, parent, 0);
            }),
            ("ptrace", &|| unsafe {
                libc::syscall(libc::SYS_ptrace, libc::PTRACE_ATTACH, parent, 0, 0);
            }),
            ("pidfd_open", &|| unsafe {
                libc::syscall(libc::SYS_pidfd_open, parent, 0);
            }),
            ("socket", &|| unsafe {
                libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0);
            }),
            ("connect", &|| unsafe {
                libc::connect(
                    3,
                    (&sa as *const libc::sockaddr_in).cast(),
                    size_of::<libc::sockaddr_in>() as u32,
                );
            }),
            ("execve", &|| unsafe {
                let argv = [sh.as_ptr(), std::ptr::null()];
                libc::execve(sh.as_ptr(), argv.as_ptr(), std::ptr::null());
            }),
            ("clone", &|| unsafe {
                libc::syscall(libc::SYS_clone, libc::SIGCHLD, 0, 0, 0, 0);
            }),
            ("exec memory", &|| unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    4096,
                    libc::PROT_READ | libc::PROT_EXEC,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                );
            }),
        ] {
            assert_eq!(attempt(prog, f), -libc::SIGSYS, "{what} got through");
        }
    }

    /// the reader's program as nflog.rs built it before this file: the
    /// builder must give it back instruction for instruction
    fn readers_before(pid: u32) -> Vec<libc::sock_filter> {
        let arg = |k: u32| 16 + 8 * k;
        let ld = (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16;
        let ret = (libc::BPF_RET | libc::BPF_K) as u16;
        let jeq = (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16;
        let and = (libc::BPF_ALU | libc::BPF_AND | libc::BPF_K) as u16;
        let st = |code: u16, k: u32| libc::sock_filter {
            code,
            jt: 0,
            jf: 0,
            k,
        };
        let j = |k: u32, jt: u8, jf: u8| libc::sock_filter {
            code: jeq,
            jt,
            jf,
            k,
        };
        let allow = st(ret, libc::SECCOMP_RET_ALLOW);
        let kill = st(ret, libc::SECCOMP_RET_KILL_PROCESS);
        let mut p = vec![st(ld, 4), j(ARCH, 1, 0), kill, st(ld, 0)];
        #[cfg(target_arch = "x86_64")]
        p.extend([
            libc::sock_filter {
                code: (libc::BPF_JMP | libc::BPF_JGE | libc::BPF_K) as u16,
                jt: 0,
                jf: 1,
                k: 0x4000_0000,
            },
            kill,
        ]);
        for &nr in BASE {
            p.extend([j(nr as u32, 0, 1), allow]);
        }
        let one_of = |p: &mut Vec<libc::sock_filter>, nr: libc::c_long, a: u32, ok: &[u32]| {
            let n = ok.len() as u8;
            p.push(j(nr as u32, 0, n + 3));
            p.push(st(ld, arg(a)));
            for (i, &v) in ok.iter().enumerate() {
                p.push(j(v, n - i as u8, 0));
            }
            p.extend([kill, allow]);
        };
        one_of(&mut p, libc::SYS_recvfrom, 0, &[0]);
        one_of(&mut p, libc::SYS_write, 0, &[1, 2]);
        one_of(&mut p, libc::SYS_writev, 0, &[1, 2]);
        one_of(&mut p, libc::SYS_tgkill, 0, &[pid]);
        for nr in [libc::SYS_mmap, libc::SYS_mprotect] {
            p.extend([
                j(nr as u32, 0, 5),
                st(ld, arg(2)),
                st(and, libc::PROT_EXEC as u32),
                j(0, 1, 0),
                kill,
            ]);
            p.push(allow);
        }
        p.push(kill);
        p
    }

    fn same(a: &[libc::sock_filter], b: &[libc::sock_filter]) -> bool {
        a.len() == b.len()
            && a.iter()
                .zip(b)
                .all(|(x, y)| (x.code, x.jt, x.jf, x.k) == (y.code, y.jt, y.jf, y.k))
    }

    #[test]
    fn the_readers_filter_is_unchanged() {
        for pid in [1, 4242, u32::MAX] {
            assert!(same(&crate::nflog::allow_list(pid), &readers_before(pid)));
        }
    }

    #[test]
    fn any_of_takes_one_alternative_whole() {
        let prog = |_: u32| {
            Filter::new()
                .plain(BASE)
                .any_of(
                    libc::SYS_sendto,
                    &[
                        &[Cond::In(0, vec![7])],
                        &[Cond::In(0, vec![8, 9]), Cond::Null(4)],
                    ],
                )
                .build()
        };
        let send = |fd: i32, to: bool| {
            let sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            move || unsafe {
                let p: *const libc::sockaddr = if to {
                    (&sa as *const libc::sockaddr_in).cast()
                } else {
                    std::ptr::null()
                };
                libc::sendto(fd, b"x".as_ptr().cast(), 1, 0, p, 16);
            }
        };
        let sys = -libc::SIGSYS;
        // fd 7 with or without an address, 8 and 9 only without one
        assert_eq!(attempt(&prog, &send(7, true)), 0);
        assert_eq!(attempt(&prog, &send(7, false)), 0);
        assert_eq!(attempt(&prog, &send(8, false)), 0);
        assert_eq!(attempt(&prog, &send(9, false)), 0);
        assert_eq!(attempt(&prog, &send(8, true)), sys);
        assert_eq!(attempt(&prog, &send(10, false)), sys);
        // a pointer whose low word is 0 isn't null
        assert_eq!(
            attempt(&prog, &|| unsafe {
                libc::syscall(libc::SYS_sendto, 8, b"x".as_ptr(), 1, 0, 1u64 << 32, 16);
            }),
            sys
        );
        refuses_the_basics(&prog);
    }

    /// the parser's filter stops what every helper's does, and lets it
    /// write only where it was told
    #[test]
    fn the_parsers_filter() {
        refuses_the_basics(&crate::result::parser_filter);
        let w = |fd: i32| {
            move || unsafe {
                libc::write(fd, b"".as_ptr().cast(), 0);
            }
        };
        for fd in [1, 2, 3, 4, 5, 6] {
            assert_eq!(attempt(&crate::result::parser_filter, &w(fd)), 0, "{fd}");
        }
        for fd in [0, 7, 8] {
            assert_eq!(
                attempt(&crate::result::parser_filter, &w(fd)),
                -libc::SIGSYS,
                "{fd}"
            );
        }
    }

    /// the env var that makes parser_child the parser, on that tar
    const PARSE_ENV: &str = "BURNER_TEST_PARSE_UNDER_FILTER";
    /// and the parser's mode for it (child_main's argument), 1 when unset
    const MODE_ENV: &str = "BURNER_TEST_PARSE_MODE";

    /// the parser child, whole, under its filter: run by the test below in
    /// a fresh copy of this test binary, so its fds are its own
    #[test]
    fn parser_child() {
        use std::os::fd::AsRawFd;
        let Ok(tar) = std::env::var(PARSE_ENV) else {
            return;
        };
        let dir = std::path::PathBuf::from(format!("{tar}.out"));
        std::fs::create_dir_all(&dir).unwrap();
        let src = std::fs::File::open(&tar).unwrap();
        let mode = std::env::var(MODE_ENV).unwrap_or_else(|_| "1".into());
        let log = std::fs::File::create(dir.join("log")).unwrap();
        let out = match mode.as_str() {
            "0" | "3" => std::fs::OpenOptions::new()
                .write(true)
                .open("/dev/null")
                .unwrap(),
            _ => std::fs::File::create(dir.join("tar")).unwrap(),
        };
        let err = std::fs::File::create(dir.join("err")).unwrap();
        let rep = std::fs::File::create(dir.join("report")).unwrap();
        // SAFETY: dup2 onto the fds the parser reads, then the parser, then
        // out: libtest never runs again under the filter
        unsafe {
            libc::dup2(src.as_raw_fd(), 0);
            libc::dup2(log.as_raw_fd(), 3);
            libc::dup2(out.as_raw_fd(), 4);
            libc::dup2(err.as_raw_fd(), 5);
            libc::dup2(rep.as_raw_fd(), 6);
            let rc = crate::result::child_main(&mode);
            libc::_exit(if rc == std::process::ExitCode::SUCCESS {
                0
            } else {
                2
            });
        }
    }

    /// a ustar of these entries, the way guest init's tar writes them
    fn tar_of(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        for (name, body) in entries {
            let mut h = tar::Header::new_ustar();
            h.set_size(body.len() as u64);
            h.set_mode(0o644);
            b.append_data(&mut h, name, *body).unwrap();
        }
        b.into_inner().unwrap()
    }

    /// the parser child on tar `t` in `mode`, in a fresh copy of this binary
    fn parse_under_filter(t: &std::path::Path, mode: &str) {
        let out = crate::sys::output(
            std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "seccomp::tests::parser_child",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(PARSE_ENV, t)
                .env(MODE_ENV, mode)
                .stdin(std::process::Stdio::null()),
        )
        .unwrap();
        let so = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && so.contains("{\"rc\""),
            "{} mode {mode}: {:?} {so}",
            t.display(),
            out.status
        );
    }

    /// every saved result tar, parsed by the real parser child under its
    /// filter in each mode a run uses, and a protocol 3 disk and an
    /// inspector's that write stderr's log and the report's records: it
    /// never needs a syscall the filter doesn't have
    #[test]
    fn the_parser_runs_under_its_filter() {
        if std::env::var(PARSE_ENV).is_ok() || unsafe { libc::geteuid() } == 0 {
            return;
        }
        let seeds =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../fuzz/seeds/result_tar");
        let tmp = std::env::temp_dir().join(format!("burner-seccomp-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        // the saved tars when the tree has them; the ones built below always
        for e in std::fs::read_dir(&seeds).into_iter().flatten() {
            let p = e.unwrap().path();
            let t = tmp.join(p.file_name().unwrap());
            std::fs::copy(&p, &t).unwrap();
            for mode in ["0", "1", "1e"] {
                let _ = std::fs::remove_dir_all(format!("{}.out", t.display()));
                parse_under_filter(&t, mode);
            }
        }
        let guest = tmp.join("proto2");
        std::fs::write(
            &guest,
            tar_of(&[
                ("result/rc", b"0\n"),
                ("result/proto", b"2\n"),
                ("result/log.txt", b"out"),
                ("result/err.txt", b"err"),
                ("result/procs.end", b"end\n"),
                ("out/a", b"a"),
            ]),
        )
        .unwrap();
        parse_under_filter(&guest, "1e");
        let got = tmp.join("proto2.out");
        assert_eq!(std::fs::read(got.join("err")).unwrap(), b"err");
        assert!(!std::fs::read(got.join("report")).unwrap().is_empty());
        let inspector = tmp.join("inspector");
        std::fs::write(
            &inspector,
            tar_of(&[
                ("result/rc", b"0\n"),
                ("result/proto", b"2\n"),
                ("result/files", b""),
                ("result/files.end", b"end\n"),
                ("result/files.unread", b"2f7661722f6c69622f646f636b6572\n"),
            ]),
        )
        .unwrap();
        parse_under_filter(&inspector, "3");
        let got = tmp.join("inspector.out");
        assert!(!std::fs::read(got.join("report")).unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
