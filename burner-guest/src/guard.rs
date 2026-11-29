//! `reboot-guard FILE -- CMD...`: guest init starts a job that gets a pid
//! namespace of its own through this. reboot(2) in that namespace ends only
//! the namespace: the kernel kills its pid 1 and lets the caller exit, and
//! the caller's exit wakes whatever waited on it (the job's shell), which on
//! another vcpu can run the job's next command before the kill gets to it.
//! so CMD runs under a seccomp filter that hands a reboot(2) that would end
//! the namespace to this helper first. the helper writes `poweroff` or
//! `reboot` to FILE and kills the namespace's pid 1 while the caller still
//! waits in the call: the kernel kills every process in the namespace
//! before the caller can exit, so nothing that waits on it runs again. a
//! process already running on another vcpu right then can still get bytes
//! out until its kill gets to it
//!
//! the filter has WAIT_KILLABLE_RECV: once the helper has received the
//! call, a signal with a handler can't make it return EINTR while the
//! helper decides, only a fatal one ends the wait. one that comes before
//! the helper has it makes the call return or restart as on any kernel,
//! and the helper never acts on it. a fatal signal the job sends the
//! caller between the helper's check and its kill ends the caller there,
//! which wakes whatever waited on it as early as the kernel's own kill
//! would have
//!
//! a call that wouldn't end the namespace (a container's own pid namespace,
//! no CAP_SYS_BOOT, bad arguments) goes on to the kernel as it was. when the
//! filter can't be set up, CMD runs without it and FILE.off says so. on a
//! kernel before 5.19, which has no WAIT_KILLABLE_RECV, the filter goes on
//! without it and FILE.off says that too

// the filter and what the watcher reads are plain code tested everywhere,
// the seccomp calls are linux only
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::ffi::OsString;
use std::process::ExitCode;

/// LINUX_REBOOT_MAGIC1, and the MAGIC2 values the kernel takes
const MAGIC1: u32 = 0xfee1_dead;
const MAGIC2: [u32; 4] = [672_274_793, 85_072_278, 369_367_448, 537_993_216];
/// the commands that end a pid namespace: RESTART, RESTART2 (reboot),
/// POWER_OFF and HALT (poweroff)
const RESTART: u32 = 0x0123_4567;
const RESTART2: u32 = 0xa1b2_c3d4;
const POWER_OFF: u32 = 0x4321_fedc;
const HALT: u32 = 0xcdef_0123;

const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
const AUDIT_ARCH_I386: u32 = 0x4000_0003;
const AUDIT_ARCH_AARCH64: u32 = 0xc000_00b7;
const AUDIT_ARCH_ARM: u32 = 0x4000_0028;
const X32_BIT: u32 = 0x4000_0000;

const RET_ALLOW: u32 = 0x7fff_0000;
const RET_USER_NOTIF: u32 = 0x7fc0_0000;

/// seccomp_data: nr, arch, then the args from 16, 8 bytes each. the
/// kernel's reboot takes ints, so only each arg's low half counts
const NR: u32 = 0;
const ARCH: u32 = 4;
const fn arg(i: u32) -> u32 {
    16 + 8 * i
}

/// one classic bpf instruction: code, jt, jf, k
pub type Ins = (u16, u8, u8, u32);

const LD_W_ABS: u16 = 0x20;
const JEQ_K: u16 = 0x15;
const RET_K: u16 = 0x06;

/// what the filter decides for one call: the seccomp_data's nr, arch and
/// args' low halves
#[cfg(test)]
#[derive(Debug, Clone, Copy)]
pub struct Call {
    pub nr: u32,
    pub arch: u32,
    pub args: [u32; 3],
}

enum Op {
    Ld(u32),
    /// jump to the first label if equal, else to the second; "" is the
    /// next instruction
    Jeq(u32, &'static str, &'static str),
    Ret(u32),
    Label(&'static str),
}

fn assemble(ops: &[Op]) -> Vec<Ins> {
    let mut at = std::collections::HashMap::new();
    let mut n = 0usize;
    for op in ops {
        match op {
            Op::Label(l) => {
                at.insert(*l, n);
            }
            _ => n += 1,
        }
    }
    let mut out = Vec::new();
    for op in ops {
        let i = out.len();
        let to = |l: &str| {
            if l.is_empty() {
                0
            } else {
                u8::try_from(at[l] - (i + 1)).expect("a jump of under 256")
            }
        };
        match op {
            Op::Ld(k) => out.push((LD_W_ABS, 0, 0, *k)),
            Op::Jeq(k, t, f) => out.push((JEQ_K, to(t), to(f), *k)),
            Op::Ret(k) => out.push((RET_K, 0, 0, *k)),
            Op::Label(_) => {}
        }
    }
    out
}

/// the filter for an arch: (native audit arch, its reboot, an x32 reboot
/// too, the compat arch, its reboot)
pub fn program(native: u32, nr: u32, x32: bool, compat: u32, compat_nr: u32) -> Vec<Ins> {
    use Op::*;
    let mut ops = vec![
        Ld(ARCH),
        Jeq(native, "native", ""),
        Jeq(compat, "compat", "allow"),
        Label("native"),
        Ld(NR),
        Jeq(nr, "check", ""),
    ];
    if x32 {
        ops.push(Jeq(nr | X32_BIT, "check", "allow"));
    } else {
        ops.push(Ret(RET_ALLOW));
    }
    ops.extend([
        Label("compat"),
        Ld(NR),
        Jeq(compat_nr, "check", "allow"),
        Label("check"),
        Ld(arg(0)),
        Jeq(MAGIC1, "", "allow"),
        Ld(arg(1)),
        Jeq(MAGIC2[0], "magic", ""),
        Jeq(MAGIC2[1], "magic", ""),
        Jeq(MAGIC2[2], "magic", ""),
        Jeq(MAGIC2[3], "magic", "allow"),
        Label("magic"),
        Ld(arg(2)),
        Jeq(RESTART, "notify", ""),
        Jeq(RESTART2, "notify", ""),
        Jeq(POWER_OFF, "notify", ""),
        Jeq(HALT, "notify", "allow"),
        Label("notify"),
        Ret(RET_USER_NOTIF),
        Label("allow"),
        Ret(RET_ALLOW),
    ]);
    assemble(&ops)
}

/// this build's filter
pub fn this_program() -> Option<Vec<Ins>> {
    if cfg!(target_arch = "x86_64") {
        Some(program(AUDIT_ARCH_X86_64, 169, true, AUDIT_ARCH_I386, 88))
    } else if cfg!(target_arch = "aarch64") {
        Some(program(AUDIT_ARCH_AARCH64, 142, false, AUDIT_ARCH_ARM, 88))
    } else {
        None
    }
}

/// runs a program the way the kernel would on a call, for the tests
#[cfg(test)]
pub fn run(prog: &[Ins], c: Call) -> u32 {
    let word = |k: u32| match k {
        NR => c.nr,
        ARCH => c.arch,
        k if k == arg(0) => c.args[0],
        k if k == arg(1) => c.args[1],
        k if k == arg(2) => c.args[2],
        _ => 0,
    };
    let (mut pc, mut acc) = (0usize, 0u32);
    loop {
        let (code, jt, jf, k) = prog[pc];
        pc += 1;
        match code {
            LD_W_ABS => acc = word(k),
            JEQ_K => pc += usize::from(if acc == k { jt } else { jf }),
            _ => return k,
        }
    }
}

/// poweroff or reboot, for a call's command
pub fn ending(cmd: u32) -> &'static str {
    if cmd == POWER_OFF || cmd == HALT {
        "poweroff"
    } else {
        "reboot"
    }
}

/// CAP_SYS_BOOT in a CapEff line of /proc/PID/status
pub fn can_boot(status: &[u8]) -> bool {
    status
        .split(|c| *c == b'\n')
        .find_map(|l| l.strip_prefix(b"CapEff:"))
        .and_then(|v| std::str::from_utf8(v).ok())
        .and_then(|v| u64::from_str_radix(v.trim(), 16).ok())
        .is_some_and(|caps| caps & (1 << 22) != 0)
}

fn usage() -> ExitCode {
    eprintln!("usage: burner-guest reboot-guard FILE -- CMD...");
    ExitCode::from(2)
}

#[cfg(not(target_os = "linux"))]
pub fn main(_args: &[OsString]) -> ExitCode {
    eprintln!("burner-guest: linux only");
    usage()
}

#[cfg(target_os = "linux")]
pub fn main(args: &[OsString]) -> ExitCode {
    let [file, dash, cmd @ ..] = args else {
        return usage();
    };
    if dash != "--" || cmd.is_empty() {
        return usage();
    }
    linux::guard(file, cmd)
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::os::unix::process::CommandExt;

    fn exec(cmd: &[OsString]) -> ExitCode {
        let e = std::process::Command::new(&cmd[0]).args(&cmd[1..]).exec();
        eprintln!("burner-guest: {}: {e}", cmd[0].to_string_lossy());
        ExitCode::from(127)
    }

    /// FILE.off: the guard isn't on (unguarded), or a received call can
    /// still be interrupted (interruptible). burner warns on either
    fn off(file: &OsString, why: &str) {
        let mut p = file.clone();
        p.push(".off");
        let _ = std::fs::write(p, format!("{why}\n"));
    }

    pub(super) fn filter(prog: Vec<Ins>) -> Vec<libc::sock_filter> {
        prog.into_iter()
            .map(|(code, jt, jf, k)| libc::sock_filter { code, jt, jf, k })
            .collect()
    }

    /// the filter on this process: the notification fd, and whether a call
    /// the watcher has received waits killable. with WAIT_KILLABLE_RECV
    /// only a fatal signal ends the caller's wait once the watcher has the
    /// call, so a signal with a handler can't make the call return while
    /// the watcher decides. a kernel before 5.19 doesn't have it: the
    /// filter goes on without it, and that's said
    pub(super) fn install(prog: &[libc::sock_filter]) -> Option<(i32, bool)> {
        let fprog = libc::sock_fprog {
            len: u16::try_from(prog.len()).ok()?,
            filter: prog.as_ptr() as *mut libc::sock_filter,
        };
        let listener = libc::SECCOMP_FILTER_FLAG_NEW_LISTENER;
        for (flags, killable) in [
            (
                listener | libc::SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV,
                true,
            ),
            (listener, false),
        ] {
            // SAFETY: the program outlives the call, which copies it. no
            // NO_NEW_PRIVS: guest init is root, and the job's sudo has to work
            let fd = unsafe {
                libc::syscall(
                    libc::SYS_seccomp,
                    libc::SECCOMP_SET_MODE_FILTER,
                    flags,
                    &fprog as *const libc::sock_fprog,
                )
            };
            if let Some(fd) = i32::try_from(fd).ok().filter(|fd| *fd >= 0) {
                return Some((fd, killable));
            }
            if std::io::Error::last_os_error().raw_os_error() != Some(libc::EINVAL) {
                return None;
            }
        }
        None
    }

    pub fn guard(file: &OsString, cmd: &[OsString]) -> ExitCode {
        let Some((notif, killable)) = this_program().and_then(|p| install(&filter(p))) else {
            off(file, "unguarded");
            return exec(cmd);
        };
        if !killable {
            off(file, "interruptible");
        }
        // SAFETY: getpid can't fail
        let me = unsafe { libc::getpid() };
        // SAFETY: this process has one thread, so the child can go on in
        // rust as it is
        match unsafe { libc::fork() } {
            0 => {
                watch(notif, me, file);
                // SAFETY: the watcher's end
                unsafe { libc::_exit(0) }
            }
            -1 => {
                // no one to answer: a reboot(2) that ends the namespace
                // fails with ENOSYS instead
                off(file, "unguarded");
                exec(cmd)
            }
            _ => {
                // SAFETY: our copy of the fd, the watcher has its own
                unsafe { libc::close(notif) };
                exec(cmd)
            }
        }
    }

    fn read(path: &str) -> Vec<u8> {
        std::fs::read(path).unwrap_or_default()
    }

    fn link(path: &str) -> Option<std::path::PathBuf> {
        std::fs::read_link(path).ok()
    }

    /// the job's pid 1: CMD's (pid `cmd`'s) child that is pid 1 of its own
    /// namespace one level down
    fn pid_1(cmd: i32) -> Option<i32> {
        let want = format!("{cmd}");
        for e in std::fs::read_dir("/proc").ok()?.flatten() {
            let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) else {
                continue;
            };
            let st = read(&format!("/proc/{pid}/status"));
            let field = |name: &[u8]| {
                st.split(|c| *c == b'\n')
                    .find_map(|l| l.strip_prefix(name))
                    .and_then(|v| std::str::from_utf8(v).ok())
                    .map(|v| v.split_whitespace().map(str::to_string).collect::<Vec<_>>())
            };
            if field(b"PPid:").is_some_and(|p| p == [want.clone()])
                && field(b"NSpid:").is_some_and(|n| n.len() == 2 && n[1] == "1")
            {
                return Some(pid);
            }
        }
        None
    }

    fn still_valid(notif: i32, id: u64) -> bool {
        let mut id = id;
        // SAFETY: an ioctl on our fd with a u64 we own
        unsafe { libc::ioctl(notif, libc::SECCOMP_IOCTL_NOTIF_ID_VALID, &mut id) == 0 }
    }

    fn go_on(notif: i32, id: u64) {
        let mut r = libc::seccomp_notif_resp {
            id,
            val: 0,
            error: 0,
            flags: libc::SECCOMP_USER_NOTIF_FLAG_CONTINUE as u32,
        };
        // SAFETY: an ioctl on our fd with a struct we own
        unsafe { libc::ioctl(notif, libc::SECCOMP_IOCTL_NOTIF_SEND, &mut r) };
    }

    /// whether a reboot(2) by PID ends the job's namespace: it's in that
    /// namespace (not one the job made), in the first user namespace, and
    /// has CAP_SYS_BOOT, which is what the kernel checks
    fn ends_the_namespace(pid: i32, init: i32) -> bool {
        let own = link(&format!("/proc/{pid}/ns/pid"));
        own.is_some()
            && own == link(&format!("/proc/{init}/ns/pid"))
            && link(&format!("/proc/{pid}/ns/user")) == link("/proc/self/ns/user")
            && can_boot(&read(&format!("/proc/{pid}/status")))
    }

    fn watch(notif: i32, cmd: i32, file: &OsString) {
        // nothing of the job's: no fd of its may stay open past it here
        for fd in 0..1024 {
            if fd != notif {
                // SAFETY: closing fds this process doesn't use
                unsafe { libc::close(fd) };
            }
        }
        // SAFETY: pidfd_open on the guard's own pid, which CMD keeps
        let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, cmd, 0) } as i32;
        let mut acted = false;
        loop {
            let mut p = [
                libc::pollfd {
                    fd: notif,
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: pidfd,
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            // SAFETY: two pollfds we own; a pidfd of -1 is skipped, and
            // then CMD's pid is looked at once a second
            let r = unsafe { libc::poll(p.as_mut_ptr(), 2, if pidfd < 0 { 1000 } else { -1 }) };
            if r < 0 {
                continue;
            }
            if p[1].revents != 0 || (pidfd < 0 && !alive(cmd)) {
                return;
            }
            if p[0].revents & libc::POLLIN == 0 {
                if p[0].revents != 0 {
                    return;
                }
                continue;
            }
            // SAFETY: a zeroed seccomp_notif for the kernel to fill
            let mut req: libc::seccomp_notif = unsafe { std::mem::zeroed() };
            // SAFETY: an ioctl on our fd with a struct we own
            if unsafe { libc::ioctl(notif, libc::SECCOMP_IOCTL_NOTIF_RECV, &mut req) } != 0 {
                continue;
            }
            // once the namespace is going, every caller goes with it
            if acted {
                continue;
            }
            let pid = req.pid as i32;
            let init = pid_1(cmd);
            let ends = init.is_some_and(|i| ends_the_namespace(pid, i));
            // the caller is still in the call, so pid was its. received,
            // it waits killable: from here only a fatal signal ends it,
            // and nothing of the caller's runs again before the kill
            if !ends || !still_valid(notif, req.id) {
                go_on(notif, req.id);
                continue;
            }
            let word = ending(req.data.args[2] as u32);
            let _ = std::fs::write(file, format!("{word}\n").as_bytes());
            let init = init.unwrap_or(0);
            // SAFETY: a signal to the job's pid 1, which this one's
            // namespace can see
            if init > 0 && unsafe { libc::kill(init, libc::SIGKILL) } == 0 {
                acted = true;
            } else {
                let _ = std::fs::remove_file(file);
                go_on(notif, req.id);
            }
        }
    }

    fn alive(pid: i32) -> bool {
        std::path::Path::new(&format!("/proc/{pid}")).exists()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(arch: u32, nr: u32, a: [u32; 3]) -> Call {
        Call { nr, arch, args: a }
    }

    #[test]
    fn the_filter_hands_on_only_a_reboot_that_ends_a_namespace() {
        for (prog, native, nr, compat) in [
            (
                program(AUDIT_ARCH_X86_64, 169, true, AUDIT_ARCH_I386, 88),
                AUDIT_ARCH_X86_64,
                169,
                AUDIT_ARCH_I386,
            ),
            (
                program(AUDIT_ARCH_AARCH64, 142, false, AUDIT_ARCH_ARM, 88),
                AUDIT_ARCH_AARCH64,
                142,
                AUDIT_ARCH_ARM,
            ),
        ] {
            for cmd in [RESTART, RESTART2, POWER_OFF, HALT] {
                for m2 in MAGIC2 {
                    assert_eq!(
                        run(&prog, call(native, nr, [MAGIC1, m2, cmd])),
                        RET_USER_NOTIF
                    );
                    assert_eq!(
                        run(&prog, call(compat, 88, [MAGIC1, m2, cmd])),
                        RET_USER_NOTIF
                    );
                }
            }
            // what the kernel refuses or that doesn't end a namespace
            // (CAD_ON, KEXEC, SW_SUSPEND) goes on as it was
            for cmd in [0x89ab_cdef, 0x4558_4543, 0xd000_fce2, 0] {
                assert_eq!(
                    run(&prog, call(native, nr, [MAGIC1, MAGIC2[0], cmd])),
                    RET_ALLOW
                );
            }
            assert_eq!(
                run(&prog, call(native, nr, [0, MAGIC2[0], RESTART])),
                RET_ALLOW
            );
            assert_eq!(
                run(&prog, call(native, nr, [MAGIC1, 7, RESTART])),
                RET_ALLOW
            );
            // every other call, and the same number on the other arch
            assert_eq!(
                run(&prog, call(native, 1, [MAGIC1, MAGIC2[0], RESTART])),
                RET_ALLOW
            );
            assert_eq!(
                run(&prog, call(native, 88, [MAGIC1, MAGIC2[0], RESTART])),
                RET_ALLOW
            );
            assert_eq!(
                run(&prog, call(compat, nr, [MAGIC1, MAGIC2[0], RESTART])),
                RET_ALLOW
            );
            assert_eq!(
                run(&prog, call(0x1234, nr, [MAGIC1, MAGIC2[0], RESTART])),
                RET_ALLOW
            );
        }
        // x32's reboot on x86_64
        let prog = program(AUDIT_ARCH_X86_64, 169, true, AUDIT_ARCH_I386, 88);
        assert_eq!(
            run(
                &prog,
                call(AUDIT_ARCH_X86_64, 169 | X32_BIT, [MAGIC1, MAGIC2[1], HALT])
            ),
            RET_USER_NOTIF
        );
        let prog = program(AUDIT_ARCH_AARCH64, 142, false, AUDIT_ARCH_ARM, 88);
        assert_eq!(
            run(
                &prog,
                call(AUDIT_ARCH_AARCH64, 142 | X32_BIT, [MAGIC1, MAGIC2[1], HALT])
            ),
            RET_ALLOW
        );
        assert!(
            this_program().is_some() || !cfg!(any(target_arch = "x86_64", target_arch = "aarch64"))
        );
    }

    /// a call the watcher has received stays in the kernel through
    /// signals with a handler and no SA_RESTART, which would have made it
    /// return EINTR, and goes on once it's answered
    #[cfg(target_os = "linux")]
    #[test]
    fn a_received_call_waits_through_signals() {
        use std::time::{Duration, Instant};
        extern "C" fn nothing(_: libc::c_int) {}
        // every getppid to the watcher
        let nr = libc::SYS_getppid as u32;
        let prog = linux::filter(assemble(&[
            Op::Ld(NR),
            Op::Jeq(nr, "", "allow"),
            Op::Ret(RET_USER_NOTIF),
            Op::Label("allow"),
            Op::Ret(RET_ALLOW),
        ]));
        let (mut tell, mut res) = ([0i32; 2], [0i32; 2]);
        // SAFETY: two pipes for this test
        assert!(unsafe { libc::pipe(tell.as_mut_ptr()) == 0 && libc::pipe(res.as_mut_ptr()) == 0 });
        let byte = |fd: i32, b: u8| {
            // SAFETY: one byte to a pipe of ours
            unsafe { libc::write(fd, (&b as *const u8).cast(), 1) };
        };
        // the next byte on fd, or 0 after 5s
        let next = |fd: i32| {
            let mut p = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let mut b = 0u8;
            // SAFETY: a pollfd and a byte we own
            unsafe {
                if libc::poll(&mut p, 1, 5000) == 1 {
                    libc::read(fd, (&mut b as *mut u8).cast(), 1);
                }
            }
            b
        };
        // SAFETY: the child sticks to syscalls, no allocation
        let caller = unsafe { libc::fork() };
        if caller == 0 {
            // SAFETY: the caller's own setup, then the watcher's fork
            unsafe {
                let mut sa: libc::sigaction = std::mem::zeroed();
                sa.sa_sigaction = nothing as *const () as usize;
                libc::sigaction(libc::SIGUSR1, &sa, std::ptr::null_mut());
                libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
                let Some((notif, killable)) = linux::install(&prog) else {
                    libc::_exit(2)
                };
                if !killable {
                    byte(tell[1], b'k');
                    libc::_exit(3)
                }
                let w = libc::fork();
                if w == 0 {
                    let mut p = libc::pollfd {
                        fd: notif,
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    libc::poll(&mut p, 1, 5000);
                    let mut req: libc::seccomp_notif = std::mem::zeroed();
                    if libc::ioctl(notif, libc::SECCOMP_IOCTL_NOTIF_RECV, &mut req) != 0 {
                        libc::_exit(4)
                    }
                    byte(tell[1], b'r');
                    // the test signals the caller meanwhile
                    libc::usleep(400_000);
                    let mut id = req.id;
                    let valid =
                        libc::ioctl(notif, libc::SECCOMP_IOCTL_NOTIF_ID_VALID, &mut id) == 0;
                    byte(tell[1], if valid { b'v' } else { b'i' });
                    let mut r = libc::seccomp_notif_resp {
                        id: req.id,
                        val: 0,
                        error: 0,
                        flags: libc::SECCOMP_USER_NOTIF_FLAG_CONTINUE as u32,
                    };
                    libc::ioctl(notif, libc::SECCOMP_IOCTL_NOTIF_SEND, &mut r);
                    libc::_exit(0)
                }
                libc::close(notif);
                let r = libc::syscall(libc::SYS_getppid);
                let e = std::io::Error::last_os_error().raw_os_error();
                byte(
                    res[1],
                    match (r >= 0, e) {
                        (true, _) => b'o',
                        (false, Some(libc::EINTR)) => b'e',
                        _ => b'x',
                    },
                );
                libc::waitpid(w, std::ptr::null_mut(), 0);
                libc::_exit(0)
            }
        }
        let got = next(tell[0]);
        if got == b'r' {
            let t = Instant::now();
            while t.elapsed() < Duration::from_millis(300) {
                // SAFETY: a signal to our own child
                unsafe { libc::kill(caller, libc::SIGUSR1) };
                std::thread::sleep(Duration::from_micros(500));
            }
        }
        let (verdict, answer) = (next(tell[0]), next(res[0]));
        // SAFETY: our child
        unsafe {
            libc::kill(caller, libc::SIGKILL);
            libc::waitpid(caller, std::ptr::null_mut(), 0);
        }
        assert_eq!(
            got, b'r',
            "the watcher never got the call ({})",
            got as char
        );
        assert_eq!(
            (verdict as char, answer as char),
            ('v', 'o'),
            "the call left the kernel while the watcher had it"
        );
    }

    #[test]
    fn what_the_guard_reads() {
        assert_eq!(ending(POWER_OFF), "poweroff");
        assert_eq!(ending(HALT), "poweroff");
        assert_eq!(ending(RESTART), "reboot");
        assert_eq!(ending(RESTART2), "reboot");
        assert!(can_boot(b"Name:\tsh\nCapEff:\t000001ffffffffff\n"));
        assert!(can_boot(b"CapEff:\t0000000000400000\n"));
        assert!(!can_boot(b"CapEff:\t0000000000000000\n"));
        assert!(!can_boot(b"CapEff:\t00000000003fffff\n"));
        assert!(!can_boot(b"CapEff:\tzz\n"));
        assert!(!can_boot(b""));
    }
}
