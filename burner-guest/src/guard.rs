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
//! busybox's halt, poweroff and reboot without -f don't call reboot(2):
//! they send pid 1 USR1, USR2 or TERM, which its init takes for a halt, a
//! poweroff and a reboot. the job's pid 1 is guest init's shell, which as
//! pid 1 of a namespace never gets a signal it has no handler for, so the
//! job went on as if nothing was asked. those kill(2)s go to the helper too
//! and end the namespace the same way, poweroff for USR1 and USR2, reboot
//! for TERM
//!
//! a call that wouldn't end the namespace (a container's own pid namespace,
//! no CAP_SYS_BOOT, a signal the kernel wouldn't let through, bad
//! arguments) goes on to the kernel as it was, which refuses it or acts on
//! it there. the signal goes by the kernel's rule: a uid that matches pid
//! 1's or CAP_KILL, so root without CAP_KILL gets it through too. when the
//! filter can't be set up, CMD runs without it and FILE.off says so. on a
//! kernel before 5.19, which has no WAIT_KILLABLE_RECV, the filter goes on
//! without it and FILE.off says that too
//!
//! `halt-watch -- CMD...`: guest init's pid 1 runs systemd through this on
//! an image where systemd is pid 1, and there the job shares its pid
//! namespace, so a halt -f halts the kernel. an arm64 kernel halts by
//! spinning, with no call libkrun sees, and the run would go on to its
//! time limit. so pid 1 gets a filter that hands reboot(2) with HALT, and
//! nothing else, to a watcher, which powers the VM off instead, as
//! poweroff -f would. CMD and everything after it keep the filter. a
//! watcher that's gone leaves the call to fail with ENOSYS, and a filter
//! that can't be set up leaves CMD as it was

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

/// an arch's numbers: its audit arch, reboot and kill, whether x32 shares
/// it, and the compat arch with its own two
pub struct Arch {
    pub native: u32,
    pub reboot: u32,
    pub kill: u32,
    pub x32: bool,
    pub compat: u32,
    pub compat_reboot: u32,
    pub compat_kill: u32,
}

pub const X86_64: Arch = Arch {
    native: AUDIT_ARCH_X86_64,
    reboot: 169,
    kill: 62,
    x32: true,
    compat: AUDIT_ARCH_I386,
    compat_reboot: 88,
    compat_kill: 37,
};

pub const AARCH64: Arch = Arch {
    native: AUDIT_ARCH_AARCH64,
    reboot: 142,
    kill: 129,
    x32: false,
    compat: AUDIT_ARCH_ARM,
    compat_reboot: 88,
    compat_kill: 37,
};

/// what busybox's halt, poweroff and reboot send pid 1 without -f, and
/// what its init takes them for: USR1 halts, USR2 powers off, TERM reboots
const SIGUSR1: u32 = 10;
const SIGUSR2: u32 = 12;
const SIGTERM: u32 = 15;

/// which calls a filter hands to its watcher
#[derive(Clone, Copy, PartialEq)]
pub enum Watch {
    /// the reboot guard's: reboot(2) with a command that ends a pid
    /// namespace, and kill(2) of pid 1 with USR1, USR2 or TERM
    Namespace,
    /// the halt watch's: reboot(2) with HALT, nothing else
    Halt,
}

/// a jump to `to` for each value the loaded word may be, in order, and to
/// allow when it's none of them
fn any_of(ops: &mut Vec<Op>, cases: &[(u32, &'static str)]) {
    for (i, (k, to)) in cases.iter().enumerate() {
        ops.push(Op::Jeq(
            *k,
            to,
            if i + 1 == cases.len() { "allow" } else { "" },
        ));
    }
}

/// the filter for an arch and what it watches
pub fn program(a: &Arch, w: Watch) -> Vec<Ins> {
    use Op::*;
    let ns = w == Watch::Namespace;
    let mut ops = vec![
        Ld(ARCH),
        Jeq(a.native, "native", ""),
        Jeq(a.compat, "compat", "allow"),
        Label("native"),
        Ld(NR),
    ];
    let mut native = vec![(a.reboot, "check")];
    if ns {
        native.push((a.kill, "kill"));
    }
    if a.x32 {
        native.push((a.reboot | X32_BIT, "check"));
        if ns {
            native.push((a.kill | X32_BIT, "kill"));
        }
    }
    any_of(&mut ops, &native);
    ops.extend([Label("compat"), Ld(NR)]);
    let mut compat = vec![(a.compat_reboot, "check")];
    if ns {
        compat.push((a.compat_kill, "kill"));
    }
    any_of(&mut ops, &compat);
    ops.extend([
        Label("check"),
        Ld(arg(0)),
        Jeq(MAGIC1, "", "allow"),
        Ld(arg(1)),
    ]);
    any_of(&mut ops, &MAGIC2.map(|m| (m, "magic")));
    ops.extend([Label("magic"), Ld(arg(2))]);
    if ns {
        any_of(
            &mut ops,
            &[RESTART, RESTART2, POWER_OFF, HALT].map(|c| (c, "notify")),
        );
        ops.extend([Label("kill"), Ld(arg(0)), Jeq(1, "", "allow"), Ld(arg(1))]);
        any_of(
            &mut ops,
            &[SIGUSR1, SIGUSR2, SIGTERM].map(|s| (s, "notify")),
        );
    } else {
        any_of(&mut ops, &[(HALT, "notify")]);
    }
    ops.extend([
        Label("notify"),
        Ret(RET_USER_NOTIF),
        Label("allow"),
        Ret(RET_ALLOW),
    ]);
    assemble(&ops)
}

/// this build's filter
pub fn this_program(w: Watch) -> Option<Vec<Ins>> {
    if cfg!(target_arch = "x86_64") {
        Some(program(&X86_64, w))
    } else if cfg!(target_arch = "aarch64") {
        Some(program(&AARCH64, w))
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

/// what a call the filter handed on asks for: reboot(2)'s first argument
/// is MAGIC1, kill(2)'s is pid 1. a kill's ending is busybox init's for its
/// signal. the number is the capability: CAP_SYS_BOOT for a reboot, and
/// CAP_KILL for a kill, which a matching uid stands in for (may_signal)
pub fn asked(args: [u64; 6]) -> (&'static str, u32) {
    if args[0] as u32 == MAGIC1 {
        (ending(args[2] as u32), 22)
    } else if args[1] as u32 == SIGTERM {
        ("reboot", 5)
    } else {
        ("poweroff", 5)
    }
}

/// capability `bit` in a CapEff line of /proc/PID/status
pub fn has_cap(status: &[u8], bit: u32) -> bool {
    status
        .split(|c| *c == b'\n')
        .find_map(|l| l.strip_prefix(b"CapEff:"))
        .and_then(|v| std::str::from_utf8(v).ok())
        .and_then(|v| u64::from_str_radix(v.trim(), 16).ok())
        .is_some_and(|caps| caps & (1 << bit) != 0)
}

/// a Uid line of /proc/PID/status: real, effective, saved and fs uid, as
/// the reader's user namespace (the first one, for the guard) sees them
pub fn uids(status: &[u8]) -> Option<[u32; 4]> {
    let line = status
        .split(|c| *c == b'\n')
        .find_map(|l| l.strip_prefix(b"Uid:"))?;
    let v: Vec<u32> = std::str::from_utf8(line)
        .ok()?
        .split_whitespace()
        .map(|n| n.parse().ok())
        .collect::<Option<_>>()?;
    v.try_into().ok()
}

/// whether the kernel lets `caller` signal `target` (their status files):
/// kill_ok_by_cred, the caller's real or effective uid against the
/// target's real or saved one, or CAP_KILL in the target's user namespace,
/// which a caller only has from that same namespace (`same_userns`, the
/// first one here). no CAP_KILL is needed by a caller of the target's uid,
/// root's own included
pub fn may_signal(caller: &[u8], target: &[u8], same_userns: bool) -> bool {
    let (Some(c), Some(t)) = (uids(caller), uids(target)) else {
        return false;
    };
    [c[0], c[1]].iter().any(|u| *u == t[0] || *u == t[2]) || (same_userns && has_cap(caller, 5))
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

fn halt_usage() -> ExitCode {
    eprintln!("usage: burner-guest halt-watch -- CMD...");
    ExitCode::from(2)
}

#[cfg(not(target_os = "linux"))]
pub fn halt_main(_args: &[OsString]) -> ExitCode {
    eprintln!("burner-guest: linux only");
    halt_usage()
}

/// `halt-watch -- CMD...` as pid 1, and `halt-watch --listener FD` for the
/// watcher it starts
#[cfg(target_os = "linux")]
pub fn halt_main(args: &[OsString]) -> ExitCode {
    match args {
        [dash, cmd @ ..] if dash == "--" && !cmd.is_empty() => linux::halt_watch(cmd),
        [flag, fd] if flag == "--listener" => {
            let Some(fd) = fd.to_str().and_then(|f| f.parse().ok()) else {
                return halt_usage();
            };
            linux::watch_halts(fd);
            ExitCode::SUCCESS
        }
        _ => halt_usage(),
    }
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
        let Some((notif, killable)) =
            this_program(Watch::Namespace).and_then(|p| install(&filter(p)))
        else {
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

    /// pid 1, before systemd: the halt filter on this process, which CMD and
    /// all it starts keep, and a watcher for it. no filter, CMD as it was
    pub fn halt_watch(cmd: &[OsString]) -> ExitCode {
        if let Some(p) = this_program(Watch::Halt) {
            hand_off(&filter(p), be_the_watcher);
        }
        exec(cmd)
    }

    /// the watcher runs as @burner-halt-watch: systemd-shutdown spares a
    /// root process whose argv[0] starts with @ when it kills everything
    /// before its own reboot(2), which is a halt when systemd was asked for
    /// one
    fn be_the_watcher(notif: i32) {
        // SAFETY: our fd, kept open across the exec
        unsafe { libc::fcntl(notif, libc::F_SETFD, 0) };
        if let Some(me) = std::env::args_os().next() {
            let _ = std::process::Command::new(me)
                .arg0("@burner-halt-watch")
                .args(["halt-watch", "--listener", &notif.to_string()])
                .exec();
        }
        watch_halts(notif);
    }

    /// forks WATCHER first, then puts PROG on this process and sends the
    /// watcher the listener: true when the filter is on. a socketpair or
    /// fork that fails, or a filter that won't go on, leaves this process
    /// unfiltered, and the watcher reads EOF and exits without one. the
    /// only step after the install is the send on a fresh socketpair whose
    /// other end is waiting: if that fails a halt gets ENOSYS, as with a
    /// watcher that's gone. the listener is never left open here, so CMD
    /// can't hold one nobody reads, which would hang every halt
    pub(super) fn hand_off(prog: &[libc::sock_filter], watcher: fn(i32)) -> bool {
        let mut sv = [0i32; 2];
        // SAFETY: a pair of fds for us, closed on exec
        let r = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                0,
                sv.as_mut_ptr(),
            )
        };
        if r != 0 {
            return false;
        }
        let [mine, theirs] = sv;
        // SAFETY: this process has one thread, so the child can go on in
        // rust as it is
        match unsafe { libc::fork() } {
            -1 => {
                // SAFETY: our two fds
                unsafe {
                    libc::close(mine);
                    libc::close(theirs);
                }
                return false;
            }
            0 => {
                // SAFETY: our copy of the parent's end, so its close is EOF
                unsafe { libc::close(mine) };
                if let Some(notif) = receive_fd(theirs) {
                    // SAFETY: our fd, done with
                    unsafe { libc::close(theirs) };
                    watcher(notif);
                }
                // SAFETY: the watcher's end
                unsafe { libc::_exit(0) }
            }
            _ => {}
        }
        // SAFETY: the watcher's end, which it has its own copy of
        unsafe { libc::close(theirs) };
        let Some((notif, _)) = install(prog) else {
            // SAFETY: our fd
            unsafe { libc::close(mine) };
            return false;
        };
        send_fd(mine, notif);
        // SAFETY: our fds: the watcher's copy of the listener is in flight
        // or in its hands
        unsafe {
            libc::close(notif);
            libc::close(mine);
        }
        true
    }

    /// room for a cmsghdr and one fd, u64s for the alignment
    type Control = [u64; 4];

    fn header(iov: &mut libc::iovec, control: &mut Control) -> libc::msghdr {
        // SAFETY: a zeroed msghdr, then ours
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = std::mem::size_of::<Control>() as _;
        msg
    }

    fn send_fd(sock: i32, fd: i32) {
        let (mut byte, mut control) = (0u8, Control::default());
        let mut iov = libc::iovec {
            iov_base: (&mut byte as *mut u8).cast(),
            iov_len: 1,
        };
        let mut msg = header(&mut iov, &mut control);
        // SAFETY: one SCM_RIGHTS header in a buffer that fits it
        unsafe {
            msg.msg_controllen = libc::CMSG_SPACE(4) as _;
            let c = libc::CMSG_FIRSTHDR(&msg);
            (*c).cmsg_level = libc::SOL_SOCKET;
            (*c).cmsg_type = libc::SCM_RIGHTS;
            (*c).cmsg_len = libc::CMSG_LEN(4) as _;
            std::ptr::write_unaligned(libc::CMSG_DATA(c).cast::<i32>(), fd);
            libc::sendmsg(sock, &msg, libc::MSG_NOSIGNAL);
        }
    }

    /// the fd on SOCK, closed on exec, or None at EOF
    fn receive_fd(sock: i32) -> Option<i32> {
        let (mut byte, mut control) = (0u8, Control::default());
        let mut iov = libc::iovec {
            iov_base: (&mut byte as *mut u8).cast(),
            iov_len: 1,
        };
        let mut msg = header(&mut iov, &mut control);
        loop {
            // SAFETY: a msghdr whose buffers we own
            let n = unsafe { libc::recvmsg(sock, &mut msg, libc::MSG_CMSG_CLOEXEC) };
            if n < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            if n != 1 {
                return None;
            }
            // SAFETY: the header the kernel filled, if any: only hand_off
            // writes to this socketpair, and only SCM_RIGHTS
            unsafe {
                let c = libc::CMSG_FIRSTHDR(&msg);
                return (!c.is_null())
                    .then(|| std::ptr::read_unaligned(libc::CMSG_DATA(c).cast::<i32>()));
            }
        }
    }

    /// a halt the kernel would let through (pid 1's pid and user namespace,
    /// CAP_SYS_BOOT) powers the VM off from here while the call waits: an
    /// arm64 kernel's halt spins with nothing libkrun sees, a power off is
    /// PSCI's. on x86 it's what poweroff -f does. any other halt goes on as
    /// it was, and so does one whose power off came back
    pub fn watch_halts(notif: i32) {
        for fd in 0..1024 {
            if fd != notif {
                // SAFETY: closing fds this process doesn't use
                unsafe { libc::close(fd) };
            }
        }
        loop {
            let mut p = libc::pollfd {
                fd: notif,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: a pollfd we own
            if unsafe { libc::poll(&mut p, 1, -1) } < 0 {
                continue;
            }
            if p.revents & libc::POLLIN == 0 {
                if p.revents != 0 {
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
            if ends_the_namespace(req.pid as i32, 1, 22) && still_valid(notif, req.id) {
                // SAFETY: no sync first: nothing on the disks is read after
                // a halt, and a frozen filesystem would hold it
                unsafe { libc::reboot(libc::RB_POWER_OFF) };
            }
            go_on(notif, req.id);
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

    /// whether a call by PID ends the job's namespace: it's in that
    /// namespace (not one the job made, where pid 1 is someone else's) and
    /// the kernel would let it through. a reboot(2) needs CAP_SYS_BOOT in
    /// the namespace's user namespace, the first one. a signal to the job's
    /// pid 1 goes by the kernel's own rule (may_signal): a root caller
    /// without CAP_KILL still gets it there, and pid 1 would drop it. the
    /// halt watch asks about pid 1's own, where ending it ends the VM
    fn ends_the_namespace(pid: i32, init: i32, cap: u32) -> bool {
        let own = link(&format!("/proc/{pid}/ns/pid"));
        if own.is_none() || own != link(&format!("/proc/{init}/ns/pid")) {
            return false;
        }
        let same_userns = link(&format!("/proc/{pid}/ns/user")) == link("/proc/self/ns/user");
        let status = read(&format!("/proc/{pid}/status"));
        if cap == 5 {
            may_signal(&status, &read(&format!("/proc/{init}/status")), same_userns)
        } else {
            same_userns && has_cap(&status, cap)
        }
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
            let (word, cap) = asked(req.data.args);
            let ends = init.is_some_and(|i| ends_the_namespace(pid, i, cap));
            // the caller is still in the call, so pid was its. received,
            // it waits killable: from here only a fatal signal ends it,
            // and nothing of the caller's runs again before the kill
            if !ends || !still_valid(notif, req.id) {
                go_on(notif, req.id);
                continue;
            }
            let _ = std::fs::write(file, format!("{word}\n").as_bytes());
            // SAFETY: a signal to the job's pid 1, which this one's
            // namespace can see. one that fails found it gone already,
            // which ends the namespace all the same: the call stays held
            // and the file says what was asked, never a plain exit
            if let Some(i) = init.filter(|i| *i > 1) {
                let _ = unsafe { libc::kill(i, libc::SIGKILL) };
            }
            acted = true;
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
        for a in [&X86_64, &AARCH64] {
            let prog = program(a, Watch::Namespace);
            let (native, nr, compat) = (a.native, a.reboot, a.compat);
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
        let prog = program(&X86_64, Watch::Namespace);
        assert_eq!(
            run(
                &prog,
                call(AUDIT_ARCH_X86_64, 169 | X32_BIT, [MAGIC1, MAGIC2[1], HALT])
            ),
            RET_USER_NOTIF
        );
        let prog = program(&AARCH64, Watch::Namespace);
        assert_eq!(
            run(
                &prog,
                call(AUDIT_ARCH_AARCH64, 142 | X32_BIT, [MAGIC1, MAGIC2[1], HALT])
            ),
            RET_ALLOW
        );
        assert!(
            this_program(Watch::Namespace).is_some()
                || !cfg!(any(target_arch = "x86_64", target_arch = "aarch64"))
        );
    }

    #[test]
    fn the_halt_filter_hands_on_a_halt_and_nothing_else() {
        const CAD_ON: u32 = 0x89ab_cdef;
        const CAD_OFF: u32 = 0;
        const KEXEC: u32 = 0x4558_4543;
        const SW_SUSPEND: u32 = 0xd000_fce2;
        for a in [&X86_64, &AARCH64] {
            let prog = program(a, Watch::Halt);
            for m2 in MAGIC2 {
                assert_eq!(
                    run(&prog, call(a.native, a.reboot, [MAGIC1, m2, HALT])),
                    RET_USER_NOTIF
                );
                assert_eq!(
                    run(&prog, call(a.compat, a.compat_reboot, [MAGIC1, m2, HALT])),
                    RET_USER_NOTIF
                );
                for cmd in [
                    RESTART, RESTART2, POWER_OFF, CAD_ON, CAD_OFF, KEXEC, SW_SUSPEND,
                ] {
                    assert_eq!(
                        run(&prog, call(a.native, a.reboot, [MAGIC1, m2, cmd])),
                        RET_ALLOW
                    );
                    assert_eq!(
                        run(&prog, call(a.compat, a.compat_reboot, [MAGIC1, m2, cmd])),
                        RET_ALLOW
                    );
                }
            }
            // a bad magic, which the kernel refuses with EINVAL
            for (m1, m2) in [(0, MAGIC2[0]), (MAGIC1, 7), (MAGIC2[0], MAGIC1)] {
                assert_eq!(
                    run(&prog, call(a.native, a.reboot, [m1, m2, HALT])),
                    RET_ALLOW
                );
            }
            // every other call with a halt's arguments, kill(2) of pid 1
            // with what busybox's halt sends, and reboot's number on the
            // other arch or an arch of no one's
            for nr in [0, 1, 59, 88, 221, a.kill] {
                assert_eq!(
                    run(&prog, call(a.native, nr, [MAGIC1, MAGIC2[0], HALT])),
                    RET_ALLOW
                );
            }
            assert_eq!(
                run(&prog, call(a.native, a.kill, [1, SIGUSR1, 0])),
                RET_ALLOW
            );
            assert_eq!(
                run(&prog, call(a.compat, a.reboot, [MAGIC1, MAGIC2[0], HALT])),
                RET_ALLOW
            );
            assert_eq!(
                run(&prog, call(0x1234, a.reboot, [MAGIC1, MAGIC2[0], HALT])),
                RET_ALLOW
            );
        }
        // x32's reboot on x86_64, and that number nowhere else
        assert_eq!(
            run(
                &program(&X86_64, Watch::Halt),
                call(AUDIT_ARCH_X86_64, 169 | X32_BIT, [MAGIC1, MAGIC2[2], HALT])
            ),
            RET_USER_NOTIF
        );
        assert_eq!(
            run(
                &program(&AARCH64, Watch::Halt),
                call(AUDIT_ARCH_AARCH64, 142 | X32_BIT, [MAGIC1, MAGIC2[2], HALT])
            ),
            RET_ALLOW
        );
        assert!(
            this_program(Watch::Halt).is_some()
                || !cfg!(any(target_arch = "x86_64", target_arch = "aarch64"))
        );
    }

    #[test]
    fn the_filter_hands_on_busybox_inits_three_signals_to_pid_1() {
        for a in [&X86_64, &AARCH64] {
            let prog = program(a, Watch::Namespace);
            for sig in [SIGUSR1, SIGUSR2, SIGTERM] {
                assert_eq!(
                    run(&prog, call(a.native, a.kill, [1, sig, 0])),
                    RET_USER_NOTIF
                );
                assert_eq!(
                    run(&prog, call(a.compat, a.compat_kill, [1, sig, 0])),
                    RET_USER_NOTIF
                );
                // another pid, a group, everyone
                for pid in [2, 0, u32::MAX, 1 << 16 | 1] {
                    assert_eq!(run(&prog, call(a.native, a.kill, [pid, sig, 0])), RET_ALLOW);
                }
            }
            // any other signal to pid 1, and kill's number on the other arch
            for sig in [0, 1, 2, 9, 17, 19] {
                assert_eq!(run(&prog, call(a.native, a.kill, [1, sig, 0])), RET_ALLOW);
            }
            assert_eq!(
                run(&prog, call(a.compat, a.kill, [1, SIGTERM, 0])),
                RET_ALLOW
            );
        }
        let prog = program(&X86_64, Watch::Namespace);
        assert_eq!(
            run(
                &prog,
                call(AUDIT_ARCH_X86_64, 62 | X32_BIT, [1, SIGUSR2, 0])
            ),
            RET_USER_NOTIF
        );
        assert_eq!(
            asked([MAGIC1.into(), 0, POWER_OFF.into(), 0, 0, 0]),
            ("poweroff", 22)
        );
        assert_eq!(
            asked([MAGIC1.into(), 0, RESTART2.into(), 0, 0, 0]),
            ("reboot", 22)
        );
        assert_eq!(asked([1, 15, 0, 0, 0, 0]), ("reboot", 5));
        assert_eq!(asked([1, 12, 0, 0, 0, 0]), ("poweroff", 5));
        assert_eq!(asked([1, 10, 0, 0, 0, 0]), ("poweroff", 5));
        assert!(has_cap(b"CapEff:\t0000000000000020\n", 5));
        assert!(!has_cap(b"CapEff:\t0000000000400000\n", 5));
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

    /// F in a child of its own: the code it exits with, or None if it
    /// didn't exit by itself within 10s
    #[cfg(target_os = "linux")]
    fn in_a_child(f: impl FnOnce() -> i32) -> Option<i32> {
        use std::time::{Duration, Instant};
        // SAFETY: the child runs F and exits
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            let code = f();
            // SAFETY: the child's end
            unsafe { libc::_exit(code) }
        }
        let t = Instant::now();
        let mut st = 0;
        // SAFETY: waits on our child
        while unsafe { libc::waitpid(pid, &mut st, libc::WNOHANG) } != pid {
            if t.elapsed() > Duration::from_secs(10) {
                // SAFETY: our child
                unsafe {
                    libc::kill(pid, libc::SIGKILL);
                    libc::waitpid(pid, &mut st, 0);
                }
                return None;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        libc::WIFEXITED(st).then(|| libc::WEXITSTATUS(st))
    }

    #[cfg(target_os = "linux")]
    fn seccomp_mode() -> Option<String> {
        let st = std::fs::read_to_string("/proc/self/status").ok()?;
        st.lines()
            .find_map(|l| l.strip_prefix("Seccomp:"))
            .map(|v| v.trim().to_string())
    }

    #[cfg(target_os = "linux")]
    fn holds_a_listener() -> bool {
        std::fs::read_dir("/proc/self/fd").is_ok_and(|d| {
            d.flatten().any(|e| {
                std::fs::read_link(e.path())
                    .is_ok_and(|l| l.to_string_lossy().contains("seccomp notify"))
            })
        })
    }

    /// the watcher's exit code, or None if there's no child left
    #[cfg(target_os = "linux")]
    fn the_watcher_s_exit() -> Option<i32> {
        let mut st = 0;
        // SAFETY: waits on any child of ours
        if unsafe { libc::waitpid(-1, &mut st, 0) } < 0 {
            return None;
        }
        Some(if libc::WIFEXITED(st) {
            libc::WEXITSTATUS(st)
        } else {
            128
        })
    }

    #[cfg(target_os = "linux")]
    fn never_called(_: i32) {
        // SAFETY: the watcher's end
        unsafe { libc::_exit(9) }
    }

    /// a halt-shaped call gets EXDEV from here, anything else EBADMSG
    #[cfg(target_os = "linux")]
    fn answer_one(notif: i32) {
        let mut p = libc::pollfd {
            fd: notif,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: a pollfd, a seccomp_notif and a response we own, on our fd
        unsafe {
            if libc::poll(&mut p, 1, 5000) != 1 {
                libc::_exit(7)
            }
            let mut req: libc::seccomp_notif = std::mem::zeroed();
            if libc::ioctl(notif, libc::SECCOMP_IOCTL_NOTIF_RECV, &mut req) != 0 {
                libc::_exit(8)
            }
            let halt =
                i64::from(req.data.nr) == libc::SYS_reboot && req.data.args[2] as u32 == HALT;
            let mut r = libc::seccomp_notif_resp {
                id: req.id,
                val: 0,
                error: -(if halt { libc::EXDEV } else { libc::EBADMSG }),
                flags: 0,
            };
            libc::ioctl(notif, libc::SECCOMP_IOCTL_NOTIF_SEND, &mut r);
        }
    }

    /// the watcher has the listener and answers a halt, and this process,
    /// which goes on to exec CMD, holds no listener of its own. in a user
    /// namespace of its own the call can't halt the machine if the filter
    /// let it through: it would get EPERM
    #[cfg(target_os = "linux")]
    #[test]
    fn the_watcher_gets_the_listener_and_cmd_none() {
        let prog = linux::filter(this_program(Watch::Halt).unwrap());
        let code = in_a_child(move || {
            // SAFETY: this process's own namespaces and flags
            unsafe {
                if libc::unshare(libc::CLONE_NEWUSER) != 0 {
                    return 2;
                }
                libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
            }
            if !linux::hand_off(&prog, answer_one) {
                return 3;
            }
            if holds_a_listener() {
                return 4;
            }
            if seccomp_mode().as_deref() != Some("2") {
                return 5;
            }
            // SAFETY: a halt the filter hands on, refused here if it doesn't
            let r = unsafe { libc::syscall(libc::SYS_reboot, MAGIC1, MAGIC2[0], HALT, 0) };
            let e = std::io::Error::last_os_error().raw_os_error();
            if r != -1 || e != Some(libc::EXDEV) {
                return 6;
            }
            match the_watcher_s_exit() {
                Some(0) => 0,
                Some(c) => c,
                None => 10,
            }
        });
        assert_eq!(
            code,
            Some(0),
            "2 no userns, 3 not on, 4 a listener here, 5 no filter, 6 the halt wasn't answered, 7 or 8 the watcher got nothing, 10 no watcher"
        );
    }

    /// a filter that won't go on: none on this process, and no watcher
    /// called or left
    #[cfg(target_os = "linux")]
    #[test]
    fn a_filter_that_won_t_go_on_leaves_no_filter_and_no_watcher() {
        let code = in_a_child(|| {
            // SAFETY: this process's own flag
            unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
            // an empty program: EINVAL
            if linux::hand_off(&[], never_called) {
                return 2;
            }
            if seccomp_mode().as_deref() != Some("0") {
                return 3;
            }
            if !matches!(the_watcher_s_exit(), None | Some(0)) {
                return 4;
            }
            if the_watcher_s_exit().is_some() {
                return 5;
            }
            0
        });
        assert_eq!(
            code,
            Some(0),
            "2 said on, 3 a filter, 4 the watcher was called, 5 more than one child"
        );
    }

    /// a fork that fails: no filter, so no halt is left without a watcher.
    /// the fork fails here by RLIMIT_NPROC, which root doesn't keep to, so
    /// the child is nobody first
    #[cfg(target_os = "linux")]
    #[test]
    fn a_fork_that_fails_leaves_no_filter() {
        // SAFETY: geteuid can't fail
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("a_fork_that_fails_leaves_no_filter: needs root to be nobody, skipped");
            return;
        }
        let prog = linux::filter(this_program(Watch::Halt).unwrap());
        let code = in_a_child(move || {
            let none = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: this process's own flag, ids and limit
            unsafe {
                libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
                if libc::setresuid(65534, 65534, 65534) != 0
                    || libc::setrlimit(libc::RLIMIT_NPROC, &none) != 0
                {
                    return 2;
                }
            }
            if linux::hand_off(&prog, never_called) {
                return 3;
            }
            if seccomp_mode().as_deref() != Some("0") {
                return 4;
            }
            if the_watcher_s_exit().is_some() {
                return 5;
            }
            0
        });
        assert_eq!(
            code,
            Some(0),
            "2 couldn't be nobody, 3 said on, 4 a filter, 5 a watcher"
        );
    }

    #[test]
    fn a_signal_goes_by_the_kernel_s_rule() {
        let st = |uid: &str, caps: u64| format!("Name:\tx\nUid:\t{uid}\nCapEff:\t{caps:016x}\n");
        let root = st("0\t0\t0\t0", 0x1ff_ffff_ffff);
        let all_but_kill = 0x1ff_ffff_ffff & !(1 << 5);
        let cases = [
            // root, all caps or none: the uid matches pid 1's
            (st("0\t0\t0\t0", all_but_kill), true, true),
            (st("0\t0\t0\t0", 0), true, true),
            // the burner user, no caps: refused
            (st("1000\t1000\t1000\t1000", 0), true, false),
            // with CAP_KILL in the first user namespace
            (st("1000\t1000\t1000\t1000", 1 << 5), true, true),
            // CAP_KILL from a user namespace of its own counts for nothing
            (st("1000\t1000\t1000\t1000", 1 << 5), false, false),
            // a setuid root program run by the user: euid 0
            (st("1000\t0\t0\t0", 0), true, true),
            // root that set only its effective uid aside: the real one is 0
            (st("0\t1000\t0\t1000", 0), true, true),
            // the saved uid of the caller doesn't count
            (st("1000\t1000\t0\t1000", 0), true, false),
            // root of a user namespace mapped onto uid 0 out here
            (st("0\t0\t0\t0", 0), false, true),
            // nothing readable
            ("CapEff:\t000001ffffffffff\n".to_string(), true, false),
        ];
        for (caller, same, want) in cases {
            assert_eq!(
                may_signal(caller.as_bytes(), root.as_bytes(), same),
                want,
                "{caller:?} {same}"
            );
        }
        // the target's saved uid counts, its effective one doesn't
        let t = st("1000\t1000\t0\t1000", 0);
        assert!(may_signal(
            st("0\t0\t0\t0", 0).as_bytes(),
            t.as_bytes(),
            true
        ));
        let t = st("1000\t0\t1000\t0", 0);
        assert!(!may_signal(
            st("0\t0\t0\t0", 0).as_bytes(),
            t.as_bytes(),
            false
        ));
        assert_eq!(uids(b"Uid:\t1\t2\t3\t4\n"), Some([1, 2, 3, 4]));
        assert_eq!(uids(b"Uid:\t1\t2\t3\n"), None);
    }

    #[test]
    fn what_the_guard_reads() {
        let has_cap_22 = |s: &[u8]| has_cap(s, 22);
        assert_eq!(ending(POWER_OFF), "poweroff");
        assert_eq!(ending(HALT), "poweroff");
        assert_eq!(ending(RESTART), "reboot");
        assert_eq!(ending(RESTART2), "reboot");
        assert!(has_cap_22(b"Name:\tsh\nCapEff:\t000001ffffffffff\n"));
        assert!(has_cap_22(b"CapEff:\t0000000000400000\n"));
        assert!(!has_cap_22(b"CapEff:\t0000000000000000\n"));
        assert!(!has_cap_22(b"CapEff:\t00000000003fffff\n"));
        assert!(!has_cap_22(b"CapEff:\tzz\n"));
        assert!(!has_cap_22(b""));
    }
}
