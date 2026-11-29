//! `default-signals -- CMD...`: CMD with every signal at its default and
//! none blocked. guest init starts the job through it. a shell can't do
//! this itself: one that starts with a signal ignored can't trap it or set
//! it back. in unit mode guest init runs under systemd, which ignores
//! SIGPIPE for its services (IgnoreSIGPIPE), and runs the job from a
//! background subshell, which a shell without job control starts with
//! SIGINT and SIGQUIT ignored. so the job's pipes and its own signals work
//! as on the other images

use std::ffi::OsString;
use std::os::unix::process::CommandExt;
use std::process::{Command, ExitCode};

/// every signal back to its default and the mask cleared. SIGKILL, SIGSTOP
/// and the numbers libc keeps for itself refuse, and stay as they are
pub fn reset() {
    for sig in 1..=64 {
        if sig == libc::SIGKILL || sig == libc::SIGSTOP {
            continue;
        }
        // SAFETY: SIG_DFL needs no handler, and a number the kernel or
        // libc refuses only gives SIG_ERR back
        unsafe { libc::signal(sig, libc::SIG_DFL) };
    }
    // SAFETY: an empty set from sigemptyset, and no old mask asked for
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigprocmask(libc::SIG_SETMASK, &set, std::ptr::null_mut());
    }
}

pub fn main(args: &[OsString]) -> ExitCode {
    let [dash, cmd, rest @ ..] = args else {
        eprintln!("usage: burner-guest default-signals -- CMD...");
        return ExitCode::from(2);
    };
    if dash != "--" {
        eprintln!("usage: burner-guest default-signals -- CMD...");
        return ExitCode::from(2);
    }
    reset();
    let e = Command::new(cmd).args(rest).exec();
    eprintln!("burner-guest: {}: {e}", cmd.to_string_lossy());
    ExitCode::from(127)
}
