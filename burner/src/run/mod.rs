//! `burner run`: boot a VM, run one command in it, hand back the output and
//! exit code, delete the VM. the VM's console, disks and result are hostile;
//! the caller is trusted but may be sloppy (stdin that never closes, a reader
//! that stops reading).

// lock order, all flocks under paths.state: reap.lock (held for a whole reaper
// pass), then net.lock, then ledger.lock. disk.lock and parse.lock are only
// taken with no other lock held

use std::fmt;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use crate::json::Kind;
use crate::sys;

mod admin;
// crate-visible for the fuzz targets: the splitter, markers and halt line
pub(crate) mod console;
mod inspect;
mod launch;
mod log;
mod netwire;
mod plan;
pub mod record;
pub(crate) mod records;
pub(crate) mod report;

#[cfg(target_os = "linux")]
pub use admin::reaper_age;
pub use admin::{KillArgs, kill, ls, reap};
pub(crate) use console::Escape;
#[cfg(target_os = "linux")]
pub use launch::VMM_OVERHEAD_MIB;
#[cfg(target_os = "macos")]
pub use launch::mkfs_bin;
pub use launch::{
    GUEST_PROTO, GUEST_PROTO_MIN, GUEST_PROTOS, VMM, check_fds, config_failed, finished, json_line,
    json_target, main, refuse,
};
pub use log::{LogArgs, log};
#[cfg(target_os = "linux")]
pub(crate) use plan::image_fix;

/// the line the network log's reader writes first
pub fn netlog_ready() -> &'static str {
    netwire::READY
}
pub use plan::REMOTE_PROTO;
pub use plan::{RunArgs, ShellArgs, images, images_result, shell_main, shell_run_args, valid_name};
pub(crate) use plan::{image_proto, proto_gone};

pub use crate::exit::{EXIT_INTERRUPTED, EXIT_SANDBOX, EXIT_TIMEOUT, EXIT_USAGE};

/// an error with the exit code it should end the run with, and its kind
#[derive(Debug)]
struct Exit(u8, Kind, String);

impl fmt::Display for Exit {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(&self.2)
    }
}

impl std::error::Error for Exit {}

fn exit(code: u8, kind: Kind, msg: impl Into<String>) -> anyhow::Error {
    Exit(code, kind, msg.into()).into()
}

fn usage(msg: impl Into<String>) -> anyhow::Error {
    exit(EXIT_USAGE, Kind::Usage, msg)
}

/// SIGINT, SIGTERM, SIGHUP, SIGQUIT and SIGTSTP so far. a count, not a flag: a wait that starts
/// late can still tell a signal that came after it from one before
static SIGNALS: AtomicUsize = AtomicUsize::new(0);

pub(crate) fn interrupted() {
    static ONCE: OnceLock<()> = OnceLock::new();
    ONCE.get_or_init(|| {
        for sig in [
            signal_hook::consts::SIGINT,
            signal_hook::consts::SIGTERM,
            signal_hook::consts::SIGHUP,
            // ctrl-\ and ctrl-z would otherwise leave the VM without its wrapper
            signal_hook::consts::SIGQUIT,
            signal_hook::consts::SIGTSTP,
        ] {
            // SAFETY: the handler only does an atomic add, which is async-signal-safe
            let _ = unsafe {
                signal_hook::low_level::register(sig, || {
                    SIGNALS.fetch_add(1, Ordering::Relaxed);
                })
            };
        }
    });
}

fn signals() -> usize {
    SIGNALS.load(Ordering::Relaxed)
}

/// burner -H on the far end: when sshd loses the client it closes the
/// session's pipes but sends the command no signal (a shell has a pty, whose
/// hangup does). so a stdout or stderr that hung up counts as a SIGHUP, and
/// the run stops as it would on ctrl-c
pub(crate) fn watch_peer() {
    static ONCE: OnceLock<()> = OnceLock::new();
    ONCE.get_or_init(|| {
        std::thread::spawn(|| {
            loop {
                if sys::hung_up(&[1, 2]) {
                    SIGNALS.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                std::thread::sleep(Duration::from_millis(500));
            }
        });
    });
}

/// the signals above count from here on instead of ending or stopping burner
pub fn catch_signals() {
    interrupted()
}

pub fn is_interrupted() -> bool {
    signals() > 0
}

/// a point in boot time (CLOCK_BOOTTIME, keeps counting through suspend). the
/// same value goes in the ledger, so burner and the reaper agree on when a VM ends
#[derive(Clone, Copy)]
struct Deadline(f64);

impl Deadline {
    fn in_secs(secs: u32) -> Deadline {
        Deadline(sys::boottime() + f64::from(secs))
    }
    fn passed(self) -> bool {
        sys::boottime() >= self.0
    }
    fn left(self) -> Duration {
        Duration::from_secs_f64((self.0 - sys::boottime()).max(0.0))
    }
}

#[derive(Clone, Copy)]
enum Outcome {
    /// the caller typed ~. in burner shell
    Detached,
    Done,
    Failed,
    Timeout,
    Cancelled,
    Interrupted,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// raises the signals in a process of its own: a handler that isn't
    /// installed would end the test binary (ctrl-\ dumps core, ctrl-z stops
    /// it), and the counts would stay behind for the tests that follow
    #[test]
    fn quit_and_stop_end_the_run_like_ctrl_c() {
        const CHILD: &str = "BURNER_SIGNAL_TEST_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let me = std::env::current_exe().unwrap();
            let out = crate::sys::output(
                std::process::Command::new(me)
                    .args([
                        "--exact",
                        "run::tests::quit_and_stop_end_the_run_like_ctrl_c",
                    ])
                    .env(CHILD, "1"),
            )
            .unwrap();
            assert!(
                out.status.success(),
                "{:?}: {}{}",
                out.status,
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            return;
        }
        interrupted();
        for sig in [libc::SIGINT, libc::SIGQUIT, libc::SIGTSTP] {
            let before = signals();
            // SAFETY: raising a signal that has a handler now
            unsafe { libc::raise(sig) };
            assert!(signals() > before, "signal {sig} was not counted");
        }
    }
}
