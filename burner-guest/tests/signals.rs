//! default-signals as guest init starts the job: from a shell that
//! ignores SIGINT, SIGQUIT and SIGPIPE, as unit mode's does, the job gets
//! all three back at their defaults

use std::os::unix::process::ExitStatusExt;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

/// `job` under sh -c, from a shell with the three ignored, through
/// default-signals when `reset`
fn start(job: &str, reset: bool) -> Command {
    let start = if reset {
        r#"exec "$0" default-signals -- sh -c "$1""#
    } else {
        r#"exec sh -c "$1""#
    };
    let mut c = Command::new("sh");
    c.args(["-c", &format!(r#"trap "" INT QUIT PIPE; {start}"#)])
        .arg(env!("CARGO_BIN_EXE_burner-guest"))
        .arg(job);
    c
}

fn run(job: &str, reset: bool) -> Output {
    start(job, reset).output().unwrap()
}

#[test]
fn the_job_starts_with_default_signals() {
    for sig in [libc::SIGINT, libc::SIGQUIT] {
        for reset in [false, true] {
            // exec all the way down, so the child is sleep itself. a shell
            // won't do: bash ignores SIGQUIT on its own
            let mut c = start("exec sleep 3", reset)
                .stdout(Stdio::null())
                .spawn()
                .unwrap();
            std::thread::sleep(Duration::from_millis(300));
            // SAFETY: a pid of our own child, not yet waited for
            unsafe { libc::kill(c.id() as i32, sig) };
            let t = Instant::now();
            let st = c.wait().unwrap();
            if reset {
                assert_eq!(st.signal(), Some(sig), "signal {sig}: {st:?}");
            } else {
                // still ignored, so it slept on
                assert!(st.success() && t.elapsed() > Duration::from_secs(2));
            }
        }
    }
    // a pipe whose reader is gone ends the writer quietly
    let o = run("yes | head -n 1", false);
    assert!(!o.stderr.is_empty(), "SIGPIPE not ignored to start with");
    let o = run("yes | head -n 1", true);
    assert_eq!((&o.stdout[..], &o.stderr[..]), (&b"y\n"[..], &b""[..]));
    if cfg!(target_os = "linux") {
        // exec, so grep reads its own status: busybox sh -c ignores
        // SIGQUIT in a child it forks
        let o = run("exec grep -E '^Sig(Ign|Blk):' /proc/self/status", true);
        let s = String::from_utf8_lossy(&o.stdout);
        assert_eq!(s, "SigBlk:\t0000000000000000\nSigIgn:\t0000000000000000\n");
    }
}

#[test]
fn a_command_that_isnt_there_is_127() {
    let o = Command::new(env!("CARGO_BIN_EXE_burner-guest"))
        .args(["default-signals", "--", "/nonexistent/x"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(127));
    let o = Command::new(env!("CARGO_BIN_EXE_burner-guest"))
        .args(["default-signals", "sh"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2));
}
