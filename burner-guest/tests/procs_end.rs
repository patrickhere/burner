//! the exec listener with both marks, as guest init runs it in unit mode:
//! procs-end before the job, the start mark from the job's shell, and the
//! end asked for once that shell is gone. the job's exec counts, the
//! helpers' and what runs after the end don't. linux, root and the first
//! pid namespace only, as the proc connector wants
#![cfg(target_os = "linux")]

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_burner-guest");

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn wait_for(path: &std::path::Path) {
    let until = Instant::now() + Duration::from_secs(5);
    while !path.exists() {
        assert!(Instant::now() < until, "{} never came", path.display());
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn the_count_runs_from_the_start_mark_to_the_end_mark() {
    // SAFETY: getuid can't fail
    if unsafe { libc::getuid() } != 0 {
        eprintln!("not root: skipped");
        return;
    }
    // the connector only takes listeners in the first pid and user
    // namespaces (the kernel's fixed inode numbers for them), and a burner
    // run's job has a pid namespace of its own except on debian-systemd.
    // NSpid can't tell: a job with its own /proc sees only its own level
    let ns = |n: &str| std::fs::read_link(format!("/proc/self/ns/{n}")).unwrap();
    if ns("pid") != std::path::Path::new("pid:[4026531836]")
        || ns("user") != std::path::Path::new("user:[4026531837]")
    {
        eprintln!("not in the first pid and user namespaces: skipped");
        return;
    }
    let dir = std::env::temp_dir().join(format!("burner-procs-end-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (out, mark, end) = (
        dir.join("procs"),
        dir.join("mark.sock"),
        dir.join("end.sock"),
    );
    let mut listener = Command::new(BIN)
        .arg("procs")
        .arg("--mark")
        .arg(&mark)
        .arg("--end")
        .arg(&end)
        .arg(&out)
        .spawn()
        .unwrap();
    wait_for(&dir.join("procs.ready"));
    let mut helper = Command::new(BIN)
        .arg("procs-end")
        .arg(&end)
        .stdin(Stdio::null())
        .spawn()
        .unwrap();
    // the job's shell: the start mark, then the job
    let job = Command::new("sh")
        .args([
            "-c",
            r#""$0" procs-mark "$1" && /bin/echo in-the-window > /dev/null"#,
            BIN,
        ])
        .arg(&mark)
        .status()
        .unwrap();
    assert!(job.success());
    // SAFETY: a signal to the helper we started
    unsafe { libc::kill(helper.id() as i32, libc::SIGUSR1) };
    let asked = helper.wait().unwrap();
    // guest init's cleanup, after the end
    Command::new("/bin/echo")
        .arg("after-the-end")
        .stdout(Stdio::null())
        .status()
        .unwrap();
    std::thread::sleep(Duration::from_millis(200));
    // SAFETY: a signal to the listener we started
    unsafe { libc::kill(listener.id() as i32, libc::SIGTERM) };
    listener.wait().unwrap();
    let lines = std::fs::read_to_string(&out).unwrap();
    let end_line = std::fs::read_to_string(dir.join("procs.end")).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(asked.success(), "procs-end: {asked:?}, {end_line}");
    assert!(lines.contains(&hex(b"in-the-window")), "{lines}");
    assert!(!lines.contains(&hex(b"after-the-end")), "{lines}");
    assert!(!lines.contains(&hex(b"procs-end")), "{lines}");
    assert!(!lines.contains(&hex(b"procs-mark")), "{lines}");
    assert!(end_line.contains(" lost=0 "), "{end_line}");
}
