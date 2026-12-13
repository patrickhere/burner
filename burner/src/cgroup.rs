//! each VM runs in its own cgroup under /sys/fs/cgroup/burner. killing and
//! checking the cgroup is how burner knows a VM is really gone.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const PARENT: &str = "burner";

fn path(id: &str) -> PathBuf {
    PathBuf::from("/sys/fs/cgroup").join(PARENT).join(id)
}

/// how many times the kernel's OOM killer fired inside the VM's cgroup
pub fn oom_kills(id: &str) -> u64 {
    fs::read_to_string(path(id).join("memory.events"))
        .ok()
        .and_then(|e| {
            e.lines()
                .find_map(|l| l.strip_prefix("oom_kill "))
                .and_then(|n| n.trim().parse().ok())
        })
        .unwrap_or(0)
}

/// the inspector VM's cgroup (--report): a run's own, so killing, reaping and
/// freeing the run covers it too, and a slot is never freed under it
pub fn inspector(id: &str) -> String {
    format!("{id}-i")
}

/// the run's cgroup and its inspector's
fn both(id: &str) -> [String; 2] {
    [id.to_string(), inspector(id)]
}

/// true unless the cgroups are gone or confirmed empty: a read that fails for
/// any other reason counts as busy, so its slot stays taken
pub fn populated(id: &str) -> bool {
    both(id).iter().any(|c| one_populated(c))
}

fn one_populated(id: &str) -> bool {
    match fs::read_to_string(path(id).join("cgroup.events")) {
        Ok(e) => e.contains("populated 1"),
        Err(e) => e.kind() != std::io::ErrorKind::NotFound,
    }
}

/// stop everything in the VM's cgroups. an error means something may still be
/// running: the caller logs it and leaves the VM to the reaper
pub fn kill(id: &str) -> std::io::Result<()> {
    let deadline = Instant::now() + BUDGET;
    let mut first = Ok(());
    for c in both(id) {
        if let Err(e) = kill_tree(&path(&c), deadline) {
            first = first.and(Err(e));
        }
    }
    first
}

/// every VM at once, for when there's no telling which ones have a network
pub fn kill_all() -> std::io::Result<()> {
    kill_tree(
        &PathBuf::from(CGROUPFS).join(PARENT),
        Instant::now() + BUDGET,
    )
}

const CGROUPFS: &str = "/sys/fs/cgroup";

/// how long the pid by pid fallback may keep sweeping. callers hold the ledger
/// and network locks while they kill
const BUDGET: Duration = Duration::from_millis(50);
const PAUSE: Duration = Duration::from_millis(5);

fn kill_tree(dir: &Path, deadline: Instant) -> std::io::Result<()> {
    kill_below(dir, Path::new(CGROUPFS), deadline)
}

/// cgroup.kill only exists from Linux 5.14. before that, and when it can't be
/// written, SIGKILL the members listed in cgroup.procs until a pass finds none
/// or the deadline comes. `root` is where the cgroup tree is mounted
fn kill_below(dir: &Path, root: &Path, deadline: Instant) -> std::io::Result<()> {
    // not fs::write: that would make the file on a kernel that has none
    let wrote = fs::OpenOptions::new()
        .write(true)
        .open(dir.join("cgroup.kill"))
        .and_then(|mut f| std::io::Write::write_all(&mut f, b"1"));
    match wrote {
        Ok(()) => return Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => crate::sys::syslog(&format!("{}: cgroup.kill: {e}", dir.display())),
    }
    let top = within(dir, root);
    loop {
        let mut failed = None;
        let n = sigkill_procs(dir, &top, &mut failed);
        if n == 0 {
            return failed.map_or(Ok(()), Err);
        }
        if Instant::now() >= deadline {
            return Err(failed.unwrap_or_else(|| {
                std::io::Error::other(format!("{}: still has members", dir.display()))
            }));
        }
        std::thread::sleep(PAUSE);
    }
}

/// the cgroup's path as /proc/PID/cgroup shows it
fn within(dir: &Path, root: &Path) -> String {
    match dir.strip_prefix(root) {
        Ok(p) if !p.as_os_str().is_empty() => format!("/{}", p.display()),
        _ => "/".to_string(),
    }
}

/// signal the members of the cgroup and of its children, and count them. the
/// first thing that went wrong is left in `failed`: a pass that couldn't read
/// or signal something has not shown the cgroup is empty
fn sigkill_procs(dir: &Path, top: &str, failed: &mut Option<std::io::Error>) -> usize {
    let mut n = 0;
    match fs::read_to_string(dir.join("cgroup.procs")) {
        Ok(procs) => {
            for pid in procs
                .lines()
                .filter_map(|l| l.trim().parse::<libc::pid_t>().ok())
            {
                match kill_member(pid, top) {
                    Ok(true) => n += 1,
                    Ok(false) => {}
                    Err(e) => {
                        failed.get_or_insert(e);
                    }
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            failed.get_or_insert(e);
        }
    }
    match fs::read_dir(dir) {
        Ok(entries) => {
            for e in entries {
                match e {
                    Ok(e) if e.file_type().is_ok_and(|t| t.is_dir()) => {
                        n += sigkill_procs(&e.path(), top, failed);
                    }
                    Ok(_) => {}
                    Err(e) => {
                        failed.get_or_insert(e);
                    }
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            failed.get_or_insert(e);
        }
    }
    n
}

/// whether /proc/PID/cgroup puts the process in `top` or below it
fn is_member(pid: libc::pid_t, top: &str) -> bool {
    let Ok(s) = fs::read_to_string(format!("/proc/{pid}/cgroup")) else {
        return false;
    };
    let Some(at) = s.lines().find_map(|l| l.strip_prefix("0::")) else {
        return false;
    };
    top == "/" || at == top || at.strip_prefix(top).is_some_and(|r| r.starts_with('/'))
}

/// SIGKILL one pid from cgroup.procs, but only while it is still in the cgroup.
/// the list was read a moment ago, and the pid may have exited and been given
/// to an unrelated process since. a pidfd pins the process it was opened for:
/// membership is read after that and the signal goes to the pinned process, so
/// a recycled pid is either seen to be outside the cgroup or already gone (the
/// signal then finds no process). what is left is a member moved out of the
/// cgroup by root between the read and the signal. Ok(true) when signalled
fn kill_member(pid: libc::pid_t, top: &str) -> std::io::Result<bool> {
    if pid <= 0 {
        return Ok(false);
    }
    // SAFETY: pidfd_open and pidfd_send_signal are plain syscalls; the fd is
    // closed on every path
    unsafe {
        let fd = libc::syscall(libc::SYS_pidfd_open, pid, 0) as libc::c_int;
        if fd < 0 {
            let e = std::io::Error::last_os_error();
            return match e.raw_os_error() {
                Some(libc::ESRCH) => Ok(false),
                // before Linux 5.3: the recheck and the kill are two steps
                Some(libc::ENOSYS) => {
                    Ok(is_member(pid, top) && libc::kill(pid, libc::SIGKILL) == 0)
                }
                _ => Err(e),
            };
        }
        let r = if is_member(pid, top) {
            let sent = libc::syscall(
                libc::SYS_pidfd_send_signal,
                fd,
                libc::SIGKILL,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            );
            if sent == 0 {
                Ok(true)
            } else {
                let e = std::io::Error::last_os_error();
                if e.raw_os_error() == Some(libc::ESRCH) {
                    Ok(false)
                } else {
                    Err(e)
                }
            }
        } else {
            Ok(false)
        };
        libc::close(fd);
        r
    }
}

/// true when the cgroups no longer exist
pub fn remove(id: &str) -> bool {
    both(id).iter().all(|c| match fs::remove_dir(path(c)) {
        Ok(()) => true,
        Err(e) => e.kind() == std::io::ErrorKind::NotFound,
    })
}

/// create the VM's cgroup before anything runs, so the jailer can join it
/// between fork and exec. a wrapper that dies at any point after that leaves a
/// populated cgroup the reaper can kill, never an untracked VM
pub fn prepare(id: &str) -> std::io::Result<std::ffi::CString> {
    let root = PathBuf::from("/sys/fs/cgroup");
    let parent = root.join(PARENT);
    fs::create_dir_all(&parent)?;
    for dir in [&root, &parent] {
        // already enabled is fine; a missing controller shows up as a jailer error later
        let _ = fs::write(dir.join("cgroup.subtree_control"), "+cpu +memory +pids");
    }
    fs::create_dir_all(path(id))?;
    let procs = path(id).join("cgroup.procs");
    std::ffi::CString::new(procs.into_os_string().into_encoded_bytes())
        .map_err(|_| std::io::Error::other("bad cgroup path"))
}

/// in a forked child: move this process into the cgroup. only open and write,
/// which are async-signal-safe
/// runs between fork and exec. the jailer dies with burner until it drops to the
/// VM's uid (that clears PDEATHSIG), after that the reaper stops firecracker. it
/// refuses to go on if burner already died, so a jailer can never start outside
/// the cgroup with nobody left to account for it
pub fn join_from_child(procs: &std::ffi::CStr, parent: libc::pid_t) -> std::io::Result<()> {
    // SAFETY: valid NUL-terminated path; prctl, getppid, open, write and close
    // are plain syscalls, fine between fork and exec
    unsafe {
        if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if libc::getppid() != parent {
            return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
        }
        let fd = libc::open(procs.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let ok = libc::write(fd, b"0".as_ptr().cast(), 1) == 1;
        libc::close(fd);
        if !ok {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;
    use std::process::{Child, Command};

    /// a private fake cgroup tree, with the directory this process's own cgroup
    /// maps to made inside it: the sleepers started here are real members of it
    fn tree(name: &str) -> (PathBuf, PathBuf) {
        let root = crate::sys::test_dir(&format!("cg-{name}"));
        let own = fs::read_to_string("/proc/self/cgroup").unwrap();
        let own = own.lines().find_map(|l| l.strip_prefix("0::")).unwrap();
        let cg = root.join(own.trim_matches('/'));
        fs::create_dir_all(&cg).unwrap();
        (root, cg)
    }

    fn soon() -> Instant {
        Instant::now() + Duration::from_secs(2)
    }

    fn sleeper() -> Child {
        crate::sys::spawn(Command::new("sleep").arg("60")).unwrap()
    }

    #[test]
    fn kills_the_pids_when_cgroup_kill_is_missing() {
        let (root, d) = tree("procs");
        let sub = d.join("child");
        fs::create_dir(&sub).unwrap();
        let (a, b) = (sleeper(), sleeper());
        fs::write(d.join("cgroup.procs"), format!("{}\n", a.id())).unwrap();
        fs::write(sub.join("cgroup.procs"), format!("{}\n", b.id())).unwrap();
        // a real cgroup stops listing a process once it has exited, a fake
        // one needs it reaped to look the same
        let reap = |mut c: Child| std::thread::spawn(move || c.wait().unwrap().signal());
        let (ra, rb) = (reap(a), reap(b));
        kill_below(&d, &root, soon()).unwrap();
        assert_eq!(ra.join().unwrap(), Some(libc::SIGKILL));
        assert_eq!(rb.join().unwrap(), Some(libc::SIGKILL));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn cgroup_kill_is_enough_when_it_is_there() {
        let (root, d) = tree("kill");
        let mut a = sleeper();
        fs::write(d.join("cgroup.kill"), "").unwrap();
        fs::write(d.join("cgroup.procs"), format!("{}\n", a.id())).unwrap();
        kill_below(&d, &root, soon()).unwrap();
        assert_eq!(fs::read_to_string(d.join("cgroup.kill")).unwrap(), "1");
        assert!(a.try_wait().unwrap().is_none());
        a.kill().unwrap();
        let _ = a.wait();
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_missing_cgroup_is_not_an_error() {
        let (root, _) = tree("none");
        assert!(kill_below(&root.join("gone"), &root, soon()).is_ok());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_pid_that_is_not_in_the_cgroup_is_left_alone() {
        let (root, _) = tree("identity");
        let d = root.join("elsewhere");
        fs::create_dir(&d).unwrap();
        let mut a = sleeper();
        fs::write(d.join("cgroup.procs"), format!("{}\n", a.id())).unwrap();
        kill_below(&d, &root, soon()).unwrap();
        assert!(a.try_wait().unwrap().is_none(), "a stranger was killed");
        a.kill().unwrap();
        let _ = a.wait();
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_pid_that_is_gone_is_not_a_failure() {
        let (root, d) = tree("gone");
        let mut a = sleeper();
        let pid = a.id();
        a.kill().unwrap();
        a.wait().unwrap();
        fs::write(d.join("cgroup.procs"), format!("{pid}\n")).unwrap();
        assert!(kill_below(&d, &root, soon()).is_ok());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_member_list_that_cannot_be_read_is_a_failure() {
        let (root, d) = tree("unreadable");
        // a directory where the file should be: reading it fails with EISDIR
        fs::create_dir(d.join("cgroup.procs")).unwrap();
        assert!(kill_below(&d, &root, soon()).is_err());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn members_that_are_still_there_at_the_deadline_are_a_failure() {
        let (root, d) = tree("survivor");
        let mut a = sleeper();
        fs::write(d.join("cgroup.procs"), format!("{}\n", a.id())).unwrap();
        let t = Instant::now();
        // the list never empties: the fake cgroup keeps naming it
        assert!(kill_below(&d, &root, Instant::now()).is_err());
        assert!(t.elapsed() < Duration::from_secs(1));
        assert_eq!(a.wait().unwrap().signal(), Some(libc::SIGKILL));
        let _ = fs::remove_dir_all(&root);
    }
}
