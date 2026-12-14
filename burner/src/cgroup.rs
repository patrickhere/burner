//! each VM runs in its own cgroup under /sys/fs/cgroup/burner. killing and
//! checking the cgroup is how burner knows a VM is really gone.

use std::fs;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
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

pub use crate::killerr::KillError;

/// stop everything in the VM's cgroups. Ok means every member was signalled
/// and a pass then found none left (cgroup.kill: the kernel took the write).
/// Err means something may still be running, see KillError. a pid that
/// vanished on its own is not an error
pub fn kill(id: &str) -> Result<(), KillError> {
    kill_by(id, Instant::now() + BUDGET)
}

/// kill, against a deadline the caller shares with other kills, so that a
/// loop over several VMs holds its locks for one budget in all
pub fn kill_by(id: &str, deadline: Instant) -> Result<(), KillError> {
    let mut first = Ok(());
    for c in both(id) {
        if let Err(e) = kill_tree(&path(&c), deadline) {
            first = first.and(Err(e));
        }
    }
    first
}

/// every VM at once, for when there's no telling which ones have a network
pub fn kill_all() -> Result<(), KillError> {
    kill_tree(
        &PathBuf::from(CGROUPFS).join(PARENT),
        Instant::now() + BUDGET,
    )
}

const CGROUPFS: &str = "/sys/fs/cgroup";

/// how long the pid by pid fallback may keep going, in all, for one call or
/// for every VM of a caller that passes one deadline to kill_by. callers hold
/// the ledger and network locks while they kill. the deadline is checked
/// before each pid and each directory, so one read or one signal that is slow
/// can still run past it; nothing can be done about a syscall that blocks
pub const BUDGET: Duration = Duration::from_millis(50);
const PAUSE: Duration = Duration::from_millis(5);

fn kill_tree(dir: &Path, deadline: Instant) -> Result<(), KillError> {
    kill_below(dir, Path::new(CGROUPFS), deadline)
}

/// how pids are looked at and signalled, so tests can stand in for the kernel
struct Env<'a> {
    /// pidfd_open
    open: &'a dyn Fn(libc::pid_t) -> std::io::Result<OwnedFd>,
    /// where /proc/PID/cgroup is read
    proc: &'a Path,
}

fn kill_below(dir: &Path, root: &Path, deadline: Instant) -> Result<(), KillError> {
    kill_below_with(
        dir,
        root,
        deadline,
        &Env {
            open: &pidfd_open,
            proc: Path::new("/proc"),
        },
    )
}

/// cgroup.kill only exists from Linux 5.14. before that, and when it can't be
/// written, SIGKILL the members listed in cgroup.procs until a pass finds none
/// or the deadline comes. `root` is where the cgroup tree is mounted
fn kill_below_with(dir: &Path, root: &Path, deadline: Instant, env: &Env) -> Result<(), KillError> {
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
        let mut sweep = Sweep {
            top: &top,
            deadline,
            env,
            signalled: 0,
            failed: None,
        };
        sweep.walk(dir);
        let (n, failed) = (sweep.signalled, sweep.failed);
        // nothing a second pass does would change that
        let failed = match failed {
            Some(e @ KillError::Unsupported(_)) => return Err(e),
            f => f,
        };
        if n == 0 {
            return failed.map_or(Ok(()), Err);
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(failed.unwrap_or_else(|| {
                KillError::TimedOut(format!("{}: still has members", dir.display()))
            }));
        }
        std::thread::sleep(PAUSE.min(left));
    }
}

/// the cgroup's path as /proc/PID/cgroup shows it
fn within(dir: &Path, root: &Path) -> String {
    match dir.strip_prefix(root) {
        Ok(p) if !p.as_os_str().is_empty() => format!("/{}", p.display()),
        _ => "/".to_string(),
    }
}

/// one pass over a cgroup and its children. the first thing that went wrong
/// is left in `failed`: a pass that couldn't read or signal something, or ran
/// out of time, has not shown the cgroup is empty
struct Sweep<'a> {
    top: &'a str,
    deadline: Instant,
    env: &'a Env<'a>,
    /// members signalled this pass
    signalled: usize,
    failed: Option<KillError>,
}

impl Sweep<'_> {
    fn fail(&mut self, e: impl Into<KillError>) {
        self.failed.get_or_insert(e.into());
    }

    /// true, and a failure noted, once the deadline is past, asked before
    /// each signal and each descent. an empty or missing cgroup never asks.
    /// a member not signalled by then is the reaper's
    fn out_of_time(&mut self, dir: &Path) -> bool {
        if Instant::now() < self.deadline {
            return false;
        }
        self.fail(KillError::TimedOut(format!(
            "{}: out of time before every member was signalled",
            dir.display()
        )));
        true
    }

    fn walk(&mut self, dir: &Path) {
        match fs::read_to_string(dir.join("cgroup.procs")) {
            Ok(procs) => {
                for pid in procs
                    .lines()
                    .filter_map(|l| l.trim().parse::<libc::pid_t>().ok())
                {
                    if self.out_of_time(dir) {
                        return;
                    }
                    match kill_member(pid, self.top, self.env) {
                        Ok(true) => self.signalled += 1,
                        Ok(false) => {}
                        Err(e) => self.fail(e),
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => self.fail(e),
        }
        let entries = match fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            Err(e) => return self.fail(e),
        };
        for e in entries {
            match e.and_then(|e| e.file_type().map(|t| (e, t))) {
                Ok((e, t)) if t.is_dir() => {
                    if self.out_of_time(dir) {
                        return;
                    }
                    self.walk(&e.path());
                }
                Ok(_) => {}
                // a child that went between the listing and the stat is gone
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => self.fail(e),
            }
        }
    }
}

/// whether /proc/PID/cgroup puts the process in `top` or below it. a process
/// that is gone is no member; a file that can't be read or has no v2 line is
/// an error, not "not a member"
fn is_member(proc: &Path, pid: libc::pid_t, top: &str) -> std::io::Result<bool> {
    match fs::read_to_string(proc.join(pid.to_string()).join("cgroup")) {
        Ok(s) => member_of(&s, top),
        Err(e)
            if e.kind() == std::io::ErrorKind::NotFound
                || e.raw_os_error() == Some(libc::ESRCH) =>
        {
            Ok(false)
        }
        Err(e) => Err(e),
    }
}

/// the contents of a /proc/PID/cgroup against `top`
fn member_of(cgroup_file: &str, top: &str) -> std::io::Result<bool> {
    let Some(at) = cgroup_file.lines().find_map(|l| l.strip_prefix("0::")) else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "no cgroup v2 line in /proc/PID/cgroup",
        ));
    };
    Ok(top == "/" || at == top || at.strip_prefix(top).is_some_and(|r| r.starts_with('/')))
}

fn pidfd_open(pid: libc::pid_t) -> std::io::Result<OwnedFd> {
    // SAFETY: a plain syscall; on success the fd is new and ours
    unsafe {
        let fd = libc::syscall(libc::SYS_pidfd_open, pid, 0) as libc::c_int;
        if fd < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(OwnedFd::from_raw_fd(fd))
        }
    }
}

/// SIGKILL one pid from cgroup.procs, but only while it is still in the cgroup.
/// the list was read a moment ago, and the pid may have exited and been given
/// to an unrelated process since. a pidfd pins the process it was opened for:
/// membership is read after that and the signal goes to the pinned process, so
/// a recycled pid is either seen to be outside the cgroup or already gone (the
/// signal then finds no process). what is left is a member moved out of the
/// cgroup by root between the read and the signal. Ok(true) when signalled,
/// Ok(false) when the process was gone or is not a member. without pidfd
/// (before Linux 5.3) there is no safe way to do this, so it is refused:
/// Unsupported, never a kill by number
fn kill_member(pid: libc::pid_t, top: &str, env: &Env) -> Result<bool, KillError> {
    if pid <= 0 {
        return Ok(false);
    }
    let fd = match (env.open)(pid) {
        Ok(fd) => fd,
        Err(e) => {
            return match e.raw_os_error() {
                Some(libc::ESRCH) => Ok(false),
                Some(libc::ENOSYS) => Err(unsupported()),
                _ => Err(e.into()),
            };
        }
    };
    if !is_member(env.proc, pid, top)? {
        return Ok(false);
    }
    // SAFETY: a plain syscall on an fd we own
    let sent = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            fd.as_raw_fd(),
            libc::SIGKILL,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    };
    if sent == 0 {
        return Ok(true);
    }
    let e = std::io::Error::last_os_error();
    match e.raw_os_error() {
        Some(libc::ESRCH) => Ok(false),
        Some(libc::ENOSYS) => Err(unsupported()),
        _ => Err(e.into()),
    }
}

fn unsupported() -> KillError {
    KillError::Unsupported(
        "this kernel has neither cgroup.kill (Linux 5.14) nor pidfd (5.3), and burner will not signal a bare pid number as root"
            .to_string(),
    )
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
        let e = kill_below(&d, &root, Instant::now() + Duration::from_millis(100));
        assert!(matches!(e, Err(KillError::TimedOut(_))), "{e:?}");
        assert!(t.elapsed() < Duration::from_secs(1));
        assert_eq!(a.wait().unwrap().signal(), Some(libc::SIGKILL));
        let _ = fs::remove_dir_all(&root);
    }
    #[test]
    fn a_deadline_that_has_passed_signals_nobody() {
        let (root, d) = tree("expired");
        let sub = d.join("child");
        fs::create_dir(&sub).unwrap();
        let (mut a, mut b) = (sleeper(), sleeper());
        fs::write(d.join("cgroup.procs"), format!("{}\n", a.id())).unwrap();
        fs::write(sub.join("cgroup.procs"), format!("{}\n", b.id())).unwrap();
        // the sweep checks the deadline as it goes, not after a whole pass
        let e = kill_below(&d, &root, Instant::now());
        assert!(matches!(e, Err(KillError::TimedOut(_))), "{e:?}");
        assert!(
            a.try_wait().unwrap().is_none(),
            "signalled past the deadline"
        );
        assert!(
            b.try_wait().unwrap().is_none(),
            "signalled past the deadline"
        );
        for c in [&mut a, &mut b] {
            c.kill().unwrap();
            let _ = c.wait();
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn an_empty_or_missing_cgroup_is_fine_at_any_deadline() {
        let (root, d) = tree("empty");
        assert!(kill_below(&d, &root, Instant::now()).is_ok());
        assert!(kill_below(&root.join("gone"), &root, Instant::now()).is_ok());
        let _ = fs::remove_dir_all(&root);
    }

    fn devnull(_: libc::pid_t) -> std::io::Result<OwnedFd> {
        Ok(fs::File::open("/dev/null")?.into())
    }

    fn enosys(_: libc::pid_t) -> std::io::Result<OwnedFd> {
        Err(std::io::Error::from_raw_os_error(libc::ENOSYS))
    }

    fn esrch(_: libc::pid_t) -> std::io::Result<OwnedFd> {
        Err(std::io::Error::from_raw_os_error(libc::ESRCH))
    }

    /// a cgroup naming one live sleeper, and a fake /proc that says where the
    /// sleeper is. returns (root, cgroup dir, proc dir, sleeper)
    fn listed(name: &str, member: bool) -> (PathBuf, PathBuf, PathBuf, Child) {
        let (root, d) = tree(name);
        // a cgroup below this process's own, which is the root's in a bare VM
        let d = d.join("vm");
        fs::create_dir_all(&d).unwrap();
        let a = sleeper();
        fs::write(d.join("cgroup.procs"), format!("{}\n", a.id())).unwrap();
        let proc = root.join("fakeproc");
        fs::create_dir_all(proc.join(a.id().to_string())).unwrap();
        let at = if member {
            within(&d, &root)
        } else {
            "/elsewhere".to_string()
        };
        fs::write(
            proc.join(a.id().to_string()).join("cgroup"),
            format!("0::{at}\n"),
        )
        .unwrap();
        (root, d, proc, a)
    }

    fn done(root: PathBuf, mut a: Child) {
        a.kill().unwrap();
        let _ = a.wait();
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn without_pidfd_nothing_is_signalled_by_number() {
        let (root, d, proc, mut a) = listed("nopidfd", true);
        let env = Env {
            open: &enosys,
            proc: &proc,
        };
        let e = kill_below_with(&d, &root, soon(), &env);
        assert!(matches!(e, Err(KillError::Unsupported(_))), "{e:?}");
        assert!(a.try_wait().unwrap().is_none(), "killed by pid number");
        done(root, a);
    }

    #[test]
    fn a_membership_file_that_cannot_be_read_is_an_error_not_a_stranger() {
        let (root, d, proc, a) = listed("cgread", true);
        let file = proc.join(a.id().to_string()).join("cgroup");
        fs::remove_file(&file).unwrap();
        fs::create_dir(&file).unwrap();
        let env = Env {
            open: &devnull,
            proc: &proc,
        };
        let e = kill_below_with(&d, &root, soon(), &env);
        assert!(matches!(e, Err(KillError::Io(_))), "{e:?}");
        done(root, a);
    }

    #[test]
    fn a_membership_file_without_a_v2_line_is_an_error() {
        let (root, d, proc, a) = listed("cgv1", true);
        fs::write(proc.join(a.id().to_string()).join("cgroup"), "1:name=x:/\n").unwrap();
        let env = Env {
            open: &devnull,
            proc: &proc,
        };
        let e = kill_below_with(&d, &root, soon(), &env);
        assert!(matches!(e, Err(KillError::Io(_))), "{e:?}");
        done(root, a);
    }

    #[test]
    fn a_failed_signal_is_an_error_not_a_miss() {
        let (root, d, proc, a) = listed("sigfail", true);
        // /dev/null is no pidfd: the kernel refuses the signal with EBADF
        let env = Env {
            open: &devnull,
            proc: &proc,
        };
        let e = kill_below_with(&d, &root, soon(), &env);
        assert!(matches!(e, Err(KillError::Io(_))), "{e:?}");
        done(root, a);
    }

    #[test]
    fn a_process_that_vanished_is_a_success_at_every_step() {
        let (root, d, proc, a) = listed("vanish", true);
        // pidfd_open finds no such process
        let env = Env {
            open: &esrch,
            proc: &proc,
        };
        assert!(kill_below_with(&d, &root, soon(), &env).is_ok());
        // gone between the pidfd and reading its cgroup
        fs::remove_dir_all(proc.join(a.id().to_string())).unwrap();
        let env = Env {
            open: &devnull,
            proc: &proc,
        };
        assert!(kill_below_with(&d, &root, soon(), &env).is_ok());
        done(root, a);
    }

    #[test]
    fn a_pid_outside_the_cgroup_is_left_alone_with_the_pidfd_checked_too() {
        let (root, d, proc, mut a) = listed("outside", false);
        let env = Env {
            open: &devnull,
            proc: &proc,
        };
        assert!(kill_below_with(&d, &root, soon(), &env).is_ok());
        assert!(a.try_wait().unwrap().is_none());
        done(root, a);
    }

    #[test]
    fn membership_is_the_cgroup_or_below_it() {
        assert!(member_of("0::/a/b\n", "/a/b").unwrap());
        assert!(member_of("0::/a/b/c\n", "/a/b").unwrap());
        assert!(!member_of("0::/a/bc\n", "/a/b").unwrap());
        assert!(!member_of("0::/a\n", "/a/b").unwrap());
        assert!(member_of("0::/x\n", "/").unwrap());
        assert!(member_of("12:cpu:/x\n0::/a/b\n", "/a/b").unwrap());
        assert!(member_of("", "/a").is_err());
        assert!(member_of("1:name=systemd:/a\n", "/a").is_err());
    }

    #[test]
    fn the_errors_say_what_happened() {
        let e = KillError::from(std::io::Error::from_raw_os_error(libc::EACCES));
        assert!(e.to_string().to_lowercase().contains("denied"), "{e}");
        assert!(unsupported().to_string().contains("5.14"));
        assert!(unsupported().to_string().contains("5.3"));
    }
}
