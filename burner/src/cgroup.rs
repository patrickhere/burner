//! each VM runs in its own cgroup under /sys/fs/cgroup/burner. killing and
//! checking the cgroup is how burner knows a VM is really gone.

use std::fs;
use std::path::PathBuf;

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

pub fn kill(id: &str) {
    for c in both(id) {
        kill_tree(&path(&c));
    }
}

/// every VM at once, for when there's no telling which ones have a network
pub fn kill_all() {
    kill_tree(&PathBuf::from("/sys/fs/cgroup").join(PARENT));
}

/// SIGKILL passes over cgroup.procs when there is no cgroup.kill
const SWEEPS: u32 = 20;

/// cgroup.kill only exists from Linux 5.14. before that, and when it can't be
/// written, SIGKILL whatever cgroup.procs lists until nothing answers
fn kill_tree(dir: &std::path::Path) {
    // not fs::write: that would make the file on a kernel that has none
    let wrote = fs::OpenOptions::new()
        .write(true)
        .open(dir.join("cgroup.kill"))
        .and_then(|mut f| std::io::Write::write_all(&mut f, b"1"));
    match wrote {
        Ok(()) => return,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => crate::sys::syslog(&format!("{}: cgroup.kill: {e}", dir.display())),
    }
    for _ in 0..SWEEPS {
        if sigkill_procs(dir) == 0 {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

/// how many pids in the cgroup and its children were signalled
fn sigkill_procs(dir: &std::path::Path) -> usize {
    let mut n = 0;
    if let Ok(procs) = fs::read_to_string(dir.join("cgroup.procs")) {
        for pid in procs
            .lines()
            .filter_map(|l| l.trim().parse::<libc::pid_t>().ok())
        {
            // SAFETY: plain kill(2); pid > 0 never reaches a group or everyone
            if pid > 0 && unsafe { libc::kill(pid, libc::SIGKILL) } == 0 {
                n += 1;
            }
        }
    }
    for e in fs::read_dir(dir).into_iter().flatten().flatten() {
        if e.file_type().is_ok_and(|t| t.is_dir()) {
            n += sigkill_procs(&e.path());
        }
    }
    n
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

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("burner-cg-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn sleeper() -> Child {
        crate::sys::spawn(Command::new("sleep").arg("60")).unwrap()
    }

    #[test]
    fn kills_the_pids_when_cgroup_kill_is_missing() {
        let d = scratch("procs");
        let sub = d.join("child");
        fs::create_dir(&sub).unwrap();
        let (mut a, mut b) = (sleeper(), sleeper());
        fs::write(d.join("cgroup.procs"), format!("{}\n", a.id())).unwrap();
        fs::write(sub.join("cgroup.procs"), format!("{}\n", b.id())).unwrap();
        kill_tree(&d);
        assert_eq!(a.wait().unwrap().signal(), Some(libc::SIGKILL));
        assert_eq!(b.wait().unwrap().signal(), Some(libc::SIGKILL));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn cgroup_kill_is_enough_when_it_is_there() {
        let d = scratch("kill");
        let mut a = sleeper();
        fs::write(d.join("cgroup.kill"), "").unwrap();
        fs::write(d.join("cgroup.procs"), format!("{}\n", a.id())).unwrap();
        kill_tree(&d);
        assert_eq!(fs::read_to_string(d.join("cgroup.kill")).unwrap(), "1");
        assert!(a.try_wait().unwrap().is_none());
        a.kill().unwrap();
        let _ = a.wait();
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_missing_cgroup_is_not_an_error() {
        kill_tree(&std::env::temp_dir().join("burner-cg-none"));
    }
}
