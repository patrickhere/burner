/// why a kill did not finish. every one of them means something may still be
/// running: the caller logs it and leaves the VM to the reaper, or does what
/// it has to do about a VM that could not be stopped
#[derive(Debug)]
pub enum KillError {
    /// the kernel can't do it safely: no cgroup.kill (before Linux 5.14) and
    /// no pidfd either (before 5.3). burner never signals a bare pid number
    /// as root, the process behind it may not be the one listed any more
    Unsupported(String),
    /// the deadline came with members left, or with part of the sweep not run
    TimedOut(String),
    /// a read or a signal failed for a reason other than the process being gone
    Io(std::io::Error),
}

impl std::fmt::Display for KillError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KillError::Unsupported(s) | KillError::TimedOut(s) => f.write_str(s),
            KillError::Io(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for KillError {}

impl From<std::io::Error> for KillError {
    fn from(e: std::io::Error) -> Self {
        KillError::Io(e)
    }
}
