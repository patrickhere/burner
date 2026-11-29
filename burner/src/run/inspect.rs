//! the inspector VM (--report): after a run on a protocol 3 image, a second
//! VM boots the same image with the job's scratch disk attached read-only at
//! the VMM, lists what the job left in the overlay's upper dir and writes it
//! to a fresh result disk. the host never mounts, opens or reads the scratch
//! disk: it hard-links it (linux) or passes its path (mac) to a VMM that
//! attaches it read-only, and reads the inspector's disk with the same
//! hostile parse as a job's. it runs in the run's slot, uid and memory, its
//! cgroup (linux) is the run's ID-i, so kill, the reaper and teardown cover it

use std::fs::{self, File, OpenOptions};
#[cfg(target_os = "linux")]
use std::os::unix::fs::chown;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};

use super::GUEST_PROTO;
use super::plan::Plan;
use super::record::Files;
use super::{is_interrupted, launch};
use crate::cgroup;
use crate::config::Config;
use crate::ledger::{self, Ledger, Status};
use crate::result;
use crate::sys;

/// the inspector's result disk: the manifest's 32M and the tar around it
const RESULT_SIZE: u64 = 48 << 20;
/// what guest init gives the walk, and the host's hard limit, boot and all:
/// a stuck or compromised inspector is stopped at 90s whatever it does
const GUEST_SECS: u32 = 80;
const HOST_SECS: u64 = 90;
/// the inspector's memory: what the walk needs, never more than the run had
const MEM_MIB: u32 = 256;

/// how the inspection went
pub(super) enum Inspected {
    /// what it listed, read back as hostile, and how long it took
    Listed(Box<Files>, f64),
    /// it couldn't list: why's word for files.why, and the time
    Not(&'static str, f64),
    /// burner kill or a signal stopped it: the run ends as killed
    Stopped,
}

/// the run's slot is still held, the job's VM has exited, its jail (linux)
/// or VM dir (mac) is still there. `dns` is the job's burner.dns word and
/// `ca` the run's CA (--net fake), so the list can leave out the resolv.conf
/// and the CA files init wrote
pub(super) fn inspect(
    cfg: &Config,
    p: &Plan,
    id: &str,
    uid: u32,
    dns: &str,
    ca: Option<&str>,
) -> Inspected {
    let t = Instant::now();
    let secs = |t: Instant| (t.elapsed().as_secs_f64() * 1000.0).round() / 1000.0;
    let r = run(cfg, p, id, uid, dns, ca);
    let name = cgroup::inspector(id);
    cleanup(cfg, &name);
    match r {
        Ok(Some(f)) => Inspected::Listed(Box::new(f), secs(t)),
        Ok(None) => Inspected::Stopped,
        Err(Why(w)) => Inspected::Not(w, secs(t)),
    }
}

/// why it didn't list, files.why's word
struct Why(&'static str);

/// files.why has only the word, so what went wrong goes to syslog
fn failed(id: &str, e: anyhow::Error) -> Why {
    sys::syslog(&format!("{id}: the inspector failed: {e:#}"));
    Why("inspector_failed")
}

/// boots it, waits for it, parses its disk. Ok(None) when stopped
fn run(
    cfg: &Config,
    p: &Plan,
    id: &str,
    uid: u32,
    dns: &str,
    ca: Option<&str>,
) -> Result<Option<Files>, Why> {
    let name = cgroup::inspector(id);
    let (mut child, raw, dir) =
        launch_vm(cfg, p, id, &name, uid, dns, ca).map_err(|e| failed(id, e))?;
    let deadline = Instant::now() + Duration::from_secs(HOST_SECS);
    let marked = Ledger::open(&cfg.paths.state).and_then(|led| {
        led.update(id, |v| {
            v.status = Status::Inspecting;
            v.deadline_boot = Some(sys::boottime() + HOST_SECS as f64);
        })
    });
    // a VM nobody's watching never stays up
    if let Err(e) = marked {
        stop(&mut child, &name);
        return Err(failed(id, e));
    }
    // the console is drained, never shown: the inspector says nothing to you
    if let Some(mut out) = child.stdout.take() {
        std::thread::spawn(move || {
            let _ = std::io::copy(&mut out, &mut std::io::sink());
        });
    }
    let mut timed_out = false;
    let cancelled = || ledger::peek(&cfg.paths.state, id).is_none_or(|v| v.cancel);
    loop {
        if matches!(child.try_wait(), Ok(Some(_))) {
            // burner kill may have stopped the VMM itself
            if cancelled() || is_interrupted() {
                return Ok(None);
            }
            break;
        }
        if cancelled() || is_interrupted() {
            stop(&mut child, &name);
            return Ok(None);
        }
        if Instant::now() >= deadline {
            stop(&mut child, &name);
            timed_out = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let rep = dir.join("inspect-report.bin");
    let sinks = result::Sinks {
        log: &dir.join("inspect-log.bin"),
        err: &dir.join("inspect-err.bin"),
        tar: None,
        tar_err: false,
        report: &rep,
    };
    let meta = result::parse_inspect(raw, &sinks, cfg, uid);
    let got = super::report::read_back(&rep).and_then(|g| g.files);
    let _ = fs::remove_dir_all(&dir);
    match (got, meta.fatal) {
        (Some(mut f), false) => {
            if timed_out {
                f.complete = false;
            }
            // the walk never ran: the disk didn't mount, or no helper
            if !f.seen {
                let w = f.why.as_deref().and_then(super::report::why_word);
                return Err(Why(w.unwrap_or("inspector_failed")));
            }
            Ok(Some(f))
        }
        _ if timed_out => Err(Why("inspector_timeout")),
        _ => Err(Why("inspector_failed")),
    }
}

fn stop(child: &mut Child, name: &str) {
    let _ = child.kill();
    cgroup::kill(name);
    let _ = child.wait();
}

/// the inspector's own: its cgroup and jail on linux. the run's teardown
/// would take them too, this is so they don't wait for it
fn cleanup(cfg: &Config, name: &str) {
    #[cfg(target_os = "linux")]
    {
        cgroup::kill(name);
        let end = Instant::now() + Duration::from_secs(10);
        while cgroup::populated(name) && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(100));
        }
        if !cgroup::populated(name) {
            cgroup::remove(name);
            super::admin::remove_tree(&cfg.paths.root.join("jail/firecracker").join(name));
        }
    }
    #[cfg(target_os = "macos")]
    let _ = (cfg, name);
}

fn boot_line(console: &str, token: &str, dns: &str) -> String {
    format!(
        "console={console} reboot=k panic=1 pci=off quiet loglevel=1{} init=/sbin/burner-init \
         burner.token={token} burner.proto={GUEST_PROTO} burner.inspect=files burner.limit={GUEST_SECS}{dns}",
        if console == "hvc0" {
            " root=/dev/vda ro"
        } else {
            ""
        }
    )
}

/// the inspector's job disk: nothing on it but the run's CA, where a
/// shell's has it (--net fake). its other words are on the kernel line
fn job_disk(path: &Path, ca: Option<&str>) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    let f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    f.set_len(1 << 20)?;
    match ca {
        Some(pem) if pem.len() <= launch::JOB_CA_MAX => {
            f.write_all_at(pem.as_bytes(), launch::JOB_CA_AT)
        }
        Some(_) => Err(std::io::Error::other(
            "the run's CA is too big for the job disk",
        )),
        None => Ok(()),
    }
}

/// linux: firecracker under the jailer as the run's uid, in a jail and cgroup
/// named ID-i, with the job's rootfs and scratch hard-linked from its jail (the
/// same inodes it booted) and the scratch drive read-only
#[cfg(target_os = "linux")]
fn launch_vm(
    cfg: &Config,
    p: &Plan,
    id: &str,
    name: &str,
    uid: u32,
    dns: &str,
    ca: Option<&str>,
) -> Result<(Child, File, std::path::PathBuf)> {
    use serde_json::json;
    let jails = cfg.paths.root.join("jail/firecracker");
    let job = jails.join(id).join("root");
    let jail = jails.join(name);
    let root = jail.join("root");
    fs::create_dir(&jail).context("the inspector's jail (left over?)")?;
    fs::create_dir(&root)?;
    for d in [&jail, &root] {
        fs::set_permissions(d, fs::Permissions::from_mode(0o700))?;
    }
    for f in ["vmlinux", "rootfs.ext4", "scratch.ext4"] {
        fs::hard_link(job.join(f), root.join(f)).with_context(|| format!("linking {f}"))?;
    }
    job_disk(&root.join("job.tar"), ca)?;
    let raw = root.join("result.raw");
    launch::reserve(cfg, &raw, RESULT_SIZE)?;
    let raw_fd = File::open(&raw)?;
    let token = sys::random_hex(8)?;
    let drive = |id: &str, path: &str, ro: bool| {
        json!({"drive_id": id, "path_on_host": path, "is_root_device": id == "rootfs", "is_read_only": ro,
               "rate_limiter": {"bandwidth": {"size": 200u64 << 20, "refill_time": 1000},
                                "ops": {"size": 5000, "refill_time": 1000}}})
    };
    let mem = MEM_MIB.min(p.mem_mib);
    let vmcfg = json!({
        "boot-source": {"kernel_image_path": "vmlinux", "boot_args": boot_line("ttyS0", &token, dns)},
        "drives": [drive("rootfs", "rootfs.ext4", true), drive("scratch", "scratch.ext4", true),
                   drive("job", "job.tar", true), drive("result", "result.raw", false)],
        "machine-config": {"vcpu_count": 1, "mem_size_mib": mem},
        "network-interfaces": [],
    });
    fs::write(root.join("vm.json"), serde_json::to_vec(&vmcfg)?)?;
    for f in ["job.tar", "result.raw", "vm.json"] {
        fs::set_permissions(root.join(f), fs::Permissions::from_mode(0o600))?;
        chown(root.join(f), Some(uid), Some(uid))?;
    }
    let procs = cgroup::prepare(name).context("the inspector's cgroup")?;
    let fclog = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(jail.join("firecracker.log"))?;
    // the parser's files go next to the run's, which the wrapper owns. made
    // before the VMM, so nothing after it can fail
    let dir = cfg.paths.root.join("run").join(id).join("inspect");
    fs::create_dir(&dir)?;
    let bin = fs::canonicalize(cfg.paths.root.join("bin")).context("no firecracker installed")?;
    let mut jailer = Command::new(bin.join("jailer"));
    jailer.process_group(0);
    let me = std::process::id() as libc::pid_t;
    // SAFETY: join_from_child only makes plain syscalls
    unsafe {
        jailer.pre_exec(move || cgroup::join_from_child(&procs, me));
    }
    let child = crate::sys::spawn(
        jailer
            .args(["--id", name, "--exec-file"])
            .arg(bin.join("firecracker"))
            .args([
                "--uid",
                &uid.to_string(),
                "--gid",
                &uid.to_string(),
                "--chroot-base-dir",
            ])
            .arg(cfg.paths.root.join("jail"))
            .args(["--cgroup-version", "2", "--parent-cgroup", cgroup::PARENT])
            .args(["--cgroup", "cpu.max=100000 100000"])
            .args([
                "--cgroup",
                &format!(
                    "memory.max={}",
                    (u64::from(mem) + launch::VMM_OVERHEAD_MIB) << 20
                ),
            ])
            .args(["--cgroup", "pids.max=128"])
            .args([
                "--",
                "--no-api",
                "--config-file",
                "vm.json",
                "--level",
                "Error",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(fclog)
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin"),
    )
    .context("starting the inspector's jailer")?;
    Ok((child, raw_fd, dir))
}

/// macOS: vmm-krun again, in the run's VM dir, the scratch disk read-only at
/// libkrun, no network. its pid goes in the run's record, so kill and the
/// next run's reap see it as the run's VMM
#[cfg(target_os = "macos")]
fn launch_vm(
    cfg: &Config,
    p: &Plan,
    id: &str,
    _name: &str,
    _uid: u32,
    dns: &str,
    ca: Option<&str>,
) -> Result<(Child, File, std::path::PathBuf)> {
    let dir = cfg.paths.root.join(super::admin::VM_DIRS).join(id);
    let kernel = fs::canonicalize(cfg.paths.root.join("kernel/vmlinux"))?;
    let rootfs = fs::canonicalize(
        cfg.paths
            .root
            .join("images")
            .join(&p.img)
            .join("rootfs.ext4"),
    )?;
    for f in [&kernel, &rootfs] {
        crate::config::trusted_file(f)?;
    }
    let job = dir.join("inspect-job.tar");
    job_disk(&job, ca)?;
    let raw = dir.join("inspect.raw");
    launch::reserve(cfg, &raw, RESULT_SIZE)?;
    let raw_fd = File::open(&raw)?;
    fs::set_permissions(&raw, fs::Permissions::from_mode(0o600))?;
    let token = sys::random_hex(8)?;
    let procs = cgroup::prepare(id).context("the VM's record dir")?;
    let log = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dir.join("inspect-vmm.log"))?;
    let mut vmm = Command::new(sys::self_exe());
    vmm.process_group(0);
    let me = std::process::id() as libc::pid_t;
    let fds = sys::open_fds().context("listing open fds")?;
    // SAFETY: join_from_child only calls getppid, close_strays only fcntl and close
    unsafe {
        vmm.pre_exec(move || {
            cgroup::join_from_child(&procs, me)?;
            sys::close_strays(&fds, &[]);
            Ok(())
        });
    }
    let out = cfg.paths.root.join("run").join(id).join("inspect");
    fs::create_dir(&out)?;
    let until = sys::boottime() + HOST_SECS as f64;
    let child = crate::sys::spawn(
        vmm.arg("vmm-krun")
            .arg("--kernel")
            .arg(&kernel)
            .arg("--rootfs")
            .arg(&rootfs)
            .arg("--scratch")
            .arg(dir.join("scratch.ext4"))
            .arg("--scratch-ro")
            .arg("--job")
            .arg(&job)
            .arg("--result")
            .arg(&raw)
            .args(["--cpus", "1"])
            .args(["--mem", &MEM_MIB.min(p.mem_mib).to_string()])
            .args(["--cmdline", &boot_line("hvc0", &token, dns)])
            .args(["--until", &format!("{until:.1}")])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(log)
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .current_dir("/"),
    )
    .context("starting the inspector's VMM")?;
    let mut child = child;
    if let Err(e) = cgroup::record(id, child.id()) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(e).context("recording the inspector's VMM");
    }
    Ok((child, raw_fd, out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boot_lines() {
        let l = boot_line("ttyS0", "abc", " burner.dns=1.1.1.1");
        assert!(l.contains(" burner.inspect=files burner.limit=80 burner.dns=1.1.1.1"));
        assert!(
            l.contains(&format!("burner.proto={GUEST_PROTO} ")) && !l.contains("burner.report")
        );
        assert!(boot_line("hvc0", "abc", "").contains(" root=/dev/vda ro init="));
    }
}
