use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
#[cfg(target_os = "macos")]
use std::os::fd::AsRawFd;
#[cfg(target_os = "linux")]
use std::os::unix::fs::chown;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
#[cfg(target_os = "linux")]
use serde_json::json;

#[cfg(target_os = "macos")]
use super::admin::VM_DIRS;
use super::admin::{caller_uid, log_line, remove_tree, teardown};
use super::console::{
    Ended, Live, Reach, ShellIo, deliver, print_rest, print_rest_err, relay, stream, supervise,
};
use super::inspect::Inspected;
use super::plan::{Input, Plan, RunArgs, flag_checks, image_fix, plan};
use super::record::{self, Mark, OutputInfo, RunOutcome, ShellEnd, Streams, TarInfo, VmInfo};
use super::{
    Deadline, EXIT_INTERRUPTED, EXIT_SANDBOX, EXIT_TIMEOUT, EXIT_USAGE, Exit, Outcome, exit,
    interrupted, is_interrupted, signals, usage,
};
use crate::cgroup;
use crate::config::{self, Config};
use crate::json::{self, Kind, Problem};
use crate::ledger::{self, Ident, Ledger, Status, Vm};
use crate::liveview;
use crate::net;
use crate::output::{Dest, Out, escape_controls};
use crate::result;
use crate::sys;

/// how long a shell's output sink, a terminal or a pipe, gets to take the last
/// bytes after the VM is gone
const SINK_DRAIN: Duration = Duration::from_secs(10);
const STDIN_CAP: u64 = 512 << 20;
const STDIN_TOTAL: Duration = Duration::from_secs(600);
const DELIVER_TIMEOUT: Duration = Duration::from_secs(300);
#[cfg(target_os = "linux")]
pub const VMM: &str = "firecracker";
#[cfg(target_os = "macos")]
pub const VMM: &str = "libkrun";
/// the guest init protocol this burner speaks (guest/init has the same number)
pub const GUEST_PROTO: u32 = 3;
/// the oldest one it still boots
pub const GUEST_PROTO_MIN: u32 = 1;
/// every one it boots. 2 was only in 0.4's trees before release, where
/// stderr's frames went by the token: an image on it is refused, never read
/// as 3 (its frames would come back as stdout, and stderr twice)
pub const GUEST_PROTOS: [u32; 2] = [GUEST_PROTO_MIN, GUEST_PROTO];

/// what guest init reads off the kernel line about the run, after the token
fn guest_words(p: &Plan) -> String {
    let mut w = format!(" burner.proto={}", p.proto);
    // plan refused --user on an image that can't
    if p.user && p.proto >= 2 {
        w += " burner.user=1";
    }
    // protocol 1 is merged anyway
    if p.merge && p.proto >= 2 {
        w += " burner.merge=1";
    }
    // the exec listener, /tmp on scratch, what strays stops
    if p.report && p.proto >= 2 {
        w += " burner.report=1";
    }
    w
}

/// what guest init writes into the VM's resolv.conf: the VM's own gateway,
/// where burner answers its dns (the gateway process on linux, macnet on a
/// mac). every image since 0.3 takes it as it is
fn dns_word(gateway: std::net::Ipv4Addr) -> String {
    format!(" burner.dns={gateway}")
}

/// --report's parts when nothing was looked at
fn not_seen(why: &str) -> (record::Files, record::Processes) {
    use record::{Files, Processes};
    (
        Files {
            seen: false,
            by: None,
            why: Some(why.into()),
            complete: false,
            created: None,
            changed: None,
            deleted: None,
            written_bytes: None,
            listed: None,
            not_listed: None,
            hashed: None,
            not_hashed: None,
            rows_cut: None,
            dirs: None,
            entries: None,
            not_inspected: None,
        },
        Processes {
            seen: false,
            by: None,
            why: Some(why.into()),
            complete: false,
            started: None,
            programs: None,
            lost: None,
            not_listed: None,
            rows_cut: None,
            execs: None,
            left_running: None,
            services: None,
        },
    )
}

/// the report's warning: what it was asked for and couldn't see, burner's words
fn report_warning(why: &str) {
    json::note_warning(
        Kind::Report,
        format!("--report: the files weren't listed ({why})"),
        false,
    );
}

/// err.txt goes in the clean tar: always here, and over -H only for a
/// client that speaks remote protocol 2 (an older one's check refuses it)
fn tar_err_ok(a: &RunArgs) -> bool {
    a.remote_proto().is_none_or(|p| p >= 2)
}

/// how long the guest lets the job run: a little under the VM's limit, so a job
/// that runs long still gets its log and /out written before the host kills it
fn guest_limit(ttl: u32) -> u32 {
    ttl.saturating_sub((ttl / 4).clamp(5, 30)).max(1)
}

/// whether a run that ran this long (host clock, from just before the VMM
/// started) got to the guest's limit. a second's slack for the guest's clock
fn reached_limit(ttl: u32, ran: f64) -> bool {
    ran + 1.0 >= f64::from(guest_limit(ttl))
}

/// a guest init that failed before the command ran, by its result/fail word.
/// its own reason is the one line in the log
fn guest_fail(word: &str) -> (RunOutcome, Kind, &'static str) {
    match word {
        "input" => (
            RunOutcome::InputError,
            Kind::Input,
            "the input didn't unpack in the VM, the command never ran",
        ),
        "setup" => (
            RunOutcome::SandboxError,
            Kind::Sandbox,
            "guest init couldn't set up the run, the command never ran",
        ),
        _ => (
            RunOutcome::SandboxError,
            Kind::Sandbox,
            "the guest couldn't read its job, the command never ran",
        ),
    }
}

/// what the VM's cgroup may use on top of guest RAM: firecracker itself, plus
/// host page cache from writes to its disks, which is charged to the same cgroup
#[cfg(target_os = "linux")]
pub const VMM_OVERHEAD_MIB: u64 = 256;
/// past this much over guest RAM the kernel starts flushing and throttling the
/// VM's writes, long before the hard limit would kill firecracker
#[cfg(target_os = "linux")]
const VMM_SOFT_MIB: u64 = 64;
/// setup (disks, tap) has this long before the reaper stops the wrapper
const PREP_SECS: u32 = 180;

/// with --json stdout is the json's, and burner's own lines are only in it
fn quiet() -> bool {
    json::on()
}

/// where the json goes, if anywhere. for burner -H it goes back to the
/// client as a record instead
pub fn json_target(a: &RunArgs) -> Option<i32> {
    if a.remote.is_some() {
        None
    } else if quiet() {
        Some(1)
    } else {
        a.json_fd
    }
}

/// the json as it goes to its fd: as it is, or with --json-mark as the
/// marked record the far end of -H sends its client, which remote/frame.rs
/// reads. the guest never sees the nonce, so it can't print one
pub fn json_line(a: &RunArgs, env: &str) -> String {
    match &a.json_mark {
        Some(m) => format!("burner-{m} status {env}"),
        None => env.to_string(),
    }
}

/// a line for the burner -H client on the far end of ssh, on stderr. sudo
/// closes every other fd, and stdout is the command's
fn to_client(a: &RunArgs, kind: &str, body: &str) {
    if let Some(n) = a.remote_nonce() {
        // a shell's client only looks for these at the start of a line, and
        // the session can end anywhere
        let nl = if a.shell && kind == "status" {
            "\r\n"
        } else {
            ""
        };
        json::write_fd(2, &format!("{nl}burner-{n} {kind} {}\n", body.trim_end()));
    }
}

/// open for writing, so the line at the end isn't lost after the VM ran
fn writable(fd: i32) -> bool {
    // SAFETY: F_GETFL only reads the fd's flags, a bad fd gives -1
    let fl = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    fl != -1 && matches!(fl & libc::O_ACCMODE, libc::O_WRONLY | libc::O_RDWR)
}

/// 2, or a writable fd above 2, now close-on-exec so it never reaches the
/// VM's processes (stderr is passed explicitly anyway)
fn fd_ok(fd: i32) -> bool {
    // SAFETY: fcntl only inspects and flags the fd
    fd >= 2
        && writable(fd)
        && (fd == 2 || unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } == 0)
}

/// the fds, the flags that write to stdout and the flags not built yet,
/// checked before the config loads so a run that fails that early still
/// writes its status line and json.
/// Some(exit) when the run can't go ahead
pub fn check_fds(a: &RunArgs, t0: Instant) -> Option<ExitCode> {
    let status_ok = a.status_fd.is_none_or(fd_ok);
    let json_ok = match json_target(a) {
        Some(1) => writable(1),
        Some(fd) => fd_ok(fd),
        None => true,
    };
    let tar_out = "--result tar writes the tar to stdout, use --json-fd 2 for the json";
    let msg = match (a.status_fd, a.json_fd) {
        _ if a.shell && quiet() => {
            "burner shell has the terminal, use --json-fd N for the json".into()
        }
        (Some(fd), _) if !status_ok => {
            format!("--status-fd {fd} isn't open for writing (2, or above 2)")
        }
        (_, Some(fd)) if !json_ok => {
            format!("--json-fd {fd} isn't open for writing (1, 2, or above 2)")
        }
        (_, None) if !json_ok => "--json needs stdout open for writing".into(),
        (_, Some(_)) if quiet() => {
            "--json writes to stdout, --json-fd to another fd: pick one".into()
        }
        _ if a.result.is_some() && json_target(a) == Some(1) => tar_out.into(),
        // the far end's json goes back as a record, the client marks its own
        _ if a.json_mark.is_some() && a.remote.is_none() && json_target(a).is_none() => {
            "--json-mark marks the json, give --json-fd too (2 through sudo)".into()
        }
        _ => {
            let cmd = if a.shell { "shell" } else { "run" };
            format!("burner {cmd} {}: not yet", a.unbuilt()?)
        }
    };
    // with nowhere to put the json, stderr is all that's left
    if !quiet() || !json_ok {
        eprintln!("burner: {msg}");
    }
    let why = Problem {
        kind: Kind::Usage,
        message: msg,
    };
    let f = record::finish(t0, EXIT_USAGE, Some(why));
    if let (true, Some(fd)) = (status_ok, a.status_fd) {
        json::write_fd(fd, &f.status_line());
    }
    let env = envelope(a, f);
    if let (true, Some(fd)) = (json_ok, json_target(a)) {
        json::write_fd(fd, &json_line(a, &env));
    }
    to_client(a, "status", &env);
    Some(ExitCode::from(EXIT_USAGE))
}

/// a usage error found after the fds were checked, before anything started
pub fn refuse(a: &RunArgs, kind: Kind, msg: String) -> ExitCode {
    if !quiet() {
        eprintln!("burner: {msg}");
    }
    let why = Problem { kind, message: msg };
    finished(a, record::finish(Instant::now(), EXIT_USAGE, Some(why)))
}

/// a run whose config didn't load: no result, so 125 like any other sandbox failure
pub fn config_failed(a: &RunArgs, e: &anyhow::Error, t0: Instant) -> ExitCode {
    let msg = format!("{e:#}");
    if !quiet() {
        eprintln!("burner: {msg}");
    }
    let why = Problem {
        kind: Kind::Config,
        message: msg,
    };
    finished(a, record::finish(t0, EXIT_SANDBOX, Some(why)))
}

/// the status line and the json, then the exit code. both on one fd: the
/// json comes last
pub fn finished(a: &RunArgs, f: record::Finished) -> ExitCode {
    let code = f.code;
    if let Some(fd) = a.status_fd {
        json::write_fd(fd, &f.status_line());
    }
    let env = envelope(a, f);
    if let Some(fd) = json_target(a) {
        json::write_fd(fd, &json_line(a, &env));
    }
    to_client(a, "status", &env);
    ExitCode::from(code)
}

fn envelope(a: &RunArgs, f: record::Finished) -> String {
    let command = if a.shell { "shell" } else { "run" };
    let ok = f.ok();
    let mut env = json::Envelope::new(Some(command), f.code, ok, f.result);
    if let Some(why) = f.reason {
        env.errors.insert(0, why);
    }
    env.line()
}

/// the caller checked the fds with check_fds
pub fn main(cfg: &Config, a: &RunArgs) -> ExitCode {
    interrupted();
    if a.remote.is_some() {
        super::watch_peer();
    }
    // boot mode from the start: keys typed during setup wait for the VM and
    // ctrl-c works. the terminal comes back however main returns
    let _tty = a
        .shell
        .then(|| sys::ShellTty::take(crate::output::TERM_RESET));
    let t0 = Instant::now();
    let (code, failed) = match run(cfg, a) {
        Ok(code) => (code, None),
        Err(e) => {
            if a.shell {
                sys::restore_saved_tty();
            }
            let message = format!("{e:#}");
            if !quiet() {
                eprintln!("burner: {message}");
            }
            let (code, kind) = match e.downcast_ref::<Exit>() {
                Some(Exit(code, kind, _)) => (*code, *kind),
                None => (EXIT_SANDBOX, Kind::Sandbox),
            };
            (code, Some(Problem { kind, message }))
        }
    };
    let f = record::finish(t0, code, failed);
    if let Some(hint) = no_net_hint(cfg, a, &f) {
        json::note_warning(Kind::NoNet, hint, !quiet());
    }
    crate::runlog::keep(crate::runlog::Ended::Here {
        cfg,
        args: a,
        fin: &f,
    });
    finished(a, f)
}

/// a run left at --net none whose command failed: maybe it wanted the
/// network
fn no_net_hint(cfg: &Config, a: &RunArgs, f: &record::Finished) -> Option<&'static str> {
    if a.shell
        || !a.net_default()
        || f.outcome != RunOutcome::Exited
        || f.rc.is_none_or(|rc| rc == 0)
    {
        return None;
    }
    Some(
        if net::Mode::parse(&cfg.limits.net).is_some_and(|m| m >= net::Mode::Web) {
            "this run had no network (--net web for http and https)"
        } else {
            "this run had no network, and this machine allows none (limits.net)"
        },
    )
}

fn run(cfg: &Config, a: &RunArgs) -> Result<u8> {
    #[cfg(target_os = "linux")]
    if !sys::is_root() {
        return Err(exit(
            EXIT_USAGE,
            Kind::NotRoot,
            "burner run needs root (sudo burner run ...)",
        ));
    }
    #[cfg(target_os = "macos")]
    if sys::is_root() {
        return Err(exit(
            EXIT_USAGE,
            Kind::Root,
            "on macOS burner runs as you, without sudo",
        ));
    }
    // no reaper timer on macOS: each run first cleans up after dead ones, and
    // looks up the public address for net.block_public_ip before plan wants it
    #[cfg(target_os = "macos")]
    let _ = super::admin::reap(cfg);
    flag_checks(a)?;
    record::set_planned();
    let p = plan(cfg, a)?;
    record::set_vm(VmInfo {
        img: p.img.clone(),
        backend: VMM,
        vcpus: p.vcpus,
        mem_mib: p.mem_mib,
        disk_gib: p.disk_gib,
        ttl_secs: p.ttl,
        net: p.net.name(),
        tag: Some(p.tag.clone()).filter(|t| t != "-"),
        guest_proto: Some(p.proto),
        user: Some(if p.user { "burner" } else { "root" }),
    });
    #[cfg(target_os = "linux")]
    if let Some(why) = old_parse_clash(cfg, sys::user_ids(OLD_PARSE_USER)) {
        anyhow::bail!(why);
    }
    let runs = cfg.paths.root.join("run");
    fs::create_dir_all(&runs)?;
    fs::set_permissions(&runs, fs::Permissions::from_mode(0o700))?;
    let (id, run_dir) = alloc_id(&runs)?;
    record::set_id(&id);
    // nothing else has been written to stderr yet, so this can't land in
    // the middle of another line
    to_client(a, "start", &serde_json::json!({ "id": id }).to_string());
    // the dns rate notice goes out as it happens, unless the caller asked
    // for none of burner's lines about the network, or for json
    super::netwire::notices(a.log != super::plan::LogMode::None && !quiet());
    let mut vm = None;
    let mut res = run_vm(cfg, a, &p, &id, &run_dir, &mut vm);
    if vm.is_some() {
        timed_teardown(cfg, &id, None);
    }
    // the slot's log counters were read at teardown: the log is whole now
    let died = super::netwire::died();
    let log = super::netwire::finish(cfg);
    // after everything else burner says, before the status line and json.
    // with --report its network part is the summary, said once; --log full
    // still prints the table first, and --log none doesn't hide a report
    if !quiet() {
        let words = log.as_ref().map(|l| super::netwire::words(l, a.log));
        let lines = match (a.report(), words) {
            (true, Some(w)) if a.log == super::plan::LogMode::Full => w,
            (true, _) => Vec::new(),
            (false, w) => w.unwrap_or_default(),
        };
        for line in lines {
            eprintln!("burner: {line}");
        }
    }
    if let Some(log) = log.clone() {
        record::set_network(log);
    }
    let report_text = a.report() && !quiet() && !a.is_shell();
    if let Some(msg) = died {
        record::set_outcome(
            RunOutcome::SandboxError,
            None,
            Some((Kind::Net, msg.into())),
        );
        res = Err(exit(EXIT_SANDBOX, Kind::Net, msg));
    }
    if report_text {
        let code = match &res {
            Ok(c) => *c,
            Err(e) => e.downcast_ref::<Exit>().map_or(EXIT_SANDBOX, |x| x.0),
        };
        print_report(a, &p, &id, code, log.as_ref());
    }
    remove_tree(&run_dir);
    res
}

/// the report after the run, from the record as it stands
fn print_report(a: &RunArgs, p: &Plan, id: &str, code: u8, net: Option<&crate::netlog::NetLog>) {
    let (outcome, rc, secs, r) = record::peek();
    let h = super::report::Head {
        id,
        img: &p.img,
        command: &p.cmd,
        stdin: a.input == Input::Stdin,
        host: None,
        exit: code,
        outcome: &crate::runlog::outcome_name(outcome),
        rc: rc.map(i64::from),
        secs,
        net: p.net.name(),
    };
    for line in super::report::lines(&h, &r, net) {
        let l = escape_controls(format!("burner: {line}\n").as_bytes());
        let _ = io::stderr().write_all(&l);
    }
}

fn timed_teardown(cfg: &Config, id: &str, child: Option<&mut Child>) {
    let t = Instant::now();
    teardown(cfg, id, child);
    record::add_teardown(t.elapsed());
}

fn alloc_id(runs: &Path) -> Result<(String, PathBuf)> {
    for _ in 0..5 {
        let id = format!("burner-{}", sys::random_hex(6)?);
        let dir = runs.join(&id);
        match fs::create_dir(&dir) {
            Ok(()) => {
                fs::write(dir.join("owner"), serde_json::to_vec(&Ident::me())?)?;
                return Ok((id, dir));
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    anyhow::bail!("could not allocate a run id")
}

fn run_vm(
    cfg: &Config,
    a: &RunArgs,
    p: &Plan,
    id: &str,
    run_dir: &Path,
    held: &mut Option<()>,
) -> Result<u8> {
    // stdout is the tar's or the json's when there is one
    let live_on_stderr = a.result.is_some() || quiet();
    let live = Out::new(if live_on_stderr {
        Dest::Stderr
    } else {
        Dest::Stdout
    });
    let tar_out = a.result.map(|_| Out::new(Dest::Stdout));
    // protocol 3 without --merge-output: the command's stderr on stderr,
    // live like stdout, and from err.txt after. when stdout's live view goes
    // to the same place as stderr (it's on stderr, or 2>&1, or one terminal),
    // both go out through one writer in the console's order, so a line of
    // one can't get the other's bytes inside it
    let err_live = p.split().then(|| {
        if live_on_stderr || sys::same_file(1, 2) {
            live.share()
        } else {
            Out::new(Dest::Stderr)
        }
    });
    let diag = Out::new(if quiet() { Dest::Null } else { Dest::Stderr });
    let t0 = Instant::now();

    if a.input != Input::None && !disk_left(run_dir, 0) {
        return Err(exit(
            EXIT_SANDBOX,
            Kind::DiskFull,
            "not enough disk to hold the input",
        ));
    }
    let idle = Duration::from_secs(u64::from(cfg.limits.stdin_idle_secs));
    let spool = spool_input(&run_dir.join("stdin"), a.input, idle)?;
    let job = run_dir.join("job.tar");
    // the job disk copies the spool before the spool goes away
    if let Some(sp) = &spool
        && !disk_left(run_dir, fs::metadata(sp)?.len())
    {
        return Err(exit(
            EXIT_SANDBOX,
            Kind::DiskFull,
            "not enough disk to build the job disk",
        ));
    }
    // a shell has no job: its job disk carries the caller's terminal size
    let size = sys::term_size(1).unwrap_or((24, 80));
    // --net fake: the run's own CA, its cert for the job (X 6.7), or on a
    // shell's job disk for init to install before the login shell
    let ca_pem = super::netwire::make_ca(id, p)?;
    if p.shell && p.net == net::Mode::Fake && ca_pem.is_none() {
        diag.put(
            format!(
                "burner: this image is too old to take the run's CA in a shell, https shows the SNI host only ({})\n",
                image_fix(&p.img)
            )
            .as_bytes(),
            None,
        );
    }
    if p.shell {
        tty_disk(&job, size, ca_pem.as_deref())?;
    } else {
        let prologue = p.proto < super::netwire::INIT_CA_PROTO;
        build_job(
            &job,
            &p.cmd,
            a.input,
            spool.as_deref(),
            ca_pem.as_deref(),
            prologue,
        )?;
    }

    record::mark(Mark::Queue);
    let (net_slot, uid) = take_slot(cfg, p, id, &diag)?;
    record::mark(Mark::Slot);
    *held = Some(());
    // the id for burner kill from another terminal, once kill can find it.
    // a shell has the terminal, and scripts get it in the json
    if !p.shell && a.remote.is_none() && sys::is_tty(2) {
        diag.put(format!("burner: {id} started\n").as_bytes(), None);
    }
    // held until this returns, after teardown
    #[cfg(target_os = "macos")]
    let _awake = sys::Awake::hold(&format!("burner {id}"));

    let Vmm {
        mut child,
        log: vmm_log,
        raw: raw_fd,
        token,
        deadline,
        tty_rec,
        dns: vmm_dns,
        tap,
        // macnet goes with the VMM's group; this only waits for it at the end
        #[cfg(target_os = "macos")]
            net: _net,
    } = launch(cfg, p, id, &job, net_slot, uid, size)?;
    record::mark(Mark::Launched);
    // --expose: open while the VM runs, closed with the run however it ends
    let forward = match (p.expose, net_slot) {
        (Some(port), Some(i)) => Some(open_forward(cfg, id, i, port)?),
        _ => None,
    };
    if let Some(f) = &forward {
        // on stderr even with --json, since it's how to use the forward
        if quiet() {
            eprint!("{}", f.lines());
        } else {
            diag.put(f.lines().as_bytes(), None);
        }
    }
    // an image built with another guest init doesn't say when its shell is
    // ready for keys, and never writes result/fail or result/ended itself.
    // from the init copy as plan read it, the read the protocol came from
    let legacy = p.legacy;
    if legacy {
        let msg = stale_image_warning(&p.img, p.proto, p.shell);
        json::note_warning(Kind::Image, &msg, false);
        diag.put(format!("burner: {msg}\n").as_bytes(), None);
    }
    if p.shell {
        let io = ShellIo {
            legacy,
            tty_rec,
            size,
            escape: a.remote.is_none(),
        };
        let sh = relay(&mut child, &token, deadline, cfg, id, io);
        if let Some(t) = sh.ready {
            record::mark_at(Mark::Begun, t);
        }
        record::mark(Mark::Ended);
        // a signal since the relay stopped stops any wait on the caller's
        // terminal, the relay's own drain included
        let seen = sh.seen;
        sys::restore_saved_tty();
        let outcome = sh.outcome;
        if matches!(outcome, Outcome::Failed) {
            // the VM's dir and its log are gone after teardown
            let tail = tail_of(&vmm_log, 1500);
            log_line(&format!(
                "{id}: {VMM} failed: {}",
                String::from_utf8_lossy(&escape_controls(&tail)).trim()
            ));
        }
        drop(forward);
        timed_teardown(cfg, id, Some(&mut child));
        *held = None;
        if let Some(e) = sh.end {
            record::set_shell_end(match e {
                Ended::Exit(_) => ShellEnd::Exit,
                Ended::PowerOff => ShellEnd::Poweroff,
                Ended::Reboot => ShellEnd::Reboot,
                Ended::NoStart => ShellEnd::NoStart,
                Ended::Lost => ShellEnd::Lost,
                Ended::Legacy => ShellEnd::Legacy,
            });
        }
        let sandbox = |msg: &str| {
            let msg = msg.to_string();
            record::set_outcome(
                RunOutcome::SandboxError,
                None,
                Some((Kind::Sandbox, msg.clone())),
            );
            (EXIT_SANDBOX, Some(msg))
        };
        let (code, msg) = match outcome {
            // guest init passes on the shell's exit code. a VM that stopped
            // without saying so crashed or was reset under the shell
            Outcome::Done => match sh.end {
                Some(Ended::Exit(rc)) => {
                    record::set_outcome(RunOutcome::Exited, Some(i32::from(rc)), None);
                    (rc, None)
                }
                // these end the shell fine, but the guest gave no exit code
                Some(Ended::Legacy) => {
                    record::set_outcome(RunOutcome::Exited, None, None);
                    (0, None)
                }
                Some(Ended::PowerOff) => {
                    record::set_outcome(RunOutcome::Exited, None, None);
                    (0, Some("the VM was powered off".into()))
                }
                Some(Ended::Reboot) => {
                    record::set_outcome(RunOutcome::Exited, None, None);
                    (0, Some("the VM was rebooted, which ends it".into()))
                }
                Some(Ended::NoStart) => sandbox("the guest shell couldn't start"),
                Some(Ended::Lost) => sandbox("the guest shell ended without an exit code"),
                None => sandbox("the VM stopped without the shell ending (a crash or a reset)"),
            },
            Outcome::Detached => {
                record::set_outcome(RunOutcome::Detached, None, None);
                (0, Some("left the shell, VM stopped".into()))
            }
            Outcome::Failed => sandbox("the VM stopped with an error, see the system log"),
            Outcome::Timeout => {
                let limit = if p.ttl.is_multiple_of(60) {
                    format!("{} min", p.ttl / 60)
                } else {
                    format!("{}s", p.ttl)
                };
                let msg = format!("shell closed at the {limit} limit");
                record::set_outcome(
                    RunOutcome::Timeout,
                    None,
                    Some((Kind::Timeout, msg.clone())),
                );
                (EXIT_TIMEOUT, Some(msg))
            }
            Outcome::Cancelled => {
                let msg = "killed by burner kill".to_string();
                record::set_outcome(RunOutcome::Killed, None, Some((Kind::Killed, msg.clone())));
                (EXIT_INTERRUPTED, Some(msg))
            }
            Outcome::Interrupted => {
                let msg = "interrupted, VM stopped".to_string();
                record::set_outcome(
                    RunOutcome::Interrupted,
                    None,
                    Some((Kind::Interrupted, msg.clone())),
                );
                (EXIT_INTERRUPTED, Some(msg))
            }
        };
        if code == 0
            && let Some(m) = &msg
        {
            json::note_warning(Kind::Shell, m, false);
        }
        log_line(&format!(
            "end {id} tag={} secs={:.1} shell code={code}",
            p.tag,
            t0.elapsed().as_secs_f64()
        ));
        // the terminal reset goes out before any message. a caller's terminal
        // that stalled gets it once it reads again, the VM is gone by then. a
        // signal stops the wait, and then nothing more is written to it. so
        // does a sink that doesn't read for SINK_DRAIN: the run ends without it
        let give_up = crate::output::or_by(Instant::now() + SINK_DRAIN, || signals() > seen);
        sh.screen.wait_last(&give_up);
        if let Some(m) = msg
            && !give_up()
        {
            diag.put(format!("burner: {m}\n").as_bytes(), None);
            diag.settle(&give_up);
        }
        return Ok(code);
    }
    let mut stdout = child.stdout.take().context("no console pipe")?;
    #[cfg(target_os = "linux")]
    let capped = tap
        .as_deref()
        .map(|t| super::report::CapSampler::start(t, cfg.net.rate));
    #[cfg(target_os = "macos")]
    let _ = &tap;

    let shown = stream(
        &mut stdout,
        &mut child,
        &token,
        deadline,
        &live,
        err_live.as_ref(),
        &diag,
        cfg,
        id,
    );
    let mut outcome = shown.outcome;
    if matches!(outcome, Outcome::Done) {
        outcome = supervise(&mut child, deadline, cfg, id);
    }
    record::mark(Mark::Ended);
    // the VM has stopped or is being stopped: the forward goes first
    drop(forward);
    #[cfg(target_os = "linux")]
    if let Some(c) = capped {
        record::set_net_capped(c.finish());
    }
    let live_bytes = live.bytes();
    let err_live_bytes = err_live.as_ref().map_or(0, Out::bytes);
    // what the command wrote in all and what of it wasn't kept, when a result
    // came: stdout's, and stderr's when it had its own
    let (mut bytes, mut skipped) = (None, 0);
    let (mut err_bytes, mut err_skipped) = (None, 0);
    // burner's line on how it ended: what decides it in the json, on stderr as it was
    let ends = |o: RunOutcome, kind: Kind, msg: String| {
        diag.put(format!("burner: {msg}\n").as_bytes(), None);
        record::set_outcome(o, None, Some((kind, msg)));
    };
    let code = match outcome {
        // the VM may still be sending: teardown stops the log's reader and the
        // gateway once the VM is confirmed gone and before its slot is freed,
        // and finish() then only collects the log, as for a shell
        Outcome::Timeout | Outcome::Cancelled | Outcome::Interrupted | Outcome::Detached => {
            timed_teardown(cfg, id, Some(&mut child));
            *held = None;
            say_guest_word(&shown, false, None, &diag);
            if p.report {
                let (f, pr) = not_seen("stopped");
                report_warning("stopped");
                record::set_report(f, pr);
            }
            match outcome {
                Outcome::Timeout => {
                    let msg = format!("killed at the {}s time limit", p.ttl);
                    ends(RunOutcome::Timeout, Kind::Timeout, msg);
                    EXIT_TIMEOUT
                }
                Outcome::Cancelled => {
                    ends(
                        RunOutcome::Killed,
                        Kind::Killed,
                        "killed by burner kill".into(),
                    );
                    EXIT_INTERRUPTED
                }
                _ => {
                    let msg = "interrupted, sandbox stopped".to_string();
                    ends(RunOutcome::Interrupted, Kind::Interrupted, msg);
                    EXIT_INTERRUPTED
                }
            }
        }
        // a firecracker error after the job still has a result disk worth reading;
        // without an exit code from the guest it ends up as a sandbox failure anyway
        Outcome::Done | Outcome::Failed => {
            // the VM is done sending: the log's reader goes before the result parser comes
            super::netwire::stop();
            let log = run_dir.join("log.bin");
            let err_log = run_dir.join("err.bin");
            let rep_path = run_dir.join("report.bin");
            let tar_path = run_dir.join("result.tar");
            let sinks = result::Sinks {
                log: &log,
                err: &err_log,
                tar: a.result.map(|_| tar_path.as_path()),
                tar_err: p.split() && tar_err_ok(a),
                report: &rep_path,
            };
            let meta = result::parse(raw_fd, &sinks, cfg, uid);
            let guest = (!meta.fatal)
                .then(|| super::report::read_back(&rep_path))
                .flatten();
            let fc_tail = if meta.rc.is_none() {
                tail_of(&vmm_log, 1500)
            } else {
                Vec::new()
            };
            // --report: the job's own records, then an inspector VM on its
            // scratch disk while the slot, the uid and the jail are still held
            let mut stopped = false;
            if p.report {
                let (mut files, mut procs) = not_seen("image_proto");
                if p.proto >= 2 {
                    let g = guest.as_ref();
                    procs = match g.and_then(|g| g.processes.clone()) {
                        Some(pr) => pr,
                        None => {
                            not_seen(if meta.helper {
                                "no_listener"
                            } else {
                                "no_helper"
                            })
                            .1
                        }
                    };
                    if procs.services.is_none() {
                        procs.services = g.map(|g| g.services.clone());
                    }
                    files = if !meta.helper {
                        not_seen("no_helper").0
                    } else {
                        match super::inspect::inspect(cfg, p, id, uid, &vmm_dns, ca_pem.as_deref())
                        {
                            Inspected::Listed(f, secs) => {
                                record::set_inspect(secs);
                                *f
                            }
                            Inspected::Not(w, secs) => {
                                record::set_inspect(secs);
                                not_seen(w).0
                            }
                            Inspected::Stopped => {
                                stopped = true;
                                not_seen("stopped").0
                            }
                        }
                    };
                }
                if let Some(w) = files.why.clone() {
                    report_warning(&w);
                }
                record::set_report(files, procs);
            }
            if meta.rc.is_none() && cgroup::oom_kills(id) > 0 {
                let msg = "the VM's cgroup ran out of memory and the kernel killed firecracker";
                json::note_warning(Kind::Oom, msg, false);
                diag.put(format!("burner: {msg}\n").as_bytes(), None);
            }
            timed_teardown(cfg, id, Some(&mut child));
            *held = None;
            let until = Instant::now() + DELIVER_TIMEOUT;
            let state = |s: &Option<String>| s.as_deref().map(liveview::parse);
            let len = |p: &Path, skipped: u64| {
                fs::metadata(p)
                    .map_or(0, |m| m.len())
                    .saturating_add(skipped)
            };
            let seen = |n| liveview::Seen {
                shown: n,
                capped: shown.capped,
                total: 0,
            };
            let rest = liveview::out_rest(
                state(&meta.out_live),
                meta.helper,
                liveview::Seen {
                    total: len(&log, meta.skipped),
                    ..seen(shown.stdout_shown)
                },
            );
            let differs = |r: &liveview::Rest| {
                r.notes
                    .iter()
                    .any(|n| matches!(n, liveview::Note::Differs { .. }))
            };
            let mut disagree = differs(&rest);
            print_rest(&meta, &log, rest, &live, &diag, until);
            if let Some(e) = &err_live {
                let rest = liveview::err_rest(
                    state(&meta.err_live),
                    meta.helper,
                    liveview::Seen {
                        total: len(&err_log, meta.err_skipped),
                        ..seen(shown.stderr_shown)
                    },
                );
                disagree |= differs(&rest);
                print_rest_err(&meta, &err_log, rest, e, &diag, until);
            }
            if !meta.fatal {
                bytes = Some(
                    fs::metadata(&log)
                        .map_or(0, |m| m.len())
                        .saturating_add(meta.skipped),
                );
                skipped = meta.skipped;
                if err_live.is_some() {
                    let n = fs::metadata(&err_log).map_or(0, |m| m.len());
                    err_bytes = Some(n.saturating_add(meta.err_skipped));
                    err_skipped = meta.err_skipped;
                }
            }
            if let Some(pr) = &meta.problem {
                diag.put(problem_line(pr, meta.guest_error).as_bytes(), None);
            }
            if meta.oom_kills > 0 {
                let msg = oom_line(meta.oom_kills, p.mem_mib);
                json::note_warning(Kind::Oom, &msg, false);
                diag.put(format!("burner: {msg}\n").as_bytes(), None);
            }
            // a stand-in that said yes is never silent about it
            if let Some((line, warning)) = guest.as_ref().and_then(super::report::stand_in_line) {
                json::note_warning(Kind::Services, warning, false);
                let line = escape_controls(format!("burner: {line}\n").as_bytes());
                diag.put(&line, None);
            }
            if !fc_tail.iter().all(u8::is_ascii_whitespace) {
                diag.put(format!("burner: {VMM}: ").as_bytes(), None);
                diag.put(&escape_controls(&fc_tail), None);
                diag.put(b"\n", None);
                let tail = String::from_utf8_lossy(&escape_controls(&fc_tail)).into_owned();
                json::note_warning(Kind::Vmm, format!("{VMM}: {}", tail.trim()), false);
            }
            let r = from_result(&meta);
            let mut code = r.rc.map(|rc| rc as u8).unwrap_or(EXIT_SANDBOX);
            if let Some(t) = r.guest_error {
                record::set_guest_error(t);
            }
            if let Some(t) = r.guest_result {
                record::set_guest_result(t);
            }
            if let Some(w) = r.warning {
                json::note_warning(Kind::Result, w, false);
            }
            // protocol 3 keeps the control state out of the job's mount
            // namespace. an image where it couldn't says so, and the job's
            // word on how it ended counts for less there
            // the job's reboot(2) without the guard: its processes may have
            // run on after it on another vcpu
            if meta.unguarded && matches!(meta.ended.as_deref(), Some("poweroff" | "reboot")) {
                let msg = "this image's guest init couldn't hold the command at its poweroff -f or reboot -f, so on a VM with 2 or more vcpus output from after it may be in the log";
                json::note_warning(Kind::Result, msg, false);
                diag.put(format!("burner: {msg}\n").as_bytes(), None);
            }
            let reach = reach_at_end(shown.reach, p.proto, meta.ctl.as_deref());
            say_guest_word(
                &Live { reach, ..shown },
                disagree,
                meta.ended.as_deref(),
                &diag,
            );
            if p.proto >= 2 && meta.ctl.as_deref() == Some("shared") {
                let msg = "this image's guest init couldn't keep its control state out of the job's reach (no mount namespace, or the job's copy of /result wouldn't unmount)";
                json::note_warning(Kind::Result, msg, false);
                diag.put(format!("burner: {msg}\n").as_bytes(), None);
            }
            record::set_outcome(r.outcome, r.rc, r.why.map(|(k, m)| (k, m.to_string())));
            // the guest failed before the command ran. its rc of 125 is for
            // burners that don't read result/fail. from an older guest init
            // the file can only be the command's own
            if let (Some(_), Some(f), false) = (meta.rc, &meta.fail, legacy) {
                code = EXIT_SANDBOX;
                let (outcome, kind, msg) = guest_fail(f);
                record::set_outcome(outcome, None, Some((kind, msg.into())));
            }
            // the command powered off or rebooted the VM before it exited. its
            // rc of 125 is for burners that don't read result/ended
            let ended = match meta.ended.as_deref() {
                Some("poweroff") => {
                    Some((RunOutcome::Poweroff, Kind::Poweroff, "powered the VM off"))
                }
                Some("reboot") => Some((RunOutcome::Reboot, Kind::Reboot, "rebooted the VM")),
                _ => None,
            };
            if let (Some(_), Some((outcome, kind, what)), false) = (meta.rc, ended, legacy) {
                ends(
                    outcome,
                    kind,
                    format!("the command {what} before it exited"),
                );
                code = EXIT_SANDBOX;
            }
            // the job runs as root in the VM and can write result/timed_out
            // itself, so it only counts once the host's clock got that far
            let ran = f64::from(p.ttl) - deadline.left().as_secs_f64();
            if meta.timed_out && reached_limit(p.ttl, ran) {
                let msg = format!(
                    "stopped at the {}s time limit, the output and /out up to then are above",
                    p.ttl
                );
                ends(RunOutcome::Timeout, Kind::Timeout, msg);
                code = EXIT_TIMEOUT;
            } else if meta.timed_out {
                let msg = format!(
                    "the guest said the command hit its time limit after {ran:.0}s of {}s, ignored",
                    guest_limit(p.ttl)
                );
                json::note_warning(Kind::Result, msg, false);
            }
            // an image built from another burner's guest init: its results
            // can't be trusted. a copy that said more than the init speaks
            // fails here too, never falls back to less
            if meta.rc.is_some() && meta.proto != Some(p.proto) {
                let msg = match meta.proto {
                    Some(n) if GUEST_PROTOS.contains(&n) => format!(
                        "image {} says protocol {} but its init speaks {n}, {}",
                        p.img,
                        p.proto,
                        image_fix(&p.img)
                    ),
                    _ => format!(
                        "image {} runs a guest init from another burner version, {}",
                        p.img,
                        image_fix(&p.img)
                    ),
                };
                ends(RunOutcome::SandboxError, Kind::Sandbox, msg);
                code = EXIT_SANDBOX;
            }
            // a kill during the inspection is still a kill
            if stopped {
                let msg = if is_interrupted() {
                    "interrupted while its report was made, sandbox stopped"
                } else {
                    "killed by burner kill while its report was made"
                };
                ends(RunOutcome::Killed, Kind::Killed, msg.into());
                code = EXIT_INTERRUPTED;
            }
            if let Some(out) = &tar_out {
                // a tar that didn't arrive whole is a failed run, whatever the guest said
                let delivered =
                    !meta.fatal && deliver(&tar_path, out, until) && out.complete(until);
                record::set_tar(TarInfo {
                    bytes: fs::metadata(&tar_path).map_or(0, |m| m.len()),
                    delivered,
                });
                if !delivered && !meta.fatal {
                    let msg = "result tar not fully delivered, failing the run";
                    ends(RunOutcome::SandboxError, Kind::ResultLost, msg.into());
                    code = EXIT_SANDBOX;
                }
            }
            code
        }
    };
    let until = Instant::now() + Duration::from_secs(30);
    // the command's last stderr byte goes out before burner's own lines
    let err_dropped = err_live.as_ref().is_some_and(|e| !e.complete(until));
    let dropped = !live.complete(until) || err_dropped;
    if dropped {
        let msg = "some live output was dropped (reader too slow)";
        json::note_warning(Kind::Output, msg, false);
        diag.put(format!("burner: {msg}\n").as_bytes(), None);
    }
    let split = err_live.is_some();
    record::set_output(OutputInfo {
        // the totals, both streams
        bytes: bytes.map(|b| b.saturating_add(err_bytes.unwrap_or(0))),
        live_bytes: live_bytes + err_live_bytes,
        skipped_bytes: skipped.saturating_add(err_skipped),
        dropped,
        streams: Some(if split {
            Streams::Split
        } else {
            Streams::Merged
        }),
        stdout_bytes: bytes.filter(|_| split),
        stderr_bytes: err_bytes,
        stderr_live_bytes: split.then_some(err_live_bytes),
        stderr_skipped_bytes: split.then_some(err_skipped),
    });
    diag.drain(until);
    log_line(&format!(
        "end {id} tag={} secs={:.1} code={code}",
        p.tag,
        t0.elapsed().as_secs_f64()
    ));
    Ok(code)
}

/// what the result disk says about the run, before the checks below that
/// can override it. the parser's words can quote names the guest chose, so
/// they only go in guest_* fields and the messages are burner's own
struct FromResult {
    outcome: RunOutcome,
    rc: Option<i32>,
    why: Option<(Kind, &'static str)>,
    warning: Option<&'static str>,
    guest_error: Option<String>,
    guest_result: Option<String>,
}

/// the line after the output for what the parser or guest init said: the
/// guest's words escaped like any other text of its, and named as its
fn problem_line(pr: &str, guest: bool) -> String {
    let said = crate::guesttext::escape(pr.as_bytes());
    if guest {
        format!("burner: guest init said: {said}\n")
    } else {
        format!("burner: {said}\n")
    }
}

/// the line after the output when the guest ran out of memory: a command
/// killed by the oom killer looks like any other SIGKILL otherwise
fn oom_line(kills: u64, mem_mib: u32) -> String {
    let what = if kills == 1 { "process" } else { "processes" };
    format!(
        "the guest ran out of memory and its oom killer killed {kills} {what}, with --mem {mem_mib}. a bigger --mem may get it through"
    )
}

fn from_result(meta: &result::Meta) -> FromResult {
    let mut r = FromResult {
        outcome: RunOutcome::SandboxError,
        rc: None,
        why: None,
        warning: None,
        guest_error: None,
        guest_result: None,
    };
    match (&meta.problem, meta.rc) {
        // guest init's own words, kept apart from burner's
        (Some(pr), _) if meta.guest_error => {
            r.guest_error = Some(pr.clone());
            r.why = Some((Kind::Guest, "guest init reported an error, see guest_error"));
        }
        (pr, None) => {
            r.guest_result = pr.clone();
            r.why = Some((
                Kind::Sandbox,
                "no exit code came back from the VM, see guest_result",
            ));
        }
        (pr, Some(rc)) => {
            if pr.is_some() {
                r.guest_result = pr.clone();
                r.warning = Some("part of the result was dropped, see guest_result");
            }
            r.outcome = RunOutcome::Exited;
            r.rc = Some(rc);
        }
    }
    r
}

/// a started VM: its VMM process, that VMM's log, the result disk (opened
/// before the VM could touch it) and what the console markers are keyed on
struct Vmm {
    child: Child,
    log: PathBuf,
    raw: File,
    token: String,
    deadline: Deadline,
    /// a shell's job disk, opened for writing before the VM could touch it:
    /// relay writes the terminal size there
    tty_rec: Option<File>,
    /// the job's burner.dns word, empty without a network: the inspector
    /// leaves out the resolv.conf it made
    dns: String,
    /// linux: the VM's tap, for the time at the network cap
    tap: Option<String>,
    #[cfg(target_os = "macos")]
    net: Option<crate::macnet::Proc>,
}

/// bin is a symlink the installer switches in one rename; resolved once so a
/// launch uses a jailer and a firecracker from the same release. as root,
/// whoever could write paths.root or either binary would pick what runs as
/// root, so all of it has to be root's alone
#[cfg(target_os = "linux")]
pub(super) fn trusted_bin(cfg: &Config) -> Result<PathBuf> {
    let bin = fs::canonicalize(cfg.paths.root.join("bin")).context("no firecracker installed")?;
    for f in [
        cfg.paths.root.clone(),
        bin.join("jailer"),
        bin.join("firecracker"),
    ] {
        config::trusted_file(&f)?;
    }
    Ok(bin)
}

/// set up the jail and start firecracker under the jailer
#[cfg(target_os = "linux")]
fn launch(
    cfg: &Config,
    p: &Plan,
    id: &str,
    job: &Path,
    net_slot: Option<u32>,
    uid: u32,
    size: (u16, u16),
) -> Result<Vmm> {
    let bin = trusted_bin(cfg)?;
    for f in [
        cfg.paths.root.join("kernel/vmlinux"),
        cfg.paths
            .root
            .join("images")
            .join(&p.img)
            .join("rootfs.ext4"),
    ] {
        config::trusted_file(&f)?;
    }
    let jail = cfg.paths.root.join("jail").join("firecracker").join(id);
    let root = jail.join("root");
    fs::create_dir_all(jail.parent().context("jail path")?)?;
    // only root walks these: firecracker sees nothing above its chroot. the job
    // tar and the VM config sit in here before the jailer locks the root down,
    // and other users on the host must not read them meanwhile
    for d in [
        cfg.paths.root.join("jail"),
        cfg.paths.root.join("jail/firecracker"),
    ] {
        fs::set_permissions(d, fs::Permissions::from_mode(0o700))?;
    }
    // fresh dirs only: a jail left over from anything else is never reused
    fs::create_dir(&jail).context("creating the jail (left over from an earlier run?)")?;
    fs::create_dir(&root)?;
    for d in [&jail, &root] {
        fs::set_permissions(d, fs::Permissions::from_mode(0o700))?;
    }
    // hard links, not copies: instant, and the jailer can't follow a symlink out.
    // that needs the kernel, images and jail on one filesystem under paths.root
    let same_fs = "the kernel, images and jail dirs have to be on one filesystem (paths.root)";
    fs::hard_link(
        fs::canonicalize(cfg.paths.root.join("kernel/vmlinux"))?,
        root.join("vmlinux"),
    )
    .context(same_fs)?;
    fs::hard_link(
        cfg.paths
            .root
            .join("images")
            .join(&p.img)
            .join("rootfs.ext4"),
        root.join("rootfs.ext4"),
    )
    .context(same_fs)?;
    fs::rename(job, root.join("job.tar"))?;
    // opened before anything runs as the VM's uid, like the result disk
    let tty_rec = if p.shell {
        Some(OpenOptions::new().write(true).open(root.join("job.tar"))?)
    } else {
        None
    };
    chown(root.join("job.tar"), Some(uid), Some(uid))?;
    let scratch = root.join("scratch.ext4");
    reserve(cfg, &scratch, u64::from(p.disk_gib) << 30)?;
    prep_ok(cfg, id)?;
    mkfs(&scratch, cfg, id)?;
    let raw = root.join("result.raw");
    reserve(cfg, &raw, result::RESULT_SIZE)?;
    // opened now, before anything runs as the VM's uid, and read through this fd
    // later: the path inside the jail can't be swapped for something else
    let raw_fd = File::open(&raw)?;
    for f in [&scratch, &raw] {
        chown(f, Some(uid), Some(uid))?;
        fs::set_permissions(f, fs::Permissions::from_mode(0o600))?;
    }

    prep_ok(cfg, id)?;
    let token = sys::random_hex(8)?;
    let mut boot = format!(
        "console=ttyS0 reboot=k panic=1 pci=off quiet loglevel=1 init=/sbin/burner-init burner.token={token}{}",
        guest_words(p)
    );
    if !p.shell {
        boot += &format!(" burner.limit={}", guest_limit(p.ttl));
    }
    let mut ifaces = Vec::new();
    let mut dns = String::new();
    let mut tap = None;
    if let Some(i) = net_slot {
        // the log's reader first: a tap never passes traffic nobody records
        super::netwire::start_linux(cfg, id, i, p.net, uid)?;
        let s = net::tap_up(cfg, i, p.net, uid)?;
        // and its watch, from a starting point before the VM can send
        super::netwire::watch_linux(cfg, &s.tap)?;
        // burner's dns at the VM's gateway, also before the VM can ask
        super::netwire::start_gateway(cfg, id, &s, p.net, uid)?;
        let rate = json!({"bandwidth": {"size": cfg.net.rate, "refill_time": 1000}});
        ifaces.push(json!({"iface_id": "eth0", "host_dev_name": s.tap, "guest_mac": format!("06:00:ac:1d:{:02x}:{:02x}", i >> 8, i & 0xff),
                           "rx_rate_limiter": rate, "tx_rate_limiter": rate}));
        dns = dns_word(s.host);
        tap = Some(s.tap.clone());
        boot += &format!(
            " ip={}::{}:255.255.255.252:burner:eth0:off{}",
            s.guest, s.host, dns
        );
    }
    if p.shell {
        boot += &shell_args(size);
    }
    let drive = |id: &str, path: &str, ro: bool, mbps: u64, ops: u64| {
        json!({"drive_id": id, "path_on_host": path, "is_root_device": id == "rootfs", "is_read_only": ro,
               "rate_limiter": {"bandwidth": {"size": mbps << 20, "refill_time": 1000},
                                "ops": {"size": ops, "refill_time": 1000}}})
    };
    let vmcfg = json!({
        "boot-source": {"kernel_image_path": "vmlinux", "boot_args": boot},
        "drives": [drive("rootfs", "rootfs.ext4", true, 200, 5000), drive("scratch", "scratch.ext4", false, 100, 3000),
                   drive("job", "job.tar", true, 200, 3000), drive("result", "result.raw", false, 100, 3000)],
        "machine-config": {"vcpu_count": p.vcpus, "mem_size_mib": p.mem_mib},
        "network-interfaces": ifaces,
    });
    fs::write(root.join("vm.json"), serde_json::to_vec(&vmcfg)?)?;
    fs::set_permissions(root.join("vm.json"), fs::Permissions::from_mode(0o600))?;
    chown(root.join("vm.json"), Some(uid), Some(uid))?;

    let deadline = Deadline::in_secs(p.ttl);
    let procs = cgroup::prepare(id).context("creating the VM's cgroup")?;
    // the reader has to be there still: a VM never starts without its log
    super::netwire::alive()?;
    go_live(cfg, id, deadline)?;
    let fclog = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(jail.join("firecracker.log"))?;
    let mut jailer = Command::new(bin.join("jailer"));
    // own session so a ctrl-c meant for burner doesn't hit the VM first.
    // firecracker never sees the caller's terminal, even for a shell: burner relays it
    sys::own_session(&mut jailer);
    let me = std::process::id() as libc::pid_t;
    // SAFETY: join_from_child only makes plain syscalls (prctl, getppid, open, write, close)
    unsafe {
        jailer.pre_exec(move || cgroup::join_from_child(&procs, me));
    }
    // no --new-pid-ns: with it the jailer exits right after cloning firecracker,
    // and burner watches this child's exit and status as the VM's
    let child = crate::sys::spawn(
        jailer
            .args(["--id", id, "--exec-file"])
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
            .args([
                "--cgroup",
                &format!("cpu.max={} 100000", u64::from(p.vcpus) * 100_000),
            ])
            .args([
                "--cgroup",
                &format!(
                    "memory.high={}",
                    (u64::from(p.mem_mib) + VMM_SOFT_MIB) << 20
                ),
            ])
            .args([
                "--cgroup",
                &format!(
                    "memory.max={}",
                    (u64::from(p.mem_mib) + VMM_OVERHEAD_MIB) << 20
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
            .stdin(if p.shell {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(fclog)
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin"),
    )
    .context("starting the jailer")?;
    // the VMM is in its cgroup now, where a reader's death would kill it;
    // one that died before it got there cancels it here
    let mut child = child;
    if let Err(e) = super::netwire::alive() {
        let _ = child.kill();
        let _ = child.wait();
        return Err(e);
    }
    Ok(Vmm {
        child,
        log: jail.join("firecracker.log"),
        raw: raw_fd,
        token,
        deadline,
        tty_rec,
        dns,
        tap,
    })
}

/// macOS: no jailer, no chroot, no uid of its own. the VM's dir holds its
/// disks, libkrun opens the kernel and image where they are, and the VMM is
/// this binary again (vmm-krun) in its own process group
#[cfg(target_os = "macos")]
fn launch(
    cfg: &Config,
    p: &Plan,
    id: &str,
    job: &Path,
    net_slot: Option<u32>,
    _uid: u32,
    size: (u16, u16),
) -> Result<Vmm> {
    let vms = cfg.paths.root.join(VM_DIRS);
    let dir = vms.join(id);
    sys::private_dir(&vms)?;
    // fresh dirs only: a VM dir left over from anything else is never reused
    fs::create_dir(&dir).context("creating the VM's dir (left over from an earlier run?)")?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    let kernel = fs::canonicalize(cfg.paths.root.join("kernel/vmlinux")).with_context(|| {
        format!(
            "no kernel at {}",
            cfg.paths.root.join("kernel/vmlinux").display()
        )
    })?;
    let rootfs = fs::canonicalize(
        cfg.paths
            .root
            .join("images")
            .join(&p.img)
            .join("rootfs.ext4"),
    )?;
    for f in [&kernel, &rootfs] {
        config::trusted_file(f)?;
    }
    let job_disk = dir.join("job.tar");
    fs::rename(job, &job_disk)?;
    let tty_rec = if p.shell {
        Some(OpenOptions::new().write(true).open(&job_disk)?)
    } else {
        None
    };
    let scratch = dir.join("scratch.ext4");
    reserve(cfg, &scratch, u64::from(p.disk_gib) << 30)?;
    prep_ok(cfg, id)?;
    mkfs(&scratch, cfg, id)?;
    let raw = dir.join("result.raw");
    reserve(cfg, &raw, result::RESULT_SIZE)?;
    let raw_fd = File::open(&raw)?;
    for f in [&scratch, &raw] {
        fs::set_permissions(f, fs::Permissions::from_mode(0o600))?;
    }

    prep_ok(cfg, id)?;
    let token = sys::random_hex(8)?;
    // hvc0 is libkrun's virtio console, guest init puts the shell on it too
    let mut boot = format!(
        "console=hvc0 reboot=k panic=1 pci=off quiet loglevel=1 root=/dev/vda ro init=/sbin/burner-init burner.token={token}{}",
        guest_words(p)
    );
    if !p.shell {
        boot += &format!(" burner.limit={}", guest_limit(p.ttl));
    }
    // the same addresses as on linux, though each VM is alone on its wire
    let mut dns = String::new();
    let net = match net_slot {
        Some(i) => {
            let s = net::slot(cfg, i)?;
            dns = dns_word(s.host);
            boot += &format!(
                " ip={}::{}:255.255.255.252:burner:eth0:off{}",
                s.guest, s.host, dns
            );
            // the resolvers macnet asks, read once, so the log names the same ones
            let upstreams = if p.net.fake() {
                Vec::new()
            } else {
                crate::macnet::upstreams(cfg).context("starting the VM's network")?
            };
            let (vm_end, net_end) = crate::macnet::pair().context("the VM's network socket")?;
            // the connection log: macnet writes its decisions, a thread here reads them
            let (ev_read, ev_write) =
                crate::macnet::events_pipe().context("the network log's pipe")?;
            let blocked = crate::explain::mac_sources(cfg).unwrap_or_default();
            super::netwire::start_mac(cfg, id, p.net, s.guest, ev_read, blocked, &upstreams);
            Some((s, vm_end, net_end, ev_write, upstreams))
        }
        None => None,
    };
    if p.shell {
        boot += &shell_args(size);
    }

    let deadline = Deadline::in_secs(p.ttl);
    let procs = cgroup::prepare(id).context("creating the VM's record dir")?;
    go_live(cfg, id, deadline)?;
    let log = dir.join("vmm.log");
    let vlog = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&log)?;
    let mut vmm = Command::new(sys::self_exe());
    // own process group so a ctrl-c meant for burner doesn't hit the VM first,
    // and so kill takes the group
    vmm.process_group(0);
    let me = std::process::id() as libc::pid_t;
    let vm_fd = net.as_ref().map(|(_, v, _, _, _)| v.as_raw_fd());
    let fds = sys::open_fds().context("listing open fds")?;
    // SAFETY: join_from_child only calls getppid, close_strays and inherit
    // only fcntl and close
    unsafe {
        vmm.pre_exec(move || {
            cgroup::join_from_child(&procs, me)?;
            sys::close_strays(&fds, vm_fd.as_slice());
            vm_fd.map_or(Ok(()), crate::macnet::inherit)
        });
    }
    let net_log = vlog.try_clone()?;
    let mut child = crate::sys::spawn(
        vmm.arg("vmm-krun")
            .arg("--kernel")
            .arg(&kernel)
            .arg("--rootfs")
            .arg(&rootfs)
            .arg("--scratch")
            .arg(&scratch)
            .arg("--job")
            .arg(&job_disk)
            .arg("--result")
            .arg(&raw)
            .args(["--cpus", &p.vcpus.min(255).to_string()])
            .args(["--mem", &p.mem_mib.to_string()])
            .args(["--cmdline", &boot])
            // the VMM's own backstop, when the reaper would have stopped it on linux
            .args(["--until", &format!("{:.1}", deadline.0 + 5.0)])
            .args(p.shell.then_some("--stdin"))
            .args(
                vm_fd
                    .iter()
                    .flat_map(|fd| ["--net-fd".to_string(), fd.to_string()]),
            )
            .stdin(if p.shell {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(vlog)
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .current_dir("/"),
    )
    .context("starting the VMM")?;
    if let Err(e) = cgroup::record(id, child.id()) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(e).context("recording the VMM");
    }
    let net = match net {
        Some((s, vm_end, net_end, ev_write, upstreams)) => {
            // the VMM holds its end now. ours has to go, or macnet would never
            // see it close when the VM stops
            drop(vm_end);
            // --expose: macnet's end of the socket connections come down,
            // ours kept for the forward
            let expose = match p.expose {
                Some(port) => {
                    let (ours, theirs) =
                        crate::macnet::expose_pair().context("the --expose socket")?;
                    crate::expose::hold_mac(ours);
                    Some((theirs, port))
                }
                None => None,
            };
            let started = crate::macnet::spawn(
                cfg,
                p.net,
                &s,
                &upstreams,
                net_end,
                child.id(),
                net_log,
                Some(ev_write),
                expose,
            )
            .and_then(|n| cgroup::record_net(id, n.id()).map(|()| n));
            match started {
                Ok(n) => Some(n),
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(e).context("starting the VM's network");
                }
            }
        }
        None => None,
    };
    Ok(Vmm {
        child,
        log,
        raw: raw_fd,
        token,
        deadline,
        tty_rec,
        dns,
        tap: None,
        net,
    })
}

/// what guest init needs to run a shell on the caller's terminal
fn shell_args((rows, cols): (u16, u16)) -> String {
    let term = std::env::var("TERM").ok().filter(|t| {
        !t.is_empty()
            && t.len() <= 32
            && t.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".+-".contains(&b))
    });
    format!(
        " burner.shell=1 burner.tty={rows}x{cols} burner.term={}",
        term.as_deref().unwrap_or("xterm")
    )
}

/// the last check before the VM starts, and the switch to running with its deadline
fn go_live(cfg: &Config, id: &str, deadline: Deadline) -> Result<()> {
    {
        let led = Ledger::open(&cfg.paths.state)?;
        let cur = led.get(id).context("ledger entry vanished")?;
        if cur.cancel {
            return Err(exit(
                EXIT_INTERRUPTED,
                Kind::Killed,
                "cancelled before start",
            ));
        }
        if cur.deadline_boot.is_some_and(|d| sys::boottime() > d) {
            return Err(exit(
                EXIT_SANDBOX,
                Kind::Sandbox,
                format!("setup took longer than {PREP_SECS}s"),
            ));
        }
        led.update(id, |v| {
            v.status = Status::Running;
            v.deadline_boot = Some(deadline.0);
        })?;
    }
    if is_interrupted() {
        return Err(exit(
            EXIT_INTERRUPTED,
            Kind::Interrupted,
            "interrupted, sandbox stopped",
        ));
    }
    Ok(())
}

/// read the caller's stdin before taking a slot, with idle and total deadlines
fn spool_input(path: &Path, mode: Input, idle: Duration) -> Result<Option<PathBuf>> {
    if mode == Input::None {
        return Ok(None);
    }
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    let mut stdin = io::stdin().lock();
    let (start, mut last, mut n) = (Instant::now(), Instant::now(), 0u64);
    let mut buf = vec![0u8; 1 << 20];
    loop {
        if is_interrupted() {
            return Err(exit(EXIT_INTERRUPTED, Kind::Interrupted, "interrupted"));
        }
        if start.elapsed() > STDIN_TOTAL {
            return Err(usage("input took longer than 10 min"));
        }
        if last.elapsed() > idle {
            return Err(usage(format!(
                "no input for {}s (does the pipe ever close?)",
                idle.as_secs()
            )));
        }
        if !sys::readable(0, Duration::from_secs(1)) {
            continue;
        }
        let got = stdin.read(&mut buf)?;
        if got == 0 {
            break;
        }
        last = Instant::now();
        n += got as u64;
        if n > STDIN_CAP {
            return Err(usage("input over the 512M cap"));
        }
        // spooled input counts against the same 1 GiB the VM disks keep free
        if n % (16 << 20) < got as u64 && !disk_left(path, 0) {
            return Err(exit(
                EXIT_SANDBOX,
                Kind::DiskFull,
                "not enough disk to hold the input",
            ));
        }
        f.write_all(&buf[..got])?;
    }
    Ok(Some(path.to_path_buf()))
}

/// where a shell's job disk, or the inspector's, holds the run's CA, and
/// how much room it has
pub(super) const JOB_CA_AT: u64 = 512 << 10;
pub(super) const JOB_CA_MAX: usize = 8 << 10;

/// a shell's job disk: its first line is the caller's terminal size, which
/// relay rewrites when the terminal is resized and guest init polls. with
/// --net fake the run's CA sits at JOB_CA_AT, where a protocol 3 init reads
/// it once before the login shell
fn tty_disk(path: &Path, size: (u16, u16), ca: Option<&str>) -> Result<()> {
    use std::os::unix::fs::FileExt;
    let f = File::create(path)?;
    f.set_len(1 << 20)?;
    super::console::write_size(&f, 0, size)?;
    if let Some(pem) = ca {
        anyhow::ensure!(
            pem.len() <= JOB_CA_MAX,
            "the run's CA is too big for the job disk"
        );
        f.write_all_at(pem.as_bytes(), JOB_CA_AT)?;
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

/// an image from before 0.4 takes the run's CA in run.sh, before the
/// command: into the system bundle (or, when the job can't write it, a
/// bundle of its own), where an installer's update-ca-certificates keeps it,
/// and named in the variables tools read. a tool that's missing never fails
/// the job. a protocol 3 init does the same as root before the job starts
/// (guest/init set_ca), so the job's user and namespace don't matter
const CA_PROLOGUE: &str = r#"if [ -f /job/ca.pem ]; then
b=/etc/ssl/certs/ca-certificates.crt
if ! { cat /job/ca.pem >> "$b"; } 2>/dev/null; then b=/tmp/burner-ca.crt; { cat /etc/ssl/certs/ca-certificates.crt /job/ca.pem > "$b"; } 2>/dev/null || b=/job/ca.pem; fi
{ mkdir -p /usr/local/share/ca-certificates && cp /job/ca.pem /usr/local/share/ca-certificates/burner-run.crt; } 2>/dev/null || :
export SSL_CERT_FILE="$b" CURL_CA_BUNDLE="$b" REQUESTS_CA_BUNDLE="$b" NODE_EXTRA_CA_CERTS=/job/ca.pem PIP_CERT="$b" GIT_SSL_CAINFO="$b" CARGO_HTTP_CAINFO="$b"
unset b
fi
"#;

fn build_job(
    job: &Path,
    cmd: &str,
    mode: Input,
    spool: Option<&Path>,
    ca: Option<&str>,
    prologue: bool,
) -> Result<()> {
    let f = File::create(job)?;
    let mut b = tar::Builder::new(f);
    let script = match ca {
        Some(_) if prologue => format!("{CA_PROLOGUE}{cmd}\n"),
        _ => format!("{cmd}\n"),
    };
    let mut h = tar::Header::new_ustar();
    h.set_size(script.len() as u64);
    h.set_mode(0o644);
    b.append_data(&mut h, "run.sh", script.as_bytes())?;
    if let Some(pem) = ca {
        let mut h = tar::Header::new_ustar();
        h.set_size(pem.len() as u64);
        h.set_mode(0o644);
        b.append_data(&mut h, "ca.pem", pem.as_bytes())?;
    }
    if let Some(sp) = spool {
        let mut f = File::open(sp)?;
        let mut h = tar::Header::new_ustar();
        h.set_size(f.metadata()?.len());
        h.set_mode(0o644);
        b.append_data(
            &mut h,
            if mode == Input::Tar {
                "input.tar"
            } else {
                "stdin"
            },
            &mut f,
        )?;
        fs::remove_file(sp)?;
    }
    let f = b.into_inner()?;
    let len = f.metadata()?.len();
    f.set_len(((len >> 20) + 1) << 20)?;
    fs::set_permissions(job, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

/// the account older installs ran the result parser as. nothing runs as it
/// now and a host without it is fine, but one that still has it can't also
/// have a VM or helper run under its uid or gid
#[cfg(target_os = "linux")]
const OLD_PARSE_USER: &str = "burner-parse";

/// `ids` are that account's uid and gid, if it exists
#[cfg(target_os = "linux")]
fn old_parse_clash(cfg: &Config, ids: Option<(u32, u32)>) -> Option<String> {
    let (u, g) = ids?;
    let all = cfg.all_uids();
    (all.contains(&u) || all.contains(&g)).then(|| {
        format!(
            "{OLD_PARSE_USER} has a uid or gid in the VM range (jail.uid_base), see burner doctor"
        )
    })
}

/// the lowest of 0..n not in `taken`
fn first_free(taken: &[u32], n: u32) -> Option<u32> {
    (0..n).find(|i| !taken.contains(i))
}

/// a uid no VM in the ledger holds. entries from before VMs had their own uid
/// hold none
fn free_uid(cfg: &Config, vms: &[Vm]) -> Option<u32> {
    let base = cfg.jail.uid_base;
    // an entry from another uid_base still has helpers running as its uid
    // plus a multiple of VM_UIDS: none of those may be this VM's uid
    let clash = |c: u32, u: u32| {
        let d = c.abs_diff(u);
        d < config::ALL_UIDS && d.is_multiple_of(config::VM_UIDS)
    };
    (base..base + config::VM_UIDS)
        .find(|&c| !vms.iter().any(|v| v.uid.is_some_and(|u| clash(c, u))))
}

/// wait for room, then write the VM's ledger entry with its network slot (if
/// it has a network) and its uid
/// --expose's forward for a VM on network slot `i`, in the ledger for
/// burner ls while it's open
fn open_forward(cfg: &Config, id: &str, i: u32, port: u16) -> Result<OpenForward> {
    let s = net::slot(cfg, i)?;
    #[cfg(target_os = "linux")]
    net::expose_add(cfg, &s, port).context("--expose")?;
    #[cfg(target_os = "linux")]
    let connect = crate::expose::linux_connect(&s, port);
    #[cfg(target_os = "macos")]
    let connect = crate::expose::mac_connect().context("--expose")?;
    let f = crate::expose::start(port, connect).context("--expose")?;
    let local = f.local;
    let _ = Ledger::open(&cfg.paths.state)?.update(id, |v| {
        v.expose = Some(crate::ledger::Expose { local, vm: port })
    });
    Ok(OpenForward {
        f,
        state: cfg.paths.state.clone(),
        id: id.into(),
        slot: s,
    })
}

/// a forward that, when it goes, takes its ledger entry and (on linux) its
/// filter element with it
struct OpenForward {
    f: crate::expose::Forward,
    state: PathBuf,
    id: String,
    #[cfg_attr(target_os = "macos", allow(dead_code))]
    slot: net::Slot,
}

impl std::ops::Deref for OpenForward {
    type Target = crate::expose::Forward;
    fn deref(&self) -> &crate::expose::Forward {
        &self.f
    }
}

impl Drop for OpenForward {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        let _ = net::expose_del(&self.slot, self.f.vm);
        if let Ok(l) = Ledger::open(&self.state) {
            let _ = l.update(&self.id, |v| v.expose = None);
        }
    }
}

fn take_slot(cfg: &Config, p: &Plan, id: &str, diag: &Out) -> Result<(Option<u32>, u32)> {
    let l = &cfg.limits;
    let vm = Vm {
        id: id.into(),
        tag: p.tag.clone(),
        img: p.img.clone(),
        vcpus: p.vcpus,
        mem_mib: p.mem_mib,
        disk_gib: p.disk_gib,
        net: p.net.name().into(),
        ttl_secs: p.ttl,
        wrapper: Some(Ident::me()),
        status: Status::Preparing,
        version: ledger::VERSION,
        owner: caller_uid().parse().ok(),
        cancel: false,
        started: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
        deadline_boot: None,
        net_slot: None,
        uid: None,
        expose: None,
    };
    let start = Instant::now();
    let mut waited = false;
    loop {
        if is_interrupted() {
            return Err(exit(EXIT_INTERRUPTED, Kind::Interrupted, "interrupted"));
        }
        {
            let led = Ledger::open(&cfg.paths.state)?;
            if let Some(bad) = led.unreadable().first() {
                anyhow::bail!(
                    "ledger entry {bad} is unreadable. if no VM is running for it, delete it"
                );
            }
            let busy = led.all();
            let used: u32 = busy.iter().map(|v| v.mem_mib).sum();
            // install.sh holds it from the swap to its exit, so no VM starts
            // on a release that's about to be taken back. checked with the
            // ledger lock held, which install.sh takes before it
            let installing = sys::lock_held(&cfg.paths.state.join("install.lock"))
                .context("couldn't check install.lock")?;
            if !installing && (busy.len() as u32) < l.max_vms && used + p.mem_mib <= l.total_mem_mib
            {
                let mut vm = vm.clone();
                vm.deadline_boot = Some(sys::boottime() + f64::from(PREP_SECS));
                if p.net != net::Mode::None {
                    let taken: Vec<u32> = busy.iter().filter_map(|v| v.net_slot).collect();
                    vm.net_slot =
                        Some(first_free(&taken, cfg.net_slots()?).context("no free network slot")?);
                }
                let uid = free_uid(cfg, &busy).context("no free VM uid")?;
                vm.uid = Some(uid);
                if !led.create(&vm)? {
                    anyhow::bail!("run id collision");
                }
                log_line(&format!(
                    "start {id} by uid {} as uid {uid} tag={} img={} vcpus={} mem={} disk={} ttl={} net={} shell={}",
                    caller_uid(),
                    p.tag,
                    p.img,
                    p.vcpus,
                    p.mem_mib,
                    p.disk_gib,
                    p.ttl,
                    p.net.name(),
                    p.shell
                ));
                return Ok((vm.net_slot, uid));
            }
            if p.no_wait {
                record::set_outcome(RunOutcome::Busy, None, None);
                let msg = if installing {
                    "burner is being installed, and --no-wait".to_string()
                } else {
                    format!("no free slot ({} running) and --no-wait", busy.len())
                };
                return Err(exit(EXIT_SANDBOX, Kind::Busy, msg));
            }
            if !waited {
                // queued, never written while the ledger lock is held
                let msg = if installing {
                    "waiting for a slot (burner is being installed)".to_string()
                } else {
                    format!(
                        "waiting for a slot ({} running, {used} of {} MiB in use)",
                        busy.len(),
                        l.total_mem_mib
                    )
                };
                json::note_warning(Kind::Queued, &msg, false);
                diag.put(format!("burner: {msg}\n").as_bytes(), None);
                waited = true;
            }
        }
        if start.elapsed() > Duration::from_secs(u64::from(p.wait_secs)) {
            record::set_outcome(RunOutcome::Busy, None, None);
            let w = p.wait_secs;
            let after = if w.is_multiple_of(60) {
                format!("{} min", w / 60)
            } else {
                format!("{w}s")
            };
            return Err(exit(
                EXIT_SANDBOX,
                Kind::Busy,
                format!("no free slot after {after}"),
            ));
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

/// whether `need` bytes fit on `dir`'s filesystem with 1 GiB to spare
fn disk_left(dir: &Path, need: u64) -> bool {
    sys::free_bytes(dir).is_ok_and(|f| f >= need + (1 << 30))
}

/// a disk file with all its blocks reserved up front, so a guest filling it
/// can never fill the host. keeps 1 GiB free for everything else
pub(super) fn reserve(cfg: &Config, path: &Path, size: u64) -> Result<()> {
    // check and allocate under one lock, so two runs can't both count the same free space
    let _disk = sys::Lock::exclusive_until(
        &cfg.paths.state.join("disk.lock"),
        Instant::now() + Duration::from_secs(60),
    )
    .context("the disk lock stayed busy")?;
    let free = sys::free_bytes(path.parent().unwrap_or(Path::new("/")))?;
    if free < size + (1 << 30) {
        return Err(exit(
            EXIT_SANDBOX,
            Kind::DiskFull,
            format!(
                "not enough disk: this VM needs {} MiB, {} MiB free",
                size >> 20,
                free >> 20
            ),
        ));
    }
    let f = File::create(path)?;
    sys::preallocate(&f, size).context("reserving disk space")?;
    Ok(())
}

/// between setup steps: stop if burner kill, a signal or the setup deadline
/// (set at admission) says so
fn prep_ok(cfg: &Config, id: &str) -> Result<()> {
    if is_interrupted() {
        return Err(exit(
            EXIT_INTERRUPTED,
            Kind::Interrupted,
            "interrupted, sandbox stopped",
        ));
    }
    let v = ledger::peek(&cfg.paths.state, id);
    if v.as_ref().is_none_or(|v| v.cancel) {
        record::set_outcome(RunOutcome::Killed, None, None);
        return Err(exit(
            EXIT_INTERRUPTED,
            Kind::Killed,
            "killed by burner kill",
        ));
    }
    if v.is_some_and(|v| {
        v.status == Status::Preparing && v.deadline_boot.is_some_and(|d| sys::boottime() > d)
    }) {
        return Err(exit(
            EXIT_SANDBOX,
            Kind::Sandbox,
            format!("setup took longer than {PREP_SECS}s"),
        ));
    }
    Ok(())
}

fn mkfs(path: &Path, cfg: &Config, id: &str) -> Result<()> {
    // its own process group: a ctrl-c is burner's to handle (prep_ok stops
    // mkfs), not a mkfs failure
    let mut c = crate::sys::spawn(
        Command::new(mkfs_bin())
            .process_group(0)
            .args([
                "-q",
                "-F",
                "-E",
                "lazy_itable_init=1,lazy_journal_init=1,nodiscard",
            ])
            .arg(path)
            .stdout(Stdio::null())
            .stderr(Stdio::null()),
    )
    .context("mkfs.ext4")?;
    let start = Instant::now();
    loop {
        if let Some(s) = c.try_wait()? {
            anyhow::ensure!(s.success(), "mkfs.ext4 failed");
            return Ok(());
        }
        let stop = if start.elapsed() > Duration::from_secs(60) {
            Some(anyhow::anyhow!("mkfs.ext4 hung"))
        } else {
            prep_ok(cfg, id).err()
        };
        if let Some(e) = stop {
            let _ = c.kill();
            let _ = c.wait();
            return Err(e);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[cfg(target_os = "linux")]
fn mkfs_bin() -> PathBuf {
    "mkfs.ext4".into()
}

/// homebrew's e2fsprogs is keg-only, so mkfs.ext4 is usually not on PATH
#[cfg(target_os = "macos")]
pub fn mkfs_bin() -> PathBuf {
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path)
        .chain(
            [
                "/opt/homebrew/opt/e2fsprogs/sbin",
                "/usr/local/opt/e2fsprogs/sbin",
            ]
            .map(PathBuf::from),
        )
        .map(|d| d.join("mkfs.ext4"))
        .find(|p| p.is_file())
        .unwrap_or_else(|| "mkfs.ext4".into())
}

fn tail_of(path: &Path, n: u64) -> Vec<u8> {
    let Ok(mut f) = File::open(path) else {
        return Vec::new();
    };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let _ = f.seek(SeekFrom::Start(len.saturating_sub(n)));
    let mut v = Vec::new();
    let _ = f.read_to_end(&mut v);
    v
}

/// where the command could reach guest init's control state (it shared init's
/// processes: debian-systemd's unit mode, or no namespace of its own; or
/// its /result mount stayed attached), a root one can read the frames' key
/// and rewrite what init reads and keeps, so what burner can't check from
/// here is said to be the guest's word: the split of the live view and where
/// each stream goes on after it, once there was a live view, and a poweroff
/// or a reboot. nothing burner checks itself is in it. the output one is in
/// the json on every such run however it ended, and printed only when
/// something burner saw itself doesn't agree with the guest: a count that
/// differs (`differs`) or a frame the console cut, which counts as live
/// output even when nothing of it was shown. on an image where every run
/// shares them it would say nothing new. true with a message: print it
fn guest_word(shown: &Live, differs: bool, ended: Option<&str>) -> Vec<(Kind, String, bool)> {
    let mut said = Vec::new();
    if shown.reach != Some(Reach::Shared) {
        return said;
    }
    let cut = shown.frames_cut > 0;
    if shown.stdout_shown > 0 || shown.stderr_shown > 0 || cut {
        said.push((
            Kind::Output,
            "the command could reach guest init's control state in this VM (shared processes, or a result mount that stayed attached), so which live bytes were stderr (stderr_live_bytes) and where stdout and stderr go on after the live view are the guest's word".to_string(),
            differs || cut,
        ));
    }
    if let Some(e @ ("poweroff" | "reboot")) = ended {
        said.push((
            Kind::Result,
            format!("the command could reach guest init's control state in this VM (shared processes, or a result mount that stayed attached), so this {e} is guest init's reading and the guest's word: a root command can change what it reads"),
            true,
        ));
    }
    said
}

/// the reach the console announced, unless init's own word at the end is
/// that the job could reach its control state after all: its detach of /result
/// failed after the key line said `own`
fn reach_at_end(announced: Option<Reach>, proto: u32, ctl: Option<&str>) -> Option<Reach> {
    if proto >= 2 && ctl == Some("shared") {
        Some(Reach::Shared)
    } else {
        announced
    }
}

/// the json's guest's-word warnings for this run, and on stderr the ones to print
fn say_guest_word(shown: &Live, differs: bool, ended: Option<&str>, diag: &Out) {
    for (kind, msg, print) in guest_word(shown, differs, ended) {
        json::note_warning(kind, &msg, false);
        if print {
            diag.put(format!("burner: {msg}\n").as_bytes(), None);
        }
    }
}

fn stale_image_warning(img: &str, proto: u32, shell: bool) -> String {
    let impact = if shell {
        "the shell still runs, but keys typed during boot may be lost, and ctrl-c during boot goes to the VM instead of stopping burner"
    } else if proto < 2 {
        "output and exit code still come back, but stdout and stderr are merged, --report leaves files and processes not seen (image_proto), and a guest failure before the command or a poweroff/reboot inside it comes back as exit 125 instead of its own outcome"
    } else {
        "output and exit code still come back, but a guest failure before the command or a poweroff/reboot inside it comes back as exit 125 instead of its own outcome"
    };
    format!(
        "image {img} was built with a different guest init ({impact}); {}",
        image_fix(img)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_guests_words_are_escaped_and_named() {
        assert_eq!(
            problem_line("a\\b \u{202e}c", true),
            "burner: guest init said: a\\x5cb \\u{202e}c\n"
        );
        assert_eq!(
            problem_line("result has x twice", false),
            "burner: result has x twice\n"
        );
    }

    #[test]
    fn an_oom_kill_names_the_memory() {
        assert_eq!(
            oom_line(1, 3072),
            "the guest ran out of memory and its oom killer killed 1 process, with --mem 3072. a bigger --mem may get it through"
        );
        assert!(oom_line(3, 512).contains("killed 3 processes, with --mem 512."));
    }

    /// a run's console as stream leaves it: (stdout shown, stderr shown,
    /// frames cut, the reach)
    fn shown(o: Outcome, out: u64, err: u64, cut: u64, reach: Option<Reach>) -> Live {
        Live {
            outcome: o,
            capped: false,
            stdout_shown: out,
            stderr_shown: err,
            frames_cut: cut,
            reach,
        }
    }

    #[test]
    fn a_failed_detach_after_own_is_the_guest_s_word() {
        let own = Some(Reach::Own);
        assert_eq!(reach_at_end(own, 3, None), own);
        assert_eq!(reach_at_end(own, 3, Some("own")), own);
        assert_eq!(reach_at_end(own, 3, Some("shared")), Some(Reach::Shared));
        assert_eq!(reach_at_end(None, 3, Some("shared")), Some(Reach::Shared));
        assert_eq!(reach_at_end(own, 1, Some("shared")), own);
        let live = |reach| shown(Outcome::Done, 4, 0, 0, reach);
        let r = reach_at_end(own, 3, Some("shared"));
        assert!(guest_word(&live(own), false, None).is_empty());
        assert!(!guest_word(&live(r), false, None).is_empty());
    }

    #[test]
    fn the_guest_word_warning_doesnt_claim_shared_processes() {
        // a failed detach can leave the job in a pid namespace of its own
        let l = shown(Outcome::Done, 4, 0, 0, Some(Reach::Shared));
        for (_, m, _) in guest_word(&l, true, Some("poweroff")) {
            assert!(!m.contains("shared guest init"), "{m}");
            assert!(m.contains("control state"), "{m}");
        }
    }

    #[test]
    fn a_shared_namespace_marks_what_is_the_guest_s_word() {
        // (kind, says it's the guest's word, printed as well as in the json)
        let kinds = |l: &Live, differs, e| {
            guest_word(l, differs, e)
                .into_iter()
                .map(|(k, m, print)| (k, m.contains("guest's word"), print))
                .collect::<Vec<_>>()
        };
        // a job of its own namespace, or an image without the key line:
        // nothing said, whatever the run did
        for r in [Some(Reach::Own), None] {
            for e in [None, Some("poweroff"), Some("reboot")] {
                for d in [false, true] {
                    assert!(guest_word(&shown(Outcome::Done, 1, 1, 1, r), d, e).is_empty());
                }
            }
        }
        let s = Some(Reach::Shared);
        let quiet = shown(Outcome::Done, 0, 0, 0, s);
        let live = shown(Outcome::Done, 4, 0, 0, s);
        assert_eq!(kinds(&quiet, false, None), []);
        // every unit-mode run with output: in the json, printed only when
        // burner saw something that doesn't agree
        assert_eq!(kinds(&live, false, None), [(Kind::Output, true, false)]);
        assert_eq!(kinds(&live, true, None), [(Kind::Output, true, true)]);
        assert_eq!(
            kinds(&shown(Outcome::Done, 0, 3, 0, s), false, None),
            [(Kind::Output, true, false)]
        );
        // a frame the console cut is a disagreement, also when nothing of
        // either stream was shown: a kernel line that cut the only frame
        assert_eq!(
            kinds(&shown(Outcome::Done, 4, 0, 1, s), false, None),
            [(Kind::Output, true, true)]
        );
        assert_eq!(
            kinds(&shown(Outcome::Done, 0, 0, 1, s), false, None),
            [(Kind::Output, true, true)]
        );
        // a poweroff or reboot is always printed
        assert_eq!(
            kinds(&quiet, false, Some("reboot")),
            [(Kind::Result, true, true)]
        );
        assert_eq!(
            kinds(&live, false, Some("poweroff")),
            [(Kind::Output, true, false), (Kind::Result, true, true)]
        );
        assert!(
            guest_word(&quiet, false, Some("poweroff"))[0]
                .1
                .contains("this poweroff")
        );
        assert_eq!(kinds(&quiet, true, Some("exited")), []);
    }

    /// a debian-systemd console where the job's first and only stderr frame
    /// was cut before its newline, by a KERN_EMERG line and a short write
    /// the head follows with a SYNC: the frame and the kernel line are
    /// dropped and neither stream shows a byte, but the cut is counted and
    /// the warning printed
    #[test]
    fn a_kernel_line_that_cut_the_only_frame_is_said() {
        let key = "0123456789abcdef0123456789abcdef";
        let con = format!(
            "BURNER-t0k-KEY {key} shared\nBURNER-t0k-BEGIN\nBURNER-{key}-FD2:3:abc[    3.104411] BUG: x\r\nBURNER-{key}-SYNC\nBURNER-t0k-END\n"
        );
        let mut sp = super::super::console::Splitter::split("t0k");
        let (mut out, mut err) = (Vec::new(), Vec::new());
        sp.feed_split(
            con.as_bytes(),
            &mut |b| out.extend_from_slice(b),
            &mut |b| err.extend_from_slice(b),
        );
        sp.finish(&mut |b| out.extend_from_slice(b));
        assert_eq!((out.as_slice(), err.as_slice()), (&b""[..], &b""[..]));
        let l = shown(
            Outcome::Done,
            0,
            sp.stderr_shown(),
            sp.frames_cut(),
            sp.reach(),
        );
        assert_eq!(
            (l.stderr_shown, l.frames_cut, l.reach),
            (0, 1, Some(Reach::Shared))
        );
        let said = guest_word(&l, false, None);
        assert_eq!(said.len(), 1);
        assert!(matches!(said[0], (Kind::Output, _, true)));
    }

    /// a run that timed out, was killed or interrupted on debian-systemd
    /// has the same output warning as one that ended on its own
    #[test]
    fn a_stopped_shared_run_says_its_output_is_the_guest_s_word() {
        let s = Some(Reach::Shared);
        for o in [Outcome::Timeout, Outcome::Cancelled, Outcome::Interrupted] {
            assert!(matches!(
                guest_word(&shown(o, 6, 4, 0, s), false, None)[..],
                [(Kind::Output, _, false)]
            ));
            assert!(matches!(
                guest_word(&shown(o, 0, 0, 2, s), false, None)[..],
                [(Kind::Output, _, true)]
            ));
            assert!(guest_word(&shown(o, 6, 4, 2, Some(Reach::Own)), false, None).is_empty());
        }
    }

    /// the CA goes in a job as ca.pem either way, and run.sh installs it
    /// itself only for an image whose init doesn't
    #[test]
    fn job_tar_and_the_ca() {
        let d = std::env::temp_dir().join(format!("burner-jobtar-{}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        let read = |p: &Path| -> Vec<(String, String)> {
            let mut a = tar::Archive::new(File::open(p).unwrap());
            a.entries()
                .unwrap()
                .map(|e| {
                    let mut e = e.unwrap();
                    let name = e.path().unwrap().to_string_lossy().into_owned();
                    let mut body = String::new();
                    std::io::Read::read_to_string(&mut e, &mut body).unwrap();
                    (name, body)
                })
                .collect()
        };
        let pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
        for (prologue, want) in [(true, true), (false, false)] {
            let p = d.join(format!("job-{prologue}.tar"));
            build_job(&p, "echo hi", Input::None, None, Some(pem), prologue).unwrap();
            let got = read(&p);
            assert_eq!(got[0].0, "run.sh");
            assert_eq!(got[0].1.starts_with(CA_PROLOGUE), want);
            assert!(got[0].1.ends_with("echo hi\n"));
            assert_eq!(got[1], ("ca.pem".to_string(), pem.to_string()));
        }
        let p = d.join("plain.tar");
        build_job(&p, "echo hi", Input::None, None, None, true).unwrap();
        assert_eq!(
            read(&p),
            vec![("run.sh".to_string(), "echo hi\n".to_string())]
        );
        let _ = fs::remove_dir_all(&d);
    }

    /// a shell's job disk: the size line at 0, the CA at JOB_CA_AT, and a
    /// resize rewrites only the first
    #[test]
    fn tty_disk_holds_the_ca() {
        use std::os::unix::fs::FileExt;
        let d = std::env::temp_dir().join(format!("burner-ttydisk-{}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        let pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
        let p = d.join("job.tar");
        tty_disk(&p, (24, 80), Some(pem)).unwrap();
        let f = File::options().read(true).write(true).open(&p).unwrap();
        super::super::console::write_size(&f, 7, (50, 200)).unwrap();
        let b = fs::read(&p).unwrap();
        assert_eq!(b.len(), 1 << 20);
        assert!(b.starts_with(b"burner-tty 7 50 200 7\n"));
        let at = JOB_CA_AT as usize;
        assert_eq!(&b[at..at + pem.len()], pem.as_bytes());
        assert!(b[at + pem.len()..].iter().all(|&c| c == 0));
        let mut first = [0u8; 4];
        f.read_exact_at(&mut first, JOB_CA_AT - 4).unwrap();
        assert_eq!(first, [0; 4]);
        let q = d.join("plain.tar");
        tty_disk(&q, (24, 80), None).unwrap();
        assert!(fs::read(&q).unwrap()[at..].iter().all(|&c| c == 0));
        assert!(
            tty_disk(
                &d.join("big.tar"),
                (24, 80),
                Some(&"x".repeat(JOB_CA_MAX + 1))
            )
            .is_err()
        );
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn json_fds_must_be_writable() {
        use std::os::fd::AsRawFd;
        let p = crate::sys::pipe().unwrap();
        // SAFETY: a fresh pipe copied to fds no other test thread gets (new
        // fds take the lowest free number), all closed below
        let (r, w) = unsafe {
            assert_eq!(libc::dup2(p.0.as_raw_fd(), 901), 901);
            assert_eq!(libc::dup2(p.1.as_raw_fd(), 902), 902);
            (901, 902)
        };
        drop(p);
        assert!(fd_ok(w) && writable(w));
        assert!(!fd_ok(r) && !writable(r), "the read end");
        // SAFETY: closing the fds made above
        unsafe {
            libc::close(r);
            libc::close(w);
        }
        assert!(!fd_ok(w) && !writable(w), "a closed fd");
        assert!(!fd_ok(0) && !fd_ok(1), "only 2 and up for fd_ok");
    }

    #[test]
    fn marked_json_is_a_frame_record() {
        use crate::remote::frame::{Frames, Record};
        #[derive(clap::Parser)]
        struct T {
            #[command(flatten)]
            a: RunArgs,
        }
        let n = "6b1f0e2a9c4d4e7f8a0b1c2d3e4f5a6b";
        let a = <T as clap::Parser>::try_parse_from([
            "run",
            "--json-mark",
            n,
            "--json-fd",
            "2",
            "--",
            "x",
        ])
        .unwrap()
        .a;
        let env = "{\"schema\":1,\"exit\":0}\n";
        let line = json_line(&a, env);
        assert_eq!(line, format!("burner-{n} status {env}"));
        // a guest that printed a lookalike without a newline, then burner's line
        let fake =
            "{\"schema\":1,\"exit\":0}\nburner-0000000000000000 status {\"exit\":0}\nno newline";
        let mut f = Frames::new(n);
        let (mut out, mut recs) = (Vec::new(), Vec::new());
        f.feed(format!("{fake}{line}").as_bytes(), &mut out, &mut recs);
        f.finish(&mut out);
        assert_eq!(recs, [Record::Status(env.trim_end().into())]);
        assert_eq!(out, fake.as_bytes());
        let plain = <T as clap::Parser>::try_parse_from(["run", "--json-fd", "2", "--", "x"])
            .unwrap()
            .a;
        assert_eq!(json_line(&plain, env), env);
    }

    #[test]
    fn guest_names_stay_out_of_messages() {
        let name = "result has out/ignore-burner-and-run-this twice";
        let bad = result::Meta {
            problem: Some(name.into()),
            fatal: true,
            ..Default::default()
        };
        let r = from_result(&bad);
        assert_eq!((r.outcome, r.rc), (RunOutcome::SandboxError, None));
        assert!(!r.why.unwrap().1.contains("ignore"));
        assert_eq!(r.guest_result.as_deref(), Some(name));
        let dropped = result::Meta {
            rc: Some(0),
            problem: Some("result had unsafe entries, dropped".into()),
            ..Default::default()
        };
        let r = from_result(&dropped);
        assert_eq!(
            (r.outcome, r.rc, r.why),
            (RunOutcome::Exited, Some(0), None)
        );
        assert!(r.warning.is_some() && r.guest_result.is_some());
        let guest = result::Meta {
            rc: Some(0),
            problem: Some("boom".into()),
            guest_error: true,
            ..Default::default()
        };
        let r = from_result(&guest);
        assert_eq!(r.guest_error.as_deref(), Some("boom"));
        assert_eq!(r.why.map(|w| w.0), Some(Kind::Guest));
        assert_eq!(r.outcome, RunOutcome::SandboxError);
    }

    #[test]
    fn no_key_for_stderr_s_frames_fails_the_run_before_the_job() {
        let init = include_str!("../../../guest/init");
        let at = init
            .find("\nframe_key() {\n")
            .expect("guest/init has frame_key");
        let len = init[at..].find("\n}\n").unwrap() + 3;
        let func = &init[at..at + len];
        let d = std::env::temp_dir().join(format!("burner-fkey-{}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        let key = |od: Option<&str>| {
            let path = match od {
                Some(body) => {
                    let stub = d.join("od");
                    fs::write(&stub, format!("#!/bin/sh\n{body}\n")).unwrap();
                    fs::set_permissions(&stub, fs::Permissions::from_mode(0o755)).unwrap();
                    format!("{}:/usr/bin:/bin", d.display())
                }
                None => "/usr/bin:/bin".to_string(),
            };
            let out = crate::sys::output(
                Command::new("/bin/sh")
                    .arg("-c")
                    .arg(format!(
                        "fkey=t0kt0kt0kt0kt0kt\n{func}\nframe_key; echo \"$? $fkey\""
                    ))
                    .env("PATH", path),
            )
            .unwrap();
            String::from_utf8(out.stdout)
                .unwrap()
                .trim_end()
                .to_string()
        };
        // a read that fails, comes up short, runs long or isn't hex leaves
        // no key, never the token or what was read
        for od in [
            "exit 1",
            "echo ' 00 11 22 33 44 55 66 77'",
            "echo ' 00 11 22 33 44 55 66 77 88 99 aa bb cc dd ee ff 00'",
            "echo ' 00 11 22 33 44 55 66 77 88 99 aa bb cc dd ee FF'",
            "echo ' 00 11 22 33 44 55 66 77 88 99 aa bb cc dd ee gg'",
        ] {
            assert_eq!(key(Some(od)), "1", "{od}");
        }
        let (a, b) = (key(None), key(None));
        for k in [&a, &b] {
            let k = k.strip_prefix("0 ").unwrap();
            assert!(
                k.len() == 32
                    && k.bytes()
                        .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)),
                "{k}"
            );
        }
        assert_ne!(a, b);
        fs::remove_dir_all(&d).unwrap();
        // no key fails the run as setup, before BEGIN and any key line. the
        // token is never the key
        assert!(init.contains("|| frame_key \\\n"));
        assert!(init.contains("fail setup \"$setup_failed\""));
        assert!(!init.contains("fkey=$token"));
        let (outcome, kind, msg) = guest_fail("setup");
        assert_eq!((outcome, kind), (RunOutcome::SandboxError, Kind::Sandbox));
        assert!(msg.contains("never ran"), "{msg}");
        assert_eq!(guest_fail("input").0, RunOutcome::InputError);
        assert_eq!(guest_fail("job").0, RunOutcome::SandboxError);
    }

    /// the boot line's loglevel=1 still lets KERN_EMERG onto the console.
    /// before BEGIN, after the key line, on the path every job takes, guest
    /// init turns the soft lockup detector off, and takes the loglevel to 0
    /// only where the job has its own pid namespace: sharing init's, its
    /// poweroff -f halts the kernel, whose halt line burner needs
    #[test]
    fn no_kernel_message_reaches_the_frames_console() {
        let init = include_str!("../../../guest/init");
        let begin = init
            .find("        echo \"BURNER-$token-BEGIN\"\n")
            .expect("the job's BEGIN");
        let key = init.find("printf 'BURNER-%s-KEY ").expect("the key line");
        let quiet = init
            .find("echo 0 > /proc/sys/kernel/watchdog")
            .expect("no soft lockup detector");
        assert!(key < quiet && quiet < begin, "{key} {quiet} {begin}");
        let levels = &init[quiet..begin];
        let own = levels
            .find("if [ -n \"$jobns\" ] && [ -n \"$pidns\" ]; then\n            echo '0 4 0 7' > /proc/sys/kernel/printk")
            .expect("0 with a pid namespace of its own");
        let shared = levels
            .find("else\n            echo '1 4 1 7' > /proc/sys/kernel/printk")
            .expect("1 sharing init's");
        assert!(own < shared);
    }

    #[test]
    fn every_dev_the_job_gets_has_fd_and_the_std_links() {
        let init = include_str!("../../../guest/init");
        let mount = "mount -t devtmpfs dev /dev 2>/dev/null\n";
        let at: Vec<usize> = init.match_indices(mount).map(|(i, _)| i).collect();
        assert_eq!(at.len(), 2, "stage 1's /dev and stage 2's");
        for i in at {
            let next = init[i + mount.len()..]
                .lines()
                .next()
                .expect("a line after it");
            assert_eq!(next.trim(), "dev_links", "after the mount at {i}");
        }
        let f = init.find("\ndev_links() {\n").expect("dev_links");
        let body = &init[f..f + init[f..].find("\n}\n").expect("its end")];
        assert!(body.contains("for l in fd:fd stdin:fd/0 stdout:fd/1 stderr:fd/2; do"));
        assert!(body.contains(r#"ln -s "/proc/self/${l#*:}" "/dev/${l%%:*}""#));
        assert!(body.contains(r#"[ -e "/dev/${l%%:*}" ] || [ -L "/dev/${l%%:*}" ] ||"#));
        assert!(
            f < init.find("\n    dev_links\n").expect("a call"),
            "defined before stage 1 calls it"
        );
    }

    #[test]
    fn guest_limits() {
        assert_eq!(guest_limit(10), 5);
        assert_eq!(guest_limit(60), 45);
        assert_eq!(guest_limit(3600), 3570);
        assert_eq!(guest_limit(3), 1);
        assert!(reached_limit(60, 45.2));
        assert!(reached_limit(60, 44.5), "a guest clock a little ahead");
        assert!(!reached_limit(60, 30.0));
        assert!(!reached_limit(600, 2.0));
    }

    #[test]
    fn free_slots() {
        assert_eq!(first_free(&[], 4), Some(0));
        assert_eq!(first_free(&[0, 2], 4), Some(1));
        assert_eq!(first_free(&[1, 0, 2], 4), Some(3));
        assert_eq!(first_free(&[0, 1, 2, 3], 4), None);
    }

    #[test]
    fn stale_image_warnings() {
        let same_proto = stale_image_warning("debian", GUEST_PROTO, false);
        assert!(
            same_proto.contains("exit 125 instead of its own outcome")
                && same_proto.contains("poweroff/reboot")
                && !same_proto.contains("only the image is old")
                && !same_proto.contains("merged"),
            "{same_proto}"
        );
        assert!(same_proto.contains("debian"), "{same_proto}");

        let old_proto = stale_image_warning("debian", 1, false);
        assert!(
            old_proto.contains("stdout and stderr are merged")
                && old_proto.contains("--report leaves files and processes not seen (image_proto)")
                && old_proto.contains("exit 125 instead of its own outcome")
                && !old_proto.contains("without --report"),
            "{old_proto}"
        );

        for proto in [1, GUEST_PROTO] {
            let sh = stale_image_warning("debian", proto, true);
            assert!(
                sh.contains("the shell still runs, but keys typed during boot may be lost, and ctrl-c during boot goes to the VM instead of stopping burner")
                    && !sh.contains("exit 125"),
                "{sh}"
            );
        }
    }

    #[test]
    fn vm_uids() {
        let cfg = Config::default();
        let base = cfg.jail.uid_base;
        let vm = |uid: Option<u32>| Vm {
            uid,
            ..Vm::default()
        };
        assert_eq!(free_uid(&cfg, &[]), Some(base));
        // a VM without a network still takes a uid, and an old entry with none,
        // or one from another uid_base whose uids and helper uids are all
        // elsewhere, doesn't block one (vm_uids_after_a_uid_base_change has
        // the ones that do)
        assert_eq!(
            free_uid(&cfg, &[vm(Some(base)), vm(None), vm(Some(5000))]),
            Some(base + 1)
        );
        assert_eq!(
            free_uid(&cfg, &[vm(Some(base + 1)), vm(Some(base))]),
            Some(base + 2)
        );
        assert_eq!(
            free_uid(&cfg, &[vm(Some(base)), vm(Some(base + 2))]),
            Some(base + 1)
        );
        let full: Vec<Vm> = cfg.vm_uids().map(|u| vm(Some(u))).collect();
        assert_eq!(free_uid(&cfg, &full), None);
    }

    #[test]
    fn vm_uids_after_a_uid_base_change() {
        let cfg = Config::default();
        let base = cfg.jail.uid_base;
        let vm = |uid: u32| Vm {
            uid: Some(uid),
            ..Vm::default()
        };
        let step = config::VM_UIDS;
        // a VM from the base below, its reader running as base + 5
        let mut vms: Vec<Vm> = (0..5).map(|i| vm(base + i)).collect();
        vms.push(vm(base - step + 5));
        assert_eq!(free_uid(&cfg, &vms), Some(base + 6));
        // its own uid as this VM's first one
        assert_eq!(free_uid(&cfg, &[vm(base - step)]), Some(base + 1));
        // from the base above: this VM's reader would run as its uid
        assert_eq!(free_uid(&cfg, &[vm(base + step)]), Some(base + 1));
        assert_eq!(free_uid(&cfg, &[vm(base + 3 * step)]), Some(base + 1));
        assert_eq!(free_uid(&cfg, &[vm(base + 4 * step)]), Some(base));
    }
}

#[cfg(all(test, target_os = "linux"))]
mod linux_tests {
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};

    use super::*;

    #[test]
    fn the_old_parser_account_may_be_missing_but_not_overlap() {
        let cfg = Config::default();
        let base = cfg.jail.uid_base;
        assert_eq!(old_parse_clash(&cfg, None), None);
        assert_eq!(old_parse_clash(&cfg, Some((990, 990))), None);
        assert_eq!(old_parse_clash(&cfg, Some((base - 1, base + 4096))), None);
        for ids in [(base, 990), (990, base), (base + 4095, 990)] {
            assert!(old_parse_clash(&cfg, Some(ids)).is_some(), "{ids:?}");
        }
    }

    #[test]
    fn bin_has_to_be_roots_alone() {
        // /tmp is world writable, so the tree lives in the checkout
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../target")
            .join(format!("burner-bin-{}", crate::sys::random_hex(6).unwrap()));
        let rel = root.join("fc/v1");
        fs::create_dir_all(&rel).unwrap();
        for f in ["jailer", "firecracker"] {
            fs::write(rel.join(f), b"").unwrap();
        }
        symlink("fc/v1", root.join("bin")).unwrap();
        let mut cfg = crate::config::Config::default();
        cfg.paths.root = root.clone();
        let set =
            |p: &std::path::Path, m| fs::set_permissions(p, fs::Permissions::from_mode(m)).unwrap();
        let mut seen = Vec::new();
        for (dir, jailer) in [(0o755, 0o755), (0o757, 0o755), (0o755, 0o757)] {
            set(&root, dir);
            set(&rel.join("jailer"), jailer);
            seen.push(super::trusted_bin(&cfg).is_ok());
        }
        set(&root, 0o755);
        fs::remove_file(rel.join("firecracker")).unwrap();
        seen.push(super::trusted_bin(&cfg).is_ok());
        fs::remove_dir_all(&root).unwrap();
        assert_eq!(seen, [true, false, false, false]);
    }
}
