use std::fs;
use std::io::Read;
use std::process::ExitCode;

use anyhow::Result;
use clap::{Args, ValueEnum};
use serde::{Deserialize, Serialize};

#[cfg(target_os = "linux")]
use super::admin::reaper_alive;
use super::launch::{GUEST_PROTO, GUEST_PROTO_MIN, GUEST_PROTOS, main, refuse};
use super::{EXIT_SANDBOX, EXIT_USAGE, exit, usage};
use crate::config::Config;
use crate::json::{self, Kind};
use crate::net;
use crate::sys;

const CMD_CAP: usize = 64 << 10;

#[derive(Args, Clone)]
pub struct RunArgs {
    /// image to boot (burner images lists them)
    #[arg(long, default_value = "alpine")]
    img: String,
    /// virtual CPUs (default the image's, else 1; at most limits.vcpus)
    #[arg(long)]
    cpus: Option<u32>,
    /// memory: 512M, 2G, or a number of MiB
    #[arg(long, value_name = "SIZE", value_parser = mem_size)]
    mem: Option<u32>,
    /// scratch disk: 4G, or a number of GiB
    #[arg(long, value_name = "SIZE", value_parser = disk_size)]
    disk: Option<u32>,
    /// time limit: 90s, 10m, 1h. the command is stopped a little before it (a
    /// quarter of it, 5s to 30s), so its output and /out still get saved
    #[arg(long)]
    ttl: Option<String>,
    /// what to do with stdin: ignore it, feed it to the command, or unpack it as a tar into /work
    #[arg(long = "in", value_enum, default_value_t = Input::None)]
    pub(super) input: Input,
    /// stdout becomes a tar of the VM's /out, rc and log.txt; the command's output goes to stderr
    #[arg(long, value_enum)]
    pub(super) result: Option<ResultMode>,
    /// a label for burner ls
    #[arg(long)]
    tag: Option<String>,
    /// network: none (the default), web (http/https, dns, ping), open (any
    /// port but mail) or fake (burner answers every name and port itself and
    /// nothing leaves; fake=sni keeps burner's CA out of the VM). never the LAN
    #[arg(long)]
    net: Option<String>,
    /// after the run, what it did: the files it created, changed and deleted,
    /// the programs it ran, the services it asked for and where it connected.
    /// burner log ID --report shows it again
    #[arg(long)]
    report: bool,
    /// the command's stdout and stderr come back as one stream on stdout, as
    /// before 0.4
    #[arg(long)]
    merge_output: bool,
    /// run the command as the VM's burner user instead of root. sudo works
    /// there without a password, so this is for installers that won't run as
    /// root, not a sandbox inside the sandbox
    #[arg(long)]
    user: bool,
    /// the older one-line form of --json-fd: outcome, rc, exit, id and secs
    #[arg(long, value_name = "FD")]
    pub(super) status_fd: Option<i32>,
    /// write the json result (docs/json.md) to this fd when done, and leave
    /// stdout and stderr as they are. sudo closes fds above 2, so through sudo
    /// use 2: the json is then the last line on stderr
    #[arg(long, value_name = "FD")]
    pub(super) json_fd: Option<i32>,
    /// write the json as one line `burner-NONCE status {...}`, so a line the
    /// guest wrote can't pass for it. NONCE is 16 to 64 letters, digits and
    /// dashes nobody else knows (openssl rand -hex 16)
    #[arg(long, value_name = "NONCE", value_parser = json_nonce)]
    pub(super) json_mark: Option<String>,
    /// the connection log after a run with a network, on stderr: a summary,
    /// the full table, or nothing. it's kept either way (burner log)
    #[arg(long, value_enum, default_value_t = LogMode::Summary)]
    pub(super) log: LogMode,
    /// fail right away instead of queueing when every slot is taken
    #[arg(long)]
    no_wait: bool,
    /// how long to queue for a slot: 30s, 5m [default: 10m]
    #[arg(long, value_name = "TIME", conflicts_with = "no_wait")]
    wait: Option<String>,
    /// burner -H on the far end of ssh: how it ended goes to stderr as a
    /// marked line, and a closed stdout or stderr stops the run
    #[arg(long, hide = true, value_name = "PROTO:NONCE", value_parser = remote_nonce)]
    pub(super) remote: Option<String>,
    /// forward a port on 127.0.0.1 here to PORT in the VM while the run
    /// lives, to look at a web ui in a browser. needs --net web, open or
    /// fake; prints the address to open, which carries a secret
    #[arg(long, value_name = "PORT", value_parser = clap::value_parser!(u16).range(1..))]
    pub(super) expose: Option<u16>,
    /// one argument runs as a shell string; several are quoted as they are
    #[arg(trailing_var_arg = true, required = true)]
    cmd: Vec<String>,
    #[arg(skip)]
    pub(super) shell: bool,
}

#[derive(Args)]
pub struct ShellArgs {
    /// image to boot (burner images lists them), default alpine
    spec: Option<String>,
    /// the image, as run takes it
    #[arg(long, conflicts_with = "spec")]
    img: Option<String>,
    /// virtual CPUs (default the image's, else 1; at most limits.vcpus)
    #[arg(long)]
    cpus: Option<u32>,
    /// memory: 512M, 2G, or a number of MiB
    #[arg(long, value_name = "SIZE", value_parser = mem_size)]
    mem: Option<u32>,
    /// scratch disk: 4G, or a number of GiB
    #[arg(long, value_name = "SIZE", value_parser = disk_size)]
    disk: Option<u32>,
    /// time limit: 30m, 1h. a shell isn't stopped early like a run, it closes
    /// at the limit
    #[arg(long)]
    ttl: Option<String>,
    /// network: none, web, open or fake (default web, or less if the config
    /// says so)
    #[arg(long)]
    net: Option<String>,
    /// log in as the VM's burner user instead of root, with sudo that needs no
    /// password
    #[arg(long)]
    user: bool,
    /// a label for burner ls
    #[arg(long)]
    tag: Option<String>,
    /// write the json result (docs/json.md) to this fd when the shell ends.
    /// through sudo use 2
    #[arg(long, value_name = "FD")]
    json_fd: Option<i32>,
    /// mark the json with this nonce, see run
    #[arg(long, value_name = "NONCE", value_parser = json_nonce)]
    json_mark: Option<String>,
    /// how long to queue for a slot: 30s, 5m [default: 10m]
    #[arg(long, value_name = "TIME")]
    wait: Option<String>,
    /// the connection log when the shell ends: a summary, the full table, or nothing
    #[arg(long, value_enum, default_value_t = LogMode::Summary)]
    log: LogMode,
    /// burner -H on the far end of ssh, see run. the ~ escape is the client's
    #[arg(long, hide = true, value_name = "PROTO:NONCE", value_parser = remote_nonce)]
    remote: Option<String>,
}

/// --json-mark: 16 to 64 ascii letters, digits and dashes, so the marker
/// is one word and a guest can't guess it
fn json_nonce(s: &str) -> Result<String, String> {
    if (16..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        Ok(s.into())
    } else {
        Err("the nonce is 16 to 64 letters, digits and dashes (openssl rand -hex 16)".into())
    }
}

/// the remote protocol this burner speaks, and the oldest it still takes.
/// 2: the far end may put err.txt in a clean tar
pub const REMOTE_PROTO: u32 = 2;
pub const REMOTE_PROTO_MIN: u32 = 1;

/// `1:` or `2:` and 32 lowercase hex digits, kept as given. a client asking
/// for a protocol this burner doesn't know is refused before anything starts
fn remote_nonce(s: &str) -> Result<String, String> {
    let (proto, nonce) = s.split_once(':').unwrap_or(("", s));
    let known = proto
        .parse::<u32>()
        .is_ok_and(|p| (REMOTE_PROTO_MIN..=REMOTE_PROTO).contains(&p) && proto.len() == 1);
    if !known {
        return Err(format!(
            "this burner ({}) speaks remote protocols {REMOTE_PROTO_MIN} to {REMOTE_PROTO}, the caller asked for {}",
            env!("CARGO_PKG_VERSION"),
            if proto.is_empty() { "none" } else { proto }
        ));
    }
    if nonce.len() != 32
        || !nonce
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("the nonce is 32 lowercase hex digits".into());
    }
    Ok(s.into())
}

impl RunArgs {
    /// started by burner -H on the far end of ssh
    pub fn is_remote(&self) -> bool {
        self.remote.is_some()
    }

    pub fn is_shell(&self) -> bool {
        self.shell
    }

    /// stdin is the run's (--in stdin or tar)
    pub fn reads_stdin(&self) -> bool {
        self.input != Input::None
    }

    pub fn result_tar(&self) -> bool {
        self.result.is_some()
    }

    /// --report: what the run did, after it
    pub fn report(&self) -> bool {
        self.report
    }

    /// the remote protocol the -H client asked for, on the far end
    pub fn remote_proto(&self) -> Option<u32> {
        self.remote.as_ref()?.split_once(':')?.0.parse().ok()
    }

    /// the -H client's nonce, on the far end
    pub fn remote_nonce(&self) -> Option<&str> {
        Some(self.remote.as_ref()?.split_once(':')?.1)
    }

    pub fn merge_output(&self) -> bool {
        self.merge_output
    }

    pub fn user(&self) -> bool {
        self.user
    }

    pub fn status_fd(&self) -> Option<i32> {
        self.status_fd
    }

    pub fn img(&self) -> &str {
        &self.img
    }

    pub fn tag(&self) -> Option<&str> {
        self.tag.as_deref()
    }

    /// --net as given, before limits.net lowers a default
    pub fn net(&self) -> &str {
        self.net
            .as_deref()
            .unwrap_or(if self.shell { "web" } else { "none" })
    }

    /// --net wasn't given: a shell's default is lowered to limits.net
    /// instead of refused, and a run that fails says it had no network
    pub(super) fn net_default(&self) -> bool {
        self.net.is_none()
    }

    /// the command as the VM's sh gets it, empty for a shell
    pub fn command(&self) -> String {
        if self.shell {
            return String::new();
        }
        command_string(&self.cmd)
    }

    /// a flag that parses but isn't built yet
    pub(super) fn unbuilt(&self) -> Option<&'static str> {
        self.unbuilt_guest().or_else(|| self.unbuilt_net())
    }

    /// what guest protocol 3 and the report bring: all built
    fn unbuilt_guest(&self) -> Option<&'static str> {
        None
    }

    /// what burner answers itself, instead of the internet
    fn unbuilt_net(&self) -> Option<&'static str> {
        None
    }

    /// what burner -H checks here before it connects: everything that needs
    /// no config. the image, the limits and limits.net are the far end's call
    pub fn check_local(&self) -> std::result::Result<(), String> {
        if let Some(t) = &self.ttl {
            parse_ttl(t, u32::MAX).map_err(|e| e.to_string())?;
        }
        if let Some(w) = &self.wait {
            parse_wait(w).map_err(|e| e.to_string())?;
        }
        if net::Mode::parse(self.net()).is_none() {
            return Err(format!(
                "--net {:?}: use none, fake, fake=sni, web or open",
                self.net()
            ));
        }
        if !valid_name(&self.img) {
            return Err(format!("unknown image {:?} (burner images)", self.img));
        }
        if let Some(t) = &self.tag
            && !valid_name(t)
        {
            return Err("--tag must be lowercase letters, digits and dashes, max 32".into());
        }
        let cmd = command_string(&self.cmd);
        if cmd.trim().is_empty() {
            return Err("no command given (burner run [opts] -- COMMAND)".into());
        }
        if cmd.len() > CMD_CAP || cmd.contains('\0') {
            return Err("command too long or contains NUL".into());
        }
        if self.input != Input::None && sys::is_tty(0) {
            return Err("--in stdin and --in tar need piped input".into());
        }
        if self.result.is_some() && sys::is_tty(1) {
            return Err("--result tar writes a tar to stdout, redirect it to a file".into());
        }
        Ok(())
    }

    /// burner's argv on the far end, rebuilt from what was parsed: only flags
    /// burner knows, each value one argument, the command after --. never
    /// -H, --status-fd or --json-fd, those are the client's
    pub fn remote_argv(&self, nonce: &str, json: bool) -> Vec<String> {
        let mut v: Vec<String> = vec![
            if self.shell { "shell" } else { "run" }.into(),
            "--remote".into(),
            format!("{REMOTE_PROTO}:{nonce}"),
        ];
        let mut opt = |k: &str, val: Option<String>| {
            if let Some(val) = val {
                // a value that looks like a flag has to stay attached to its
                // option, or the far end reads it as another one
                if val.starts_with('-') {
                    v.push(format!("--{k}={val}"));
                } else {
                    v.push(format!("--{k}"));
                    v.push(val);
                }
            }
        };
        opt("cpus", self.cpus.map(|n| n.to_string()));
        opt("mem", self.mem.map(|n| n.to_string()));
        opt("disk", self.disk.map(|n| n.to_string()));
        opt("ttl", self.ttl.clone());
        opt("tag", self.tag.clone());
        // only when given: the far end's default is the same
        opt("net", self.net.clone());
        // the summary is printed there, on the stderr that comes back here
        opt(
            "log",
            match self.log {
                LogMode::Summary => None,
                LogMode::None => Some("none".into()),
                LogMode::Full => Some("full".into()),
            },
        );
        // only when given: a 0.3.0 far end doesn't take it
        opt("wait", self.wait.clone());
        if self.shell {
            if self.user {
                v.push("--user".into());
            }
            // an image named like a flag stays an image on the far end
            v.push("--".into());
            v.push(self.img.clone());
            return v;
        }
        opt("img", Some(self.img.clone()));
        opt(
            "in",
            match self.input {
                Input::None => None,
                Input::Stdin => Some("stdin".into()),
                Input::Tar => Some("tar".into()),
            },
        );
        opt("result", self.result.map(|_| "tar".into()));
        // the far end makes the report; wrap.sh stops an older one first
        if self.report {
            v.push("--report".into());
        }
        if self.user {
            v.push("--user".into());
        }
        if self.no_wait {
            v.push("--no-wait".into());
        }
        if json {
            v.push("--json".into());
        }
        v.push("--".into());
        v.extend(self.cmd.iter().cloned());
        v
    }
}

impl Plan {
    /// stdout and stderr come back apart: protocol 3, not --merge-output,
    /// and not a shell (which has the terminal)
    pub(super) fn split(&self) -> bool {
        self.proto >= 2 && !self.merge && !self.shell
    }
}

impl ShellArgs {
    pub fn is_remote(&self) -> bool {
        self.remote.is_some()
    }
}

/// a shell is a run with the caller's terminal and no command
pub fn shell_run_args(a: &ShellArgs) -> RunArgs {
    RunArgs {
        expose: None,
        img: a
            .img
            .clone()
            .or_else(|| a.spec.clone())
            .unwrap_or_else(|| "alpine".into()),
        cpus: a.cpus,
        mem: a.mem,
        disk: a.disk,
        ttl: a.ttl.clone(),
        input: Input::None,
        result: None,
        tag: a.tag.clone(),
        status_fd: None,
        json_fd: a.json_fd,
        log: a.log,
        no_wait: false,
        json_mark: a.json_mark.clone(),
        wait: a.wait.clone(),
        remote: a.remote.clone(),
        net: a.net.clone(),
        report: false,
        merge_output: false,
        user: a.user,
        cmd: vec!["true".into()],
        shell: true,
    }
}

pub fn shell_main(cfg: &Config, a: &RunArgs) -> ExitCode {
    if !(sys::is_tty(0) && sys::is_tty(1)) {
        return refuse(
            a,
            Kind::NoTty,
            "burner shell needs a terminal (over ssh: ssh -t)".into(),
        );
    }
    main(cfg, a)
}

#[derive(Clone, Copy, PartialEq, ValueEnum)]
pub(super) enum Input {
    None,
    Stdin,
    Tar,
}

#[derive(Clone, Copy, PartialEq, ValueEnum)]
pub(super) enum LogMode {
    None,
    Summary,
    Full,
}

#[derive(Clone, Copy, PartialEq, ValueEnum)]
pub(super) enum ResultMode {
    Tar,
}

#[derive(Deserialize, Serialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct ImageDefaults {
    vcpus: Option<u32>,
    mem_mib: Option<u32>,
    disk_gib: Option<u32>,
    ttl_secs: Option<u32>,
}

pub fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

pub fn images(cfg: &Config) -> Vec<String> {
    let mut names: Vec<_> = fs::read_dir(cfg.paths.root.join("images"))
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| {
            valid_name(n)
                && cfg
                    .paths
                    .root
                    .join("images")
                    .join(n)
                    .join("rootfs.ext4")
                    .is_file()
        })
        .collect();
    names.sort();
    names
}

#[derive(Serialize)]
pub struct ImagesResult {
    pub images: Vec<Image>,
}

#[derive(Serialize)]
pub struct Image {
    pub name: String,
    pub rootfs_bytes: u64,
    /// built with the guest init this burner has
    pub init_matches: bool,
    /// from its defaults.toml, null when that doesn't parse
    pub defaults: Option<ImageDefaults>,
    /// the guest protocol its init speaks: 1 is from before 0.4
    pub guest_proto: u32,
    /// true when the image's guest init differs from this burner's
    pub stale: bool,
}

pub fn images_result(cfg: &Config) -> ImagesResult {
    let dir = cfg.paths.root.join("images");
    let images = images(cfg)
        .into_iter()
        .map(|name| {
            let d = dir.join(&name);
            let defaults = match image_defaults(cfg, &name) {
                Ok(d) => Some(d),
                Err(e) => {
                    json::warn(Kind::Image, format!("{e:#}"));
                    None
                }
            };
            let init = image_proto(cfg, &name);
            Image {
                rootfs_bytes: fs::metadata(d.join("rootfs.ext4")).map_or(0, |m| m.len()),
                init_matches: init.ours,
                guest_proto: init.proto,
                stale: !init.ours,
                defaults,
                name,
            }
        })
        .collect();
    ImagesResult { images }
}

/// past this an image's init copy isn't one
const INIT_CAP: u64 = 256 << 10;

/// what an image's init copy says: the guest protocol it speaks, and
/// whether it's this burner's own init byte for byte. the copy is the one
/// build-image and setup keep next to the rootfs, the host's own file, never
/// anything a guest wrote
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct InitCopy {
    pub(crate) proto: u32,
    pub(crate) ours: bool,
}

/// a copy that's missing, too big, not a plain file or says nothing is the
/// oldest protocol, and a number past this burner's is this burner's. read
/// once for a run, when it's planned: the result check after the VM and
/// the boot line before it go by the same bytes
pub(crate) fn image_proto(cfg: &Config, img: &str) -> InitCopy {
    let bytes = read_copy(&cfg.paths.root.join("images").join(img).join("init"));
    InitCopy {
        proto: bytes.as_deref().map_or(GUEST_PROTO_MIN, proto_of),
        ours: bytes.as_deref() == Some(crate::doctor::GUEST_INIT),
    }
}

/// the copy's bytes, None when it isn't one. opened first, without
/// following a last link, never blocking on a fifo and never taking a tty,
/// then checked on the fd itself: a regular file (no device is read), not
/// over INIT_CAP, and on a mac owned by you or root and writable by nobody
/// else. so what's checked is what's read, whatever the path points at
/// meanwhile. a slow filesystem can still hold a run up, as reading the
/// rootfs already can
fn read_copy(path: &std::path::Path) -> Option<Vec<u8>> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    // the dirs above it: someone else's dir could swap the file
    #[cfg(target_os = "macos")]
    crate::config::trusted_file(path.parent()?).ok()?;
    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_NOCTTY | libc::O_CLOEXEC)
        .open(path)
        .ok()?;
    let m = f.metadata().ok()?;
    if !m.is_file() || m.len() > INIT_CAP {
        return None;
    }
    #[cfg(target_os = "macos")]
    {
        // SAFETY: getuid can't fail
        let me = unsafe { libc::getuid() };
        if (m.uid() != me && m.uid() != 0) || m.mode() & 0o022 != 0 {
            return None;
        }
    }
    #[cfg(target_os = "linux")]
    let _ = m.uid();
    let mut b = Vec::new();
    match f.take(INIT_CAP + 1).read_to_end(&mut b) {
        Ok(n) if n as u64 <= INIT_CAP => Some(b),
        _ => None,
    }
}

/// the first `PROTO=N` line, N one to three digits
fn proto_of(init: &[u8]) -> u32 {
    String::from_utf8_lossy(init)
        .lines()
        .find_map(|l| {
            let n = l.strip_prefix("PROTO=")?;
            let digits = (1..=3).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit());
            digits.then(|| n.parse::<u32>().ok())?
        })
        .map_or(GUEST_PROTO_MIN, |n| n.clamp(GUEST_PROTO_MIN, GUEST_PROTO))
}

/// an image whose init copy says a protocol this burner doesn't boot: only
/// 2, from 0.4's trees before release, can be one
pub(crate) fn proto_gone(img: &str, proto: u32) -> String {
    format!(
        "image {img} was built from a 0.4 tree before release (guest protocol {proto}), \
         which this burner won't run: rebuild it"
    )
}

/// an image without a defaults.toml uses the config's. one that doesn't parse
/// is an error, like the config: a typo shouldn't quietly mean other limits
fn image_defaults(cfg: &Config, img: &str) -> Result<ImageDefaults> {
    let path = cfg
        .paths
        .root
        .join("images")
        .join(img)
        .join("defaults.toml");
    match fs::read_to_string(&path) {
        Ok(t) => toml::from_str(&t).map_err(|e| {
            exit(
                EXIT_SANDBOX,
                Kind::Config,
                format!("{}: {}", path.display(), e.message()),
            )
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(ImageDefaults::default()),
        Err(e) => Err(exit(
            EXIT_SANDBOX,
            Kind::Config,
            format!("{}: {e}", path.display()),
        )),
    }
}

/// a size: a number, then M or G (MB, MiB, GB and GiB too, any case). None
/// for the number's own unit
fn size_unit(s: &str) -> Result<(u64, Option<u64>), String> {
    let at = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (num, unit) = s.split_at(at);
    let n: u64 = num
        .parse()
        .map_err(|_| format!("{s:?}: use a size like 512M or 2G"))?;
    let mib = match unit.to_ascii_lowercase().as_str() {
        "" => None,
        "m" | "mb" | "mib" => Some(1),
        "g" | "gb" | "gib" => Some(1024),
        _ => return Err(format!("{s:?}: use a size like 512M or 2G")),
    };
    Ok((n, mib))
}

/// --mem in MiB: 512, 512M, 2G
fn mem_size(s: &str) -> Result<u32, String> {
    let (n, mib) = size_unit(s)?;
    u32::try_from(n.saturating_mul(mib.unwrap_or(1))).map_err(|_| format!("{s:?} is too big"))
}

/// --disk in GiB: 4, 4G, 4096M
fn disk_size(s: &str) -> Result<u32, String> {
    let (n, mib) = size_unit(s)?;
    let mib = n.saturating_mul(mib.unwrap_or(1024));
    if !mib.is_multiple_of(1024) {
        return Err(format!("{s:?}: the disk is whole GiB (4G)"));
    }
    u32::try_from(mib / 1024).map_err(|_| format!("{s:?} is too big"))
}

/// 90s, 10m, 1h or plain seconds
fn secs_of(s: &str) -> Option<u32> {
    let (num, mult) = match s.as_bytes().last() {
        Some(b's') => (&s[..s.len() - 1], 1),
        Some(b'm') => (&s[..s.len() - 1], 60),
        Some(b'h') => (&s[..s.len() - 1], 3600),
        _ => (s, 1),
    };
    let n: u32 = num.parse().ok()?;
    Some(n.saturating_mul(mult))
}

/// how long a run queues for a slot without --wait
pub(super) const QUEUE_WAIT: u32 = 600;

/// --wait: 1s to a day
pub fn parse_wait(s: &str) -> Result<u32> {
    let secs = secs_of(s).ok_or_else(|| usage(format!("bad --wait {s:?} (use 30s, 5m, 1h)")))?;
    if !(1..=86400).contains(&secs) {
        return Err(usage("--wait must be between 1s and 24h"));
    }
    Ok(secs)
}

pub fn parse_ttl(s: &str, max: u32) -> Result<u32> {
    let secs = secs_of(s).ok_or_else(|| usage(format!("bad --ttl {s:?} (use 90s, 10m, 1h)")))?;
    if !(10..=max).contains(&secs) {
        return Err(usage(format!(
            "--ttl must be between 10s and {}m",
            max / 60
        )));
    }
    Ok(secs)
}

/// the command as one sh string: one arg as-is, several quoted
fn command_string(args: &[String]) -> String {
    if args.len() == 1 {
        return args[0].clone();
    }
    args.iter()
        .map(|a| sh_quote(a))
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn sh_quote(s: &str) -> String {
    if !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+-_./=:,@%".contains(&b))
    {
        return s.to_string();
    }
    format!("'{}'", s.replace('\'', r"'\''"))
}

pub(super) struct Plan {
    pub(super) img: String,
    /// the guest protocol the run speaks, from the image's init copy
    pub(super) proto: u32,
    /// that copy isn't this burner's init: the image may say less than this
    /// burner reads (shell ready, result/fail, result/ended)
    pub(super) legacy: bool,
    /// --user: the job or the shell runs as the image's burner user
    pub(super) user: bool,
    /// --merge-output: stdout and stderr as one, as before 0.4
    pub(super) merge: bool,
    /// --report: what the run did, after it
    pub(super) report: bool,
    pub(super) vcpus: u32,
    pub(super) mem_mib: u32,
    pub(super) disk_gib: u32,
    pub(super) ttl: u32,
    pub(super) tag: String,
    pub(super) cmd: String,
    pub(super) net: net::Mode,
    pub(super) shell: bool,
    pub(super) no_wait: bool,
    /// how long to queue for a slot
    pub(super) wait_secs: u32,
    /// --expose: the VM's port to forward to
    pub(super) expose: Option<u16>,
}

/// --expose takes a network to reach the VM's port by, and this machine's
/// loopback, so not -H
fn expose_ok(a: &RunArgs, net: net::Mode) -> Result<()> {
    if a.expose.is_none() {
        return Ok(());
    }
    if a.remote.is_some() {
        return Err(usage(
            "--expose doesn't work over -H: the port would open on the far end's loopback",
        ));
    }
    if net == net::Mode::None {
        return Err(usage(
            "--expose needs a network to reach the VM's port: add --net web, open or fake",
        ));
    }
    Ok(())
}

/// where get.sh keeps this release's tools/build-image
#[cfg(target_os = "linux")]
const BUILD_IMAGE: &str = "/usr/local/share/burner/current/tools/build-image";

/// how to build `img` from source: the full path when get.sh put the
/// script there
#[cfg(target_os = "linux")]
fn build_image(img: &str, installed: bool) -> String {
    if installed {
        format!("{BUILD_IMAGE} {img}")
    } else {
        format!("tools/build-image {img} from burner's source")
    }
}

#[cfg(target_os = "linux")]
fn build_image_here() -> bool {
    std::path::Path::new(BUILD_IMAGE).is_file()
}

/// the images burner setup fetches and tools/build-image builds
const STOCK: [&str; 4] = ["alpine", "debian", "debian-systemd", "docker"];

/// what to say for an image that isn't here: how to get one of the stock
/// images, or where to look for the rest
fn missing_image(img: &str) -> String {
    if !STOCK.contains(&img) {
        return format!("unknown image {img:?} (burner images)");
    }
    #[cfg(target_os = "linux")]
    let how = missing_how(img, build_image_here());
    #[cfg(target_os = "macos")]
    let how = format!("burner setup {img} fetches it");
    format!("no {img} image here (burner images): {how}")
}

#[cfg(target_os = "linux")]
fn missing_how(img: &str, installed: bool) -> String {
    let needs = if img.starts_with("debian") || img == "docker" {
        " (it needs mmdebstrap)"
    } else {
        ""
    };
    format!(
        "sudo burner setup {img} fetches it, or {} builds it{needs}",
        build_image(img, installed)
    )
}

/// how to get an image whose guest init isn't this burner's
#[cfg(target_os = "linux")]
pub(crate) fn image_fix(img: &str) -> String {
    image_fix_linux(img, build_image_here())
}

#[cfg(target_os = "macos")]
pub(super) fn image_fix(img: &str) -> String {
    crate::setup::fix_hint(&[img.to_string()])
}

#[cfg(target_os = "linux")]
fn image_fix_linux(img: &str, installed: bool) -> String {
    let build = build_image(img, installed);
    if STOCK.contains(&img) {
        format!("sudo burner setup {img} gets this version's, or rebuild it: {build}")
    } else {
        format!("rebuild it: {build}")
    }
}

/// what plan checks that needs no config, the image or the limits: a run
/// that fails these got its flags wrong, and isn't kept in the run log
pub(super) fn flag_checks(a: &RunArgs) -> Result<()> {
    if let Some(t) = &a.ttl {
        parse_ttl(t, u32::MAX)?;
    }
    if let Some(w) = &a.wait {
        parse_wait(w)?;
    }
    if let Some(t) = &a.tag
        && !valid_name(t)
    {
        return Err(usage(
            "--tag must be lowercase letters, digits and dashes, max 32",
        ));
    }
    let cmd = command_string(&a.cmd);
    if cmd.trim().is_empty() {
        return Err(usage("no command given (burner run [opts] -- COMMAND)"));
    }
    if cmd.len() > CMD_CAP || cmd.contains('\0') {
        return Err(usage("command too long or contains NUL"));
    }
    if a.input != Input::None && sys::is_tty(0) {
        return Err(usage("--in stdin and --in tar need piped input"));
    }
    if a.result.is_some() && sys::is_tty(1) {
        return Err(usage(
            "--result tar writes a tar to stdout, redirect it to a file",
        ));
    }
    Ok(())
}

pub(super) fn plan(cfg: &Config, a: &RunArgs) -> Result<Plan> {
    if !valid_name(&a.img) || !images(cfg).contains(&a.img) {
        return Err(exit(EXIT_USAGE, Kind::UnknownImage, missing_image(&a.img)));
    }
    let d = image_defaults(cfg, &a.img)?;
    let l = &cfg.limits;
    let pick = |flag: &str,
                given: Option<u32>,
                def: Option<u32>,
                fallback: u32,
                lo: u32,
                hi: u32|
     -> Result<u32> {
        let v = given.or(def).unwrap_or(fallback);
        if given.is_some() && !(lo..=hi).contains(&v) {
            return Err(usage(format!("--{flag} must be between {lo} and {hi}")));
        }
        Ok(v.clamp(lo, hi))
    };
    let vcpus = pick("cpus", a.cpus, d.vcpus, 1, 1, l.vcpus)?;
    let mem_mib = pick("mem", a.mem, d.mem_mib, 512, 128, l.mem_mib)?;
    let disk_gib = pick("disk", a.disk, d.disk_gib, 2, 1, l.disk_gib)?;
    let max_ttl = if a.shell {
        l.ttl_shell_secs
    } else {
        l.ttl_secs
    };
    let ttl = match &a.ttl {
        Some(t) => parse_ttl(t, max_ttl)?,
        None if a.shell => 3600.min(max_ttl),
        None => d.ttl_secs.unwrap_or(600).clamp(10, max_ttl),
    };
    let mut net = net::Mode::parse(a.net()).ok_or_else(|| {
        usage(format!(
            "--net {:?}: use none, fake, fake=sni, web or open",
            a.net()
        ))
    })?;
    let ceiling = net::Mode::parse(&cfg.limits.net).unwrap_or(net::Mode::None);
    if net > ceiling {
        if !a.net_default() {
            return Err(usage(format!(
                "--net {} is more than this machine allows (limits.net = {})",
                a.net(),
                cfg.limits.net
            )));
        }
        net = ceiling;
    }
    if net != net::Mode::None {
        // no filter to keep current on macOS: macnet reads the host's
        // addresses and routes for every connection itself
        #[cfg(target_os = "linux")]
        reaper_alive(cfg)?;
        #[cfg(target_os = "linux")]
        let logs = "journalctl -t burner";
        #[cfg(target_os = "macos")]
        let logs = "log show --predicate 'process == \"burner\"'";
        if cfg.net.block_public_ip && net::public_ip(cfg).is_none() {
            return Err(exit(
                EXIT_SANDBOX,
                Kind::NoPublicIp,
                format!(
                    "net.block_public_ip is on but no public address has been found yet \
                     ({logs}), refusing a VM with a network. --net none still works"
                ),
            ));
        }
    }
    expose_ok(a, net)?;
    let tag = a.tag.clone().unwrap_or_else(|| "-".into());
    if tag != "-" && !valid_name(&tag) {
        return Err(usage(
            "--tag must be lowercase letters, digits and dashes, max 32",
        ));
    }
    let wait_secs = match &a.wait {
        Some(w) => parse_wait(w)?,
        None => QUEUE_WAIT,
    };
    let cmd = command_string(&a.cmd);
    if cmd.trim().is_empty() {
        return Err(usage("no command given (burner run [opts] -- COMMAND)"));
    }
    if cmd.len() > CMD_CAP || cmd.contains('\0') {
        return Err(usage("command too long or contains NUL"));
    }
    if a.input != Input::None && sys::is_tty(0) {
        return Err(usage("--in stdin and --in tar need piped input"));
    }
    if a.result.is_some() && sys::is_tty(1) {
        return Err(usage(
            "--result tar writes a tar to stdout, redirect it to a file",
        ));
    }
    let init = image_proto(cfg, &a.img);
    if !GUEST_PROTOS.contains(&init.proto) {
        return Err(exit(
            EXIT_USAGE,
            Kind::OldImage,
            format!("{} ({})", proto_gone(&a.img, init.proto), image_fix(&a.img)),
        ));
    }
    if a.user && init.proto < 2 {
        return Err(exit(
            EXIT_USAGE,
            Kind::OldImage,
            format!(
                "image {} is from before 0.4 and has no burner user ({})",
                a.img,
                image_fix(&a.img)
            ),
        ));
    }
    Ok(Plan {
        user: a.user,
        merge: a.merge_output,
        report: a.report && !a.shell,
        proto: init.proto,
        legacy: !init.ours,
        img: a.img.clone(),
        vcpus,
        mem_mib,
        disk_gib,
        ttl,
        tag,
        cmd,
        net,
        shell: a.shell,
        no_wait: a.no_wait,
        wait_secs,
        expose: a.expose,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_images_say_how_to_get_them() {
        let d = missing_image("debian");
        assert!(d.contains("burner setup debian"));
        #[cfg(target_os = "linux")]
        {
            assert!(d.contains("tools/build-image debian") && d.contains("mmdebstrap"));
            assert_eq!(
                missing_how("alpine", true),
                "sudo burner setup alpine fetches it, or \
                 /usr/local/share/burner/current/tools/build-image alpine builds it"
            );
            assert_eq!(
                missing_how("debian", false),
                "sudo burner setup debian fetches it, or tools/build-image debian from \
                 burner's source builds it (it needs mmdebstrap)"
            );
            assert_eq!(
                image_fix_linux("debian", true),
                "sudo burner setup debian gets this version's, or rebuild it: \
                 /usr/local/share/burner/current/tools/build-image debian"
            );
            assert_eq!(
                image_fix_linux("node", false),
                "rebuild it: tools/build-image node from burner's source"
            );
        }
        #[cfg(target_os = "macos")]
        assert_eq!(image_fix("alpine"), "run burner setup alpine");
        assert!(missing_image("alpine").contains("alpine"));
        // debian-systemd is a stock image too, built like debian
        let s = missing_image("debian-systemd");
        assert!(
            s.starts_with("no debian-systemd image here")
                && s.contains("burner setup debian-systemd"),
            "{s}"
        );
        #[cfg(target_os = "linux")]
        {
            assert!(
                s.contains("tools/build-image debian-systemd") && s.contains("mmdebstrap"),
                "{s}"
            );
            assert!(
                image_fix_linux("debian-systemd", false)
                    .starts_with("sudo burner setup debian-systemd gets")
            );
        }
        assert_eq!(
            missing_image("node"),
            "unknown image \"node\" (burner images)"
        );
    }

    #[test]
    fn images_json() {
        let r = ImagesResult {
            images: vec![Image {
                name: "alpine".into(),
                rootfs_bytes: 268435456,
                init_matches: true,
                defaults: Some(ImageDefaults {
                    mem_mib: Some(512),
                    ..Default::default()
                }),
                guest_proto: 2,
                stale: false,
            }],
        };
        assert_eq!(
            serde_json::to_string(&r).unwrap(),
            r#"{"images":[{"name":"alpine","rootfs_bytes":268435456,"init_matches":true,"defaults":{"vcpus":null,"mem_mib":512,"disk_gib":null,"ttl_secs":null},"guest_proto":2,"stale":false}]}"#
        );
    }

    #[test]
    fn stale_images_marked() {
        struct TempDir(std::path::PathBuf);
        impl Drop for TempDir {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let d = TempDir(std::env::temp_dir().join(format!("burner-stale-{}", std::process::id())));
        let _ = fs::remove_dir_all(&d.0);
        let mk = |name: &str, init: Option<&[u8]>| {
            let p = d.0.join("images").join(name);
            fs::create_dir_all(&p).unwrap();
            fs::write(p.join("rootfs.ext4"), b"").unwrap();
            if let Some(bytes) = init {
                fs::write(p.join("init"), bytes).unwrap();
            }
        };
        mk("alpine", Some(crate::doctor::GUEST_INIT));
        let mut other = crate::doctor::GUEST_INIT.to_vec();
        other.extend_from_slice(b"\n# older\n");
        mk("debian", Some(&other));
        mk("old", None);
        mk("proto2", Some(b"#!/bin/sh\nPROTO=2\n"));
        let mut cfg = Config::default();
        cfg.paths.root = d.0.clone();

        // --json marks stale images via `stale` (matching `!init_matches`)
        let res = images_result(&cfg);
        let by_name = |n: &str| res.images.iter().find(|i| i.name == n).unwrap();
        assert!(!by_name("alpine").stale && by_name("alpine").init_matches);
        assert!(by_name("debian").stale && !by_name("debian").init_matches);
        assert!(by_name("old").stale && !by_name("old").init_matches);
        assert!(by_name("proto2").stale && !by_name("proto2").init_matches);

        // plain `burner images` stays bare image names only (get.sh uses grep -qx)
        assert_eq!(images(&cfg), vec!["alpine", "debian", "old", "proto2"]);

        // plan marks stale images as legacy for both runs and shells
        let p_cur = plan(
            &cfg,
            &parse(&["--img", "alpine", "--net", "none", "--", "true"]),
        )
        .unwrap();
        assert!(!p_cur.legacy && p_cur.proto == GUEST_PROTO);
        let p_stale = plan(
            &cfg,
            &parse(&["--img", "debian", "--net", "none", "--", "true"]),
        )
        .unwrap();
        assert!(p_stale.legacy && p_stale.proto == GUEST_PROTO);
        let p_old = plan(
            &cfg,
            &parse(&["--img", "old", "--net", "none", "--", "true"]),
        )
        .unwrap();
        assert!(p_old.legacy && p_old.proto == 1);
        let sh_args = {
            let s =
                <Sh as clap::Parser>::try_parse_from(["shell", "--net", "none", "debian"]).unwrap();
            shell_run_args(&s.a)
        };
        let p_sh = plan(&cfg, &sh_args).unwrap();
        assert!(p_sh.legacy && p_sh.shell);
    }

    #[test]
    fn sizes() {
        assert_eq!(mem_size("512"), Ok(512));
        assert_eq!(mem_size("512M"), Ok(512));
        assert_eq!(mem_size("512mib"), Ok(512));
        assert_eq!(mem_size("2G"), Ok(2048));
        assert_eq!(mem_size("2gb"), Ok(2048));
        assert_eq!(disk_size("4"), Ok(4));
        assert_eq!(disk_size("4G"), Ok(4));
        assert_eq!(disk_size("4096M"), Ok(4));
        assert!(disk_size("500M").is_err(), "not whole GiB");
        for bad in ["", "G", "2T", "1.5G", "-1", " 2G", "2 G", "99999999999G"] {
            assert!(mem_size(bad).is_err() && disk_size(bad).is_err(), "{bad:?}");
        }
        // the far end gets plain MiB and GiB, which 0.3.0 takes too
        let n = "0123456789abcdef0123456789abcdef";
        let a = parse(&["--mem", "2G", "--disk", "4G", "--", "x"]).remote_argv(n, false);
        assert_eq!(a[3..7], ["--mem", "2048", "--disk", "4"]);
    }

    #[test]
    fn shell_takes_img() {
        #[derive(clap::Parser)]
        struct S {
            #[command(flatten)]
            a: ShellArgs,
        }
        let sh = |args: &[&str]| {
            <S as clap::Parser>::try_parse_from(
                std::iter::once("shell").chain(args.iter().copied()),
            )
            .map(|s| shell_run_args(&s.a).img)
        };
        assert_eq!(sh(&[]).unwrap(), "alpine");
        assert_eq!(sh(&["debian"]).unwrap(), "debian");
        assert_eq!(sh(&["--img", "debian"]).unwrap(), "debian");
        assert!(
            sh(&["--img", "debian", "alpine"]).is_err(),
            "one or the other"
        );
    }

    #[test]
    fn waits() {
        assert_eq!(parse_wait("30s").unwrap(), 30);
        assert_eq!(parse_wait("5m").unwrap(), 300);
        assert_eq!(parse_wait("24h").unwrap(), 86400);
        for bad in ["0s", "25h", "x", "", "5d"] {
            assert!(parse_wait(bad).is_err(), "{bad:?}");
        }
        let n = "0123456789abcdef0123456789abcdef";
        let a = parse(&["--wait", "30s", "--", "x"]);
        assert!(a.check_local().is_ok());
        let argv = a.remote_argv(n, false);
        let at = argv.iter().position(|w| w == "--wait").unwrap();
        assert_eq!(argv[at + 1], "30s");
        assert!(at < argv.iter().position(|w| w == "--").unwrap());
        assert!(
            !parse(&["--", "x"])
                .remote_argv(n, false)
                .contains(&"--wait".into())
        );
        assert!(parse(&["--wait", "2d", "--", "x"]).check_local().is_err());
        #[derive(clap::Parser)]
        struct S {
            #[command(flatten)]
            a: ShellArgs,
        }
        let s = <S as clap::Parser>::try_parse_from(["shell", "--wait", "1m", "debian"]).unwrap();
        assert_eq!(
            shell_run_args(&s.a).remote_argv(n, false)[3..],
            ["--wait", "1m", "--", "debian"]
        );
    }

    #[test]
    fn an_image_on_protocol_2_is_refused_before_a_vm() {
        let d = std::env::temp_dir().join(format!("burner-proto2-{}", std::process::id()));
        let img = d.join("images/x");
        fs::create_dir_all(&img).unwrap();
        fs::write(img.join("rootfs.ext4"), b"").unwrap();
        let mut cfg = Config::default();
        cfg.paths.root = d.clone();
        let init = String::from_utf8_lossy(include_bytes!("../../../guest/init")).into_owned();
        let says = |n: u32| {
            init.replacen(
                &format!("\nPROTO={GUEST_PROTO}\n"),
                &format!("\nPROTO={n}\n"),
                1,
            )
        };
        let run = parse(&["--img", "x", "--net", "none", "--", "true"]);
        let shell = {
            let s = <Sh as clap::Parser>::try_parse_from(["shell", "--net", "none", "x"]).unwrap();
            shell_run_args(&s.a)
        };
        let kind = |a: &RunArgs| match plan(&cfg, a) {
            Ok(p) => Ok(p.proto),
            Err(e) => {
                let e = e.downcast::<super::super::Exit>().unwrap();
                Err((e.0, e.1, e.2))
            }
        };
        // 2 from a 0.4 tree before release: framed stderr by the token and
        // no key line, which this burner would read as stdout, then print
        // the kept stderr again. no VM for a run or a shell
        fs::write(img.join("init"), says(2)).unwrap();
        for a in [&run, &shell] {
            let (code, k, msg) = kind(a).unwrap_err();
            assert_eq!((code, k), (EXIT_USAGE, Kind::OldImage));
            assert!(
                msg.contains("guest protocol 2") && msg.contains("rebuild"),
                "{msg}"
            );
        }
        // 1 (0.3.x) and this burner's own boot as before
        fs::write(img.join("init"), says(1)).unwrap();
        assert_eq!(kind(&run), Ok(1));
        assert_eq!(kind(&shell), Ok(1));
        fs::write(img.join("init"), &init).unwrap();
        assert_eq!(kind(&run), Ok(GUEST_PROTO));
        assert_eq!(kind(&shell), Ok(GUEST_PROTO));
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn protocols() {
        use std::os::unix::fs::PermissionsExt;
        let init = include_bytes!("../../../guest/init");
        assert_eq!(proto_of(init), GUEST_PROTO, "guest/init says it");
        for (text, want) in [
            ("", GUEST_PROTO_MIN),
            ("#!/bin/sh\necho hi\n", GUEST_PROTO_MIN),
            ("x\nPROTO=1\nPROTO=9\n", 1),
            ("PROTO=2\n", 2),
            ("PROTO=999\n", GUEST_PROTO),
            ("PROTO=0\n", GUEST_PROTO_MIN),
            ("PROTO=1000\nPROTO=1\n", 1),
            (" PROTO=1\n", GUEST_PROTO_MIN),
            ("PROTO=1 \n", GUEST_PROTO_MIN),
            ("PROTO=-1\n", GUEST_PROTO_MIN),
            ("PROTO=\n", GUEST_PROTO_MIN),
        ] {
            assert_eq!(proto_of(text.as_bytes()), want, "{text:?}");
        }
        let d = std::env::temp_dir().join(format!("burner-proto-{}", std::process::id()));
        let img = d.join("images/x");
        fs::create_dir_all(&img).unwrap();
        let mut cfg = Config::default();
        cfg.paths.root = d.clone();
        let copy = |cfg: &Config| image_proto(cfg, "x");
        let old = InitCopy {
            proto: GUEST_PROTO_MIN,
            ours: false,
        };
        assert_eq!(copy(&cfg), old, "no copy");
        fs::write(img.join("init"), init).unwrap();
        assert_eq!(
            copy(&cfg),
            InitCopy {
                proto: GUEST_PROTO,
                ours: init == crate::doctor::GUEST_INIT
            }
        );
        fs::write(img.join("init"), "#!/bin/sh\nPROTO=1\n").unwrap();
        assert_eq!(copy(&cfg), old, "a 0.3.x copy");
        let mut big = init.to_vec();
        big.resize(INIT_CAP as usize + 1, b'\n');
        fs::write(img.join("init"), big).unwrap();
        assert_eq!(copy(&cfg), old, "too big");
        // a link isn't followed, a fifo is never waited on, a dir isn't a copy
        fs::remove_file(img.join("init")).unwrap();
        fs::write(d.join("real"), init).unwrap();
        std::os::unix::fs::symlink(d.join("real"), img.join("init")).unwrap();
        assert_eq!(copy(&cfg), old, "link");
        fs::remove_file(img.join("init")).unwrap();
        let c = std::ffi::CString::new(img.join("init").to_str().unwrap()).unwrap();
        // SAFETY: a valid C string path
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        assert_eq!(copy(&cfg), old, "fifo");
        fs::remove_file(img.join("init")).unwrap();
        fs::create_dir(img.join("init")).unwrap();
        assert_eq!(copy(&cfg), old, "dir");
        fs::remove_dir(img.join("init")).unwrap();
        // anyone else can write it: not trusted on a mac
        fs::write(img.join("init"), init).unwrap();
        fs::set_permissions(img.join("init"), fs::Permissions::from_mode(0o666)).unwrap();
        #[cfg(target_os = "macos")]
        assert_eq!(copy(&cfg), old, "group or world writable");
        fs::remove_dir_all(&d).unwrap();
    }

    #[derive(clap::Parser)]
    struct Sh {
        #[command(flatten)]
        a: ShellArgs,
    }

    fn shell_unbuilt(args: &[&str]) -> Option<&'static str> {
        let s = <Sh as clap::Parser>::try_parse_from(
            std::iter::once("shell").chain(args.iter().copied()),
        )
        .unwrap();
        shell_run_args(&s.a).unbuilt()
    }

    // one test per side's stubs, each its owner's to change when they're built

    #[test]
    fn not_yet_guest() {
        assert_eq!(parse(&["--", "x"]).unbuilt(), None);
        assert_eq!(parse(&["--report", "--", "x"]).unbuilt(), None);
        assert_eq!(shell_unbuilt(&["debian"]), None);
        assert_eq!(shell_unbuilt(&["--user", "debian"]), None);
        assert_eq!(parse(&["--user", "--", "x"]).unbuilt(), None);
        assert_eq!(parse(&["--merge-output", "--", "x"]).unbuilt(), None);
        assert!(
            <Sh as clap::Parser>::try_parse_from(["shell", "--report"]).is_err(),
            "a shell's report is 0.4.1's"
        );
    }

    #[test]
    fn not_yet_net() {
        for args in [
            &["--net", "fake", "--", "x"][..],
            &["--net", "fake=sni", "--", "x"],
        ] {
            assert_eq!(parse(args).unbuilt(), None, "{args:?}");
            assert!(parse(args).check_local().is_ok(), "{args:?}");
        }
        // anything else after fake= is a bad --net, as before
        let bad = parse(&["--net", "fake=all", "--", "x"]);
        assert_eq!(bad.unbuilt(), None);
        assert!(bad.check_local().is_err());
        assert_eq!(shell_unbuilt(&["--net", "fake"]), None);
    }

    #[test]
    fn ttl() {
        assert_eq!(parse_ttl("90s", 1800).unwrap(), 90);
        assert_eq!(parse_ttl("10m", 1800).unwrap(), 600);
        assert_eq!(parse_ttl("45", 1800).unwrap(), 45);
        assert!(parse_ttl("1h", 1800).is_err());
        assert!(parse_ttl("5s", 1800).is_err());
        assert!(parse_ttl("x", 1800).is_err());
    }

    fn parse(args: &[&str]) -> RunArgs {
        #[derive(clap::Parser)]
        struct T {
            #[command(flatten)]
            a: RunArgs,
        }
        <T as clap::Parser>::try_parse_from(std::iter::once("run").chain(args.iter().copied()))
            .unwrap()
            .a
    }

    #[test]
    fn expose_needs_a_network_and_this_machine() {
        let a = parse(&["--expose", "3000", "--", "true"]);
        assert_eq!(a.expose, Some(3000));
        let msg = |r: Result<()>| r.unwrap_err().to_string();
        assert!(msg(expose_ok(&a, net::Mode::None)).contains("--expose needs a network"));
        for m in [net::Mode::Web, net::Mode::Open, net::Mode::Fake] {
            assert!(expose_ok(&a, m).is_ok());
        }
        let n = "0123456789abcdef0123456789abcdef";
        let r = parse(&[
            "--expose",
            "3000",
            "--remote",
            &format!("2:{n}"),
            "--",
            "true",
        ]);
        assert!(msg(expose_ok(&r, net::Mode::Web)).contains("-H"));
        // nothing asked, nothing checked
        assert!(expose_ok(&parse(&["--", "true"]), net::Mode::None).is_ok());
        // no port 0, nothing past 65535, and it's a run flag only
        #[derive(clap::Parser)]
        struct T {
            #[command(flatten)]
            a: RunArgs,
        }
        for bad in ["0", "65536", "web"] {
            assert!(
                <T as clap::Parser>::try_parse_from(["run", "--expose", bad, "--", "true"])
                    .is_err(),
                "{bad}"
            );
        }
        assert!(shell_run_args_for_test().expose.is_none());
    }

    fn shell_run_args_for_test() -> RunArgs {
        #[derive(clap::Parser)]
        struct S {
            #[command(flatten)]
            a: ShellArgs,
        }
        shell_run_args(&<S as clap::Parser>::try_parse_from(["shell"]).unwrap().a)
    }

    #[test]
    fn remote_argv_round_trips() {
        let n = "0123456789abcdef0123456789abcdef";
        let a = parse(&[
            "--img",
            "alpine --net open",
            "--mem",
            "1024",
            "--ttl",
            "90s",
            "--net",
            "web",
            "--status-fd",
            "3",
            "--json-fd",
            "4",
            "--no-wait",
            "--",
            "echo",
            "--net open",
            "a b",
        ]);
        let argv = a.remote_argv(n, false);
        assert_eq!(
            argv,
            [
                "run",
                "--remote",
                &format!("2:{n}"),
                "--mem",
                "1024",
                "--ttl",
                "90s",
                "--net",
                "web",
                "--img",
                "alpine --net open",
                "--no-wait",
                "--",
                "echo",
                "--net open",
                "a b"
            ]
        );
        // the far end parses it back to the same run, the hostile --img still
        // one value, and never the client's fds
        let back = parse(&argv[1..].iter().map(String::as_str).collect::<Vec<_>>());
        assert_eq!(back.img, "alpine --net open");
        assert_eq!((back.status_fd, back.json_fd), (None, None));
        assert_eq!(back.cmd, ["echo", "--net open", "a b"]);
        assert_eq!(back.remote_nonce(), Some(n));
        assert!(a.check_local().is_err(), "a bad image name is caught here");
        let j = parse(&["--in", "tar", "--result", "tar", "--", "x"]).remote_argv(n, true);
        assert_eq!(
            j[3..],
            [
                "--img", "alpine", "--in", "tar", "--result", "tar", "--json", "--", "x"
            ]
        );
    }

    #[test]
    fn remote_argv_keeps_a_flag_shaped_value_with_its_option() {
        let n = "0123456789abcdef0123456789abcdef";
        let a = parse(&["--img=-weird", "--", "x"]);
        let argv = a.remote_argv(n, false);
        assert!(argv.contains(&"--img=-weird".to_string()), "{argv:?}");
        assert!(!argv.contains(&"-weird".to_string()), "{argv:?}");
        let back = parse(&argv[1..].iter().map(String::as_str).collect::<Vec<_>>());
        assert_eq!(back.img, "-weird");
    }

    #[test]
    fn remote_argv_takes_the_log_mode() {
        let n = "0123456789abcdef0123456789abcdef";
        for (mode, want) in [
            ("none", Some("none")),
            ("full", Some("full")),
            ("summary", None),
        ] {
            let argv = parse(&["--log", mode, "--", "x"]).remote_argv(n, false);
            let at = argv.iter().position(|w| w == "--log");
            assert_eq!(at.map(|i| argv[i + 1].as_str()), want, "{mode}");
            let back = parse(&argv[1..].iter().map(String::as_str).collect::<Vec<_>>());
            assert!(back.log == parse(&["--log", mode, "--", "x"]).log);
        }
        #[derive(clap::Parser)]
        struct S {
            #[command(flatten)]
            a: ShellArgs,
        }
        let s = <S as clap::Parser>::try_parse_from(["shell", "--log", "none", "debian"]).unwrap();
        let sh = shell_run_args(&s.a).remote_argv(n, false);
        assert_eq!(sh[3..], ["--log", "none", "--", "debian"]);
    }

    #[test]
    fn json_marks() {
        let n = "0123456789abcdef0123456789abcdef";
        assert_eq!(json_nonce(n).as_deref(), Ok(n));
        assert!(json_nonce("A1b2-C3d4-E5f6-G7h8").is_ok());
        for bad in [
            "",
            "short",
            "0123456789abcde",
            &"a".repeat(65),
            "0123456789abcdef 1",
            "0123456789abcdef\n",
        ] {
            assert!(json_nonce(bad).is_err(), "{bad:?}");
        }
        // the client marks its own json, the far end never gets the nonce
        let a = parse(&["--json-mark", n, "--json-fd", "2", "--", "x"]);
        assert!(!a.remote_argv(n, false).iter().any(|w| w.contains("json")));
    }

    #[test]
    fn remote_flag() {
        let n = "0123456789abcdef0123456789abcdef";
        for p in ["1", "2"] {
            let r = format!("{p}:{n}");
            assert_eq!(remote_nonce(&r).as_deref(), Ok(r.as_str()));
        }
        let three = remote_nonce(&format!("3:{n}")).unwrap_err();
        assert!(three.contains("speaks remote protocols 1 to 2, the caller asked for 3"));
        let a = parse(&["--remote", &format!("2:{n}"), "--", "x"]);
        assert_eq!((a.remote_proto(), a.remote_nonce()), (Some(2), Some(n)));
        for bad in [
            n.to_string(),
            format!("02:{n}"),
            format!("12:{n}"),
            format!("1:{}", &n[1..]),
            format!("1:{}", n.to_uppercase()),
            format!("1:{n}0"),
        ] {
            assert!(remote_nonce(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn quoting() {
        assert_eq!(
            command_string(&["make && make test".into()]),
            "make && make test"
        );
        assert_eq!(
            command_string(&["printf".into(), "%s\n".into(), "a b".into()]),
            "printf '%s\n' 'a b'"
        );
        assert_eq!(sh_quote("it's"), r"'it'\''s'");
    }
}
