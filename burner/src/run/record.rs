//! how a run went, noted where burner decides it. the --status-fd line and
//! the json result are both made from this

use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{EXIT_INTERRUPTED, EXIT_USAGE};
use crate::json::{Kind, Problem};

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RunOutcome {
    Exited,
    Timeout,
    Killed,
    Interrupted,
    Busy,
    SandboxError,
    InputError,
    Poweroff,
    Reboot,
    /// the shell was left with ~.
    Detached,
    // burner -H: no address answered or ssh failed, burner didn't start
    // there, the connection went during the run
    Unreachable,
    RemoteError,
    Lost,
}

impl RunOutcome {
    /// for --status-fd, whose readers only know the outcomes it had before
    /// remote hosts
    fn legacy(self) -> &'static str {
        match self {
            RunOutcome::Exited => "exited",
            RunOutcome::Timeout => "timeout",
            RunOutcome::Killed => "killed",
            RunOutcome::Interrupted => "interrupted",
            RunOutcome::Busy => "busy",
            RunOutcome::InputError => "input_error",
            RunOutcome::Poweroff => "poweroff",
            RunOutcome::Reboot => "reboot",
            RunOutcome::Detached => "detached",
            RunOutcome::SandboxError
            | RunOutcome::Unreachable
            | RunOutcome::RemoteError
            | RunOutcome::Lost => "sandbox_error",
        }
    }

    fn kind(self) -> Kind {
        match self {
            RunOutcome::Exited | RunOutcome::Detached | RunOutcome::SandboxError => Kind::Sandbox,
            RunOutcome::Timeout => Kind::Timeout,
            RunOutcome::Killed => Kind::Killed,
            RunOutcome::Interrupted => Kind::Interrupted,
            RunOutcome::Busy => Kind::Busy,
            RunOutcome::InputError => Kind::Input,
            RunOutcome::Poweroff => Kind::Poweroff,
            RunOutcome::Reboot => Kind::Reboot,
            RunOutcome::Unreachable => Kind::Unreachable,
            RunOutcome::RemoteError => Kind::RemoteError,
            RunOutcome::Lost => Kind::Lost,
        }
    }
}

/// how guest init said a shell ended
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ShellEnd {
    Exit,
    Poweroff,
    Reboot,
    NoStart,
    Lost,
    /// an image whose guest init doesn't say
    Legacy,
}

// the run log reads a result back with these types, so its own record is
// checked as strictly as burner writes it
#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct VmInfo {
    pub img: String,
    pub backend: &'static str,
    pub vcpus: u32,
    pub mem_mib: u32,
    pub disk_gib: u32,
    pub ttl_secs: u32,
    pub net: &'static str,
    pub tag: Option<String>,
    /// the guest protocol the run spoke, null in a record from before 0.4
    pub guest_proto: Option<u32>,
    /// who the job or shell ran as: root, or burner with --user
    pub user: Option<&'static str>,
}

/// VmInfo as it's read back: its words are one of those burner writes
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VmRead {
    img: String,
    backend: String,
    vcpus: u32,
    mem_mib: u32,
    disk_gib: u32,
    ttl_secs: u32,
    net: String,
    tag: Option<String>,
    #[serde(default)]
    guest_proto: Option<u32>,
    #[serde(default)]
    user: Option<String>,
}

// by hand: a derive would want 'de: 'static for the &'static str fields
impl<'de> Deserialize<'de> for VmInfo {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<VmInfo, D::Error> {
        VmInfo::try_from(VmRead::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

impl TryFrom<VmRead> for VmInfo {
    type Error = String;
    fn try_from(v: VmRead) -> Result<VmInfo, String> {
        let word = |s: &str, words: &[&'static str]| {
            words
                .iter()
                .copied()
                .find(|w| *w == s)
                .ok_or_else(|| format!("{s:?} isn't a word burner writes here"))
        };
        Ok(VmInfo {
            backend: word(&v.backend, &["firecracker", "libkrun"])?,
            net: word(&v.net, &["none", "fake", "fake=sni", "web", "open"])?,
            img: v.img,
            vcpus: v.vcpus,
            mem_mib: v.mem_mib,
            disk_gib: v.disk_gib,
            ttl_secs: v.ttl_secs,
            tag: v.tag,
            guest_proto: v.guest_proto,
            user: v
                .user
                .as_deref()
                .map(|u| word(u, &["root", "burner"]))
                .transpose()?,
        })
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Timing {
    pub queue: Option<f64>,
    pub prepare: Option<f64>,
    pub boot: Option<f64>,
    pub command: Option<f64>,
    pub collect: Option<f64>,
    pub teardown: Option<f64>,
    /// the inspector VM, boot to parse (--report). null without one
    #[serde(default)]
    pub inspect: Option<f64>,
    /// seconds the network ran at net.rate. null without a network, or
    /// where it wasn't measured
    #[serde(default)]
    pub net_capped: Option<f64>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct OutputInfo {
    /// what the command wrote in all, null when the result never came
    pub bytes: Option<u64>,
    /// written to the caller while it ran
    pub live_bytes: u64,
    /// past the log's cap, not kept
    pub skipped_bytes: u64,
    /// a reader too slow for the live output lost some
    pub dropped: bool,
    /// split (protocol 2) or merged (protocol 1, --merge-output). null in a
    /// record from before 0.4, which was merged
    #[serde(default)]
    pub streams: Option<Streams>,
    /// split only: each stream's own counts. bytes, live_bytes and
    /// skipped_bytes above are both together
    #[serde(default)]
    pub stdout_bytes: Option<u64>,
    #[serde(default)]
    pub stderr_bytes: Option<u64>,
    #[serde(default)]
    pub stderr_live_bytes: Option<u64>,
    #[serde(default)]
    pub stderr_skipped_bytes: Option<u64>,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Streams {
    Split,
    Merged,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TarInfo {
    pub bytes: u64,
    pub delivered: bool,
}

#[derive(Serialize, Deserialize, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RunResult {
    pub id: String,
    pub outcome: RunOutcome,
    /// the command's exit code, only when outcome is exited
    pub rc: Option<i32>,
    pub shell_end: Option<ShellEnd>,
    /// what guest init wrote to result/error: the guest's words, not burner's
    pub guest_error: Option<String>,
    /// what was wrong with the result the guest left, in words that can quote
    /// names it chose
    pub guest_result: Option<String>,
    pub secs: f64,
    pub timing_secs: Timing,
    pub vm: Option<VmInfo>,
    pub output: Option<OutputInfo>,
    pub result_tar: Option<TarInfo>,
    /// the connection log, null for a run without a network
    pub network: Option<crate::netlog::NetLog>,
    /// what --report saw, null without it
    pub files: Option<Files>,
    pub processes: Option<Processes>,
}

// the report's shapes (docs/json.md). guest text in them, paths, link
// targets and argv, is escaped by guesttext::escape. the words are open
// lists: a reader treats one it doesn't know as not seen

/// result.files: what the job left on its scratch disk, as an inspector VM
/// listed it after the run. the counts and lists are null when not seen
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Files {
    pub seen: bool,
    /// inspector, null when not seen
    pub by: Option<String>,
    /// why not: image_proto, no_helper, stopped, no_vm, scratch_unreadable,
    /// inspector_failed, inspector_timeout, remote_old
    pub why: Option<String>,
    /// false when anything may be missing: a cap, a timeout, rows cut
    pub complete: bool,
    pub created: Option<u64>,
    pub changed: Option<u64>,
    pub deleted: Option<u64>,
    pub written_bytes: Option<u64>,
    pub listed: Option<u64>,
    pub not_listed: Option<u64>,
    pub hashed: Option<u64>,
    pub not_hashed: Option<u64>,
    pub rows_cut: Option<u64>,
    pub dirs: Option<Vec<DirRollup>>,
    pub entries: Option<Vec<FileEntry>>,
    /// dirs the image keeps on the scratch disk outside the overlay
    /// (images/NAME/scratch-dirs, like /var/lib/docker), which the list
    /// can't see: complete is false when there are any. left out when none
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_inspected: Option<Vec<String>>,
}

/// the entries under one dir, counted
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DirRollup {
    pub path: String,
    pub created: u64,
    pub changed: u64,
    pub deleted: u64,
    pub bytes: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct FileEntry {
    pub path: String,
    /// created, changed, deleted or replaced
    pub change: String,
    /// file, dir, link, fifo, socket, device or other
    pub kind: String,
    /// octal with the setuid, setgid and sticky bits: "4755"
    pub mode: String,
    pub uid: u32,
    pub gid: u32,
    pub size_bytes: u64,
    pub mtime_unix: i64,
    /// regular files, 64 lowercase hex
    pub sha256: Option<String>,
    /// a link's target
    pub target: Option<String>,
    /// for changed: content, mode, owner, size, kind
    pub what: Vec<String>,
    /// what the image had there, null for created
    pub was: Option<Was>,
    /// burner's word for where it is: setuid, startup, login, preload,
    /// source, profile, cron, path
    pub notable: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Was {
    pub kind: String,
    pub mode: String,
    pub uid: u32,
    pub gid: u32,
    pub size_bytes: u64,
}

/// result.processes: what ran in the VM, by its own account
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Processes {
    pub seen: bool,
    /// guest, null when not seen
    pub by: Option<String>,
    /// as for files, and no_listener
    pub why: Option<String>,
    pub complete: bool,
    pub started: Option<u64>,
    pub programs: Option<u64>,
    /// events the guest kernel dropped
    pub lost: Option<u64>,
    pub not_listed: Option<u64>,
    pub rows_cut: Option<u64>,
    pub execs: Option<Vec<Exec>>,
    /// what guest init stopped after the job exited
    pub left_running: Option<Vec<Running>>,
    pub services: Option<Vec<Service>>,
}

/// execs folded by exe and argv: t, pid, ppid, uid and exit are the first one's
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Exec {
    /// seconds since the job started, guest clock
    pub t: f64,
    pub exe: String,
    pub argv: Vec<String>,
    pub uid: u32,
    pub pid: u32,
    pub ppid: u32,
    pub count: u64,
    /// null while it ran or when the exit was lost
    pub exit: Option<i32>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Running {
    pub exe: String,
    pub argv: Vec<String>,
}

/// a service the job asked for: a call to the systemctl stand-in, or on an
/// image with systemd as pid 1 a unit systemd itself reports
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Service {
    /// seconds since the job started, null when the source doesn't say
    pub t: Option<f64>,
    /// systemctl, service, rc-service, rc-update, or systemd
    pub tool: String,
    /// the arguments after the tool
    pub argv: Vec<String>,
    pub uid: Option<u32>,
    /// stand-in or systemd: who's telling
    pub source: String,
    /// what it got to, as many as apply: asked, enabled, running, failed.
    /// empty when the source doesn't say
    pub states: Vec<String>,
}

#[derive(Clone, Copy)]
pub(super) enum Mark {
    Queue,
    Slot,
    Launched,
    Begun,
    Ended,
}

#[derive(Default)]
struct Rec {
    id: Option<String>,
    outcome: Option<(RunOutcome, Option<i32>)>,
    /// why the outcome is what it is: errors[0]
    reason: Option<Problem>,
    shell_end: Option<ShellEnd>,
    guest_error: Option<String>,
    guest_result: Option<String>,
    vm: Option<VmInfo>,
    marks: [Option<Instant>; 5],
    teardown: Option<Duration>,
    output: Option<OutputInfo>,
    result_tar: Option<TarInfo>,
    network: Option<crate::netlog::NetLog>,
    /// past the flag checks: a run that ends without a result from here on
    /// was refused, and the run log keeps a record of it
    planned: bool,
    files: Option<Files>,
    processes: Option<Processes>,
    inspect: Option<f64>,
    net_capped: Option<f64>,
}

static REC: Mutex<Option<Rec>> = Mutex::new(None);

fn with<T>(f: impl FnOnce(&mut Rec) -> T) -> T {
    let mut g = REC.lock().unwrap_or_else(|e| e.into_inner());
    f(g.get_or_insert_with(Rec::default))
}

/// how the run ended so far, and why when it's not a plain exit. a later
/// call wins, the reason it replaces stays in the errors
pub(super) fn set_outcome(o: RunOutcome, rc: Option<i32>, why: Option<(Kind, String)>) {
    with(|r| {
        r.outcome = Some((o, rc));
        if let Some(old) = r.reason.take() {
            crate::json::note_error(old.kind, old.message, false);
        }
        r.reason = why.map(|(kind, message)| Problem { kind, message });
    })
}

/// the flags were fine: what fails from here is the run's own refusal
pub(super) fn set_planned() {
    with(|r| r.planned = true)
}

pub(super) fn set_id(id: &str) {
    with(|r| r.id = Some(id.into()))
}

pub(super) fn set_vm(vm: VmInfo) {
    with(|r| r.vm = Some(vm))
}

pub(super) fn set_shell_end(e: ShellEnd) {
    with(|r| r.shell_end = Some(e))
}

pub(super) fn set_guest_error(text: String) {
    with(|r| r.guest_error = Some(text))
}

pub(super) fn set_guest_result(text: String) {
    with(|r| r.guest_result = Some(text))
}

pub(super) fn set_output(o: OutputInfo) {
    with(|r| r.output = Some(o))
}

pub(super) fn set_tar(t: TarInfo) {
    with(|r| r.result_tar = Some(t))
}

pub(super) fn set_network(n: crate::netlog::NetLog) {
    with(|r| r.network = Some(n))
}

/// the run as it stands, for the report printed before the json: how it
/// ended so far (rc only for an exit), the time since it was queued, and
/// its parts as the report reads them
pub(super) fn peek() -> (RunOutcome, Option<i32>, f64, Value) {
    with(|r| {
        let (o, rc) = r.outcome.unwrap_or((RunOutcome::SandboxError, None));
        let secs = r.marks[Mark::Queue as usize].map_or(0.0, |q| q.elapsed().as_secs_f64());
        let parts = json!({"files": r.files, "processes": r.processes,
                           "timing_secs": {"net_capped": r.net_capped}});
        (o, rc.filter(|_| o == RunOutcome::Exited), secs, parts)
    })
}

/// --report's parts
pub(super) fn set_report(f: Files, p: Processes) {
    with(|r| {
        r.files = Some(f);
        r.processes = Some(p);
    })
}

pub(super) fn set_inspect(secs: f64) {
    with(|r| r.inspect = Some(secs))
}

/// linux only until macnet counts the time its bucket was empty
#[cfg_attr(target_os = "macos", allow(dead_code))]
pub(super) fn set_net_capped(secs: f64) {
    with(|r| r.net_capped = Some((secs * 10.0).round() / 10.0))
}

pub(super) fn mark(m: Mark) {
    mark_at(m, Instant::now())
}

pub(super) fn mark_at(m: Mark, t: Instant) {
    with(|r| {
        r.marks[m as usize].get_or_insert(t);
    })
}

pub(super) fn add_teardown(d: Duration) {
    with(|r| *r.teardown.get_or_insert_default() += d)
}

fn secs(d: Duration) -> f64 {
    (d.as_secs_f64() * 1000.0).round() / 1000.0
}

/// what a run ended with, for both the status line and the json
pub struct Finished {
    pub code: u8,
    /// failed on its arguments, before there was an outcome
    pub usage: bool,
    pub outcome: RunOutcome,
    pub rc: Option<i32>,
    pub id: Option<String>,
    /// unrounded, the status line rounds it its own way
    pub secs: f64,
    /// null for a usage error and for a run that failed before it had an id
    pub result: Option<RunResult>,
    /// why it ended the way it did, errors[0] in the json
    pub reason: Option<Problem>,
    /// it got past its flags and ended without a result: the image, the
    /// limits or its input said no. the run log keeps these too
    pub refused: bool,
}

/// `start` is when burner started on the run, `failed` the error it ended
/// with, if it did
pub(super) fn finish(start: Instant, code: u8, failed: Option<Problem>) -> Finished {
    with(|r| r.finish(start, Instant::now(), code, failed))
}

impl Rec {
    fn finish(
        &mut self,
        start: Instant,
        now: Instant,
        code: u8,
        failed: Option<Problem>,
    ) -> Finished {
        let r = self;
        // a usage error never gets as far as an outcome, a command's own exit 2 does
        let usage = r.outcome.is_none() && code == EXIT_USAGE;
        let (outcome, rc) = r.outcome.unwrap_or(match code {
            EXIT_INTERRUPTED => (RunOutcome::Interrupted, None),
            _ => (RunOutcome::SandboxError, None),
        });
        let rc = rc.filter(|_| outcome == RunOutcome::Exited);
        // the error a run ended with is the last word on it
        let mut reason = match failed {
            Some(p) => {
                if let Some(old) = r.reason.take() {
                    crate::json::note_error(old.kind, old.message, false);
                }
                Some(p)
            }
            None => r.reason.take(),
        };
        if reason.is_none()
            && !matches!(outcome, RunOutcome::Exited | RunOutcome::Detached)
            && !usage
        {
            reason = Some(Problem {
                kind: outcome.kind(),
                message: format!("the run ended as {}", outcome.legacy()),
            });
        }
        let m = |i: Mark| r.marks[i as usize];
        let span = |a: Mark, b: Mark| Some(m(b)?.saturating_duration_since(m(a)?));
        let teardown = r.teardown.unwrap_or_default();
        let timing = Timing {
            queue: span(Mark::Queue, Mark::Slot).map(secs),
            prepare: m(Mark::Queue)
                .map(|q| q.saturating_duration_since(start))
                .zip(span(Mark::Slot, Mark::Launched))
                .map(|(a, b)| secs(a + b)),
            boot: span(Mark::Launched, Mark::Begun).map(secs),
            command: span(Mark::Begun, Mark::Ended).map(secs),
            collect: m(Mark::Ended)
                .map(|e| secs(now.saturating_duration_since(e).saturating_sub(teardown))),
            teardown: r.teardown.map(secs),
            inspect: r.inspect,
            net_capped: r.net_capped,
        };
        let total = secs(now.saturating_duration_since(start));
        let result = r.id.clone().filter(|_| !usage).map(|id| RunResult {
            id,
            outcome,
            rc,
            shell_end: r.shell_end,
            guest_error: r.guest_error.clone(),
            guest_result: r.guest_result.clone(),
            secs: total,
            timing_secs: timing,
            vm: r.vm.clone(),
            output: r.output.clone(),
            result_tar: r.result_tar.clone(),
            network: r.network.clone(),
            files: r.files.clone(),
            processes: r.processes.clone(),
        });
        Finished {
            code,
            usage,
            outcome,
            rc,
            id: r.id.clone(),
            secs: now.saturating_duration_since(start).as_secs_f64(),
            refused: r.planned && result.is_none(),
            result,
            reason,
        }
    }
}

/// a burner -H run that ended without the far end saying how: no address
/// answered, burner didn't start there, the connection went. `id` when the
/// far end had said which VM it started
pub fn client_end(
    start: Instant,
    code: u8,
    outcome: RunOutcome,
    id: Option<&str>,
    why: Problem,
) -> Finished {
    with(|r| {
        if let Some(id) = id {
            r.id = Some(id.into());
        }
        r.outcome = Some((outcome, None));
        r.finish(start, Instant::now(), code, Some(why))
    })
}

/// the --status-fd line for a burner -H run, from the json the far end
/// ended with. its own words for the outcome, mapped the way a local line
/// maps them; one this burner doesn't know is a sandbox error
pub fn status_line_of(env: &Value, code: u8, secs: f64) -> String {
    let r = env.get("result").filter(|r| r.is_object());
    let outcome = match r.and_then(|r| r.get("outcome")).cloned() {
        Some(o) => serde_json::from_value::<RunOutcome>(o)
            .map(RunOutcome::legacy)
            .unwrap_or("sandbox_error"),
        None if code == EXIT_USAGE => "usage",
        None if code == EXIT_INTERRUPTED => "interrupted",
        None => "sandbox_error",
    };
    let rc = r
        .and_then(|r| r.get("rc"))
        .and_then(Value::as_i64)
        .filter(|rc| (0..=255).contains(rc) && outcome == "exited");
    let id = r
        .and_then(|r| r.get("id"))
        .and_then(Value::as_str)
        .filter(|id| crate::ledger::valid_id(id));
    let secs = r
        .and_then(|r| r.get("secs"))
        .and_then(Value::as_f64)
        .filter(|s| s.is_finite() && *s >= 0.0)
        .unwrap_or(secs);
    json!({"outcome": outcome, "rc": rc, "exit": code, "id": id,
           "secs": (secs * 10.0).round() / 10.0})
    .to_string()
        + "\n"
}

impl Finished {
    /// the --status-fd line, byte for byte what burner wrote before the json:
    /// sorted keys, secs to a tenth, usage when the run never got going
    pub fn status_line(&self) -> String {
        let outcome = match self.usage {
            true => "usage",
            false => self.outcome.legacy(),
        };
        json!({"outcome": outcome, "rc": self.rc, "exit": self.code, "id": self.id,
               "secs": (self.secs * 10.0).round() / 10.0})
        .to_string()
            + "\n"
    }

    pub fn ok(&self) -> bool {
        self.result.is_some() && matches!(self.outcome, RunOutcome::Exited | RunOutcome::Detached)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(o: Option<(RunOutcome, Option<i32>)>) -> Rec {
        Rec {
            id: Some("burner-3f9a1c2b7d10".into()),
            outcome: o,
            ..Default::default()
        }
    }

    fn line(o: Option<(RunOutcome, Option<i32>)>, code: u8) -> String {
        let t = Instant::now();
        rec(o)
            .finish(t, t + Duration::from_millis(10_449), code, None)
            .status_line()
    }

    #[test]
    fn status_line_as_before() {
        let id = "burner-3f9a1c2b7d10";
        let want = |o: &str, rc: &str, code: u8| {
            format!(r#"{{"exit":{code},"id":"{id}","outcome":"{o}","rc":{rc},"secs":10.4}}"#) + "\n"
        };
        assert_eq!(
            line(Some((RunOutcome::Exited, Some(3))), 3),
            want("exited", "3", 3)
        );
        // a command's own exit 2 isn't a usage error
        assert_eq!(
            line(Some((RunOutcome::Exited, Some(2))), 2),
            want("exited", "2", 2)
        );
        assert_eq!(
            line(Some((RunOutcome::Timeout, None)), 124),
            want("timeout", "null", 124)
        );
        assert_eq!(
            line(Some((RunOutcome::InputError, None)), 125),
            want("input_error", "null", 125)
        );
        assert_eq!(
            line(Some((RunOutcome::Poweroff, None)), 125),
            want("poweroff", "null", 125)
        );
        assert_eq!(
            line(Some((RunOutcome::Busy, None)), 125),
            want("busy", "null", 125)
        );
        // outcomes newer than the line map down to ones a wrapper knows
        for o in [
            RunOutcome::Unreachable,
            RunOutcome::RemoteError,
            RunOutcome::Lost,
        ] {
            assert_eq!(
                line(Some((o, None)), 125),
                want("sandbox_error", "null", 125)
            );
        }
        assert_eq!(line(None, 2), want("usage", "null", 2));
        assert_eq!(line(None, 130), want("interrupted", "null", 130));
        assert_eq!(line(None, 125), want("sandbox_error", "null", 125));
        let t = Instant::now();
        let none = Rec::default().finish(t, t, 125, None).status_line();
        assert_eq!(
            none,
            r#"{"exit":125,"id":null,"outcome":"sandbox_error","rc":null,"secs":0.0}"#.to_string()
                + "\n"
        );
    }

    #[test]
    fn status_lines_from_the_far_end() {
        let env: Value = serde_json::from_str(
            r#"{"exit":3,"result":{"id":"burner-3f9a1c2b7d10","outcome":"exited","rc":3,"secs":10.449}}"#,
        )
        .unwrap();
        assert_eq!(
            status_line_of(&env, 3, 0.0),
            r#"{"exit":3,"id":"burner-3f9a1c2b7d10","outcome":"exited","rc":3,"secs":10.4}"#
                .to_string()
                + "\n"
        );
        // an outcome from a newer burner, an id that isn't one, no result
        let odd: Value = serde_json::from_str(
            r#"{"result":{"id":"x/../y","outcome":"teleported","rc":3,"secs":"soon"}}"#,
        )
        .unwrap();
        assert_eq!(
            status_line_of(&odd, 125, 2.04),
            r#"{"exit":125,"id":null,"outcome":"sandbox_error","rc":null,"secs":2.0}"#.to_string()
                + "\n"
        );
        let none: Value = serde_json::from_str(r#"{"result":null}"#).unwrap();
        assert!(status_line_of(&none, 2, 0.0).contains(r#""outcome":"usage""#));
    }

    #[test]
    fn run_result_json() {
        let t = Instant::now();
        let ms = |n| t + Duration::from_millis(n);
        let mut r = rec(Some((RunOutcome::Exited, Some(3))));
        r.vm = Some(VmInfo {
            img: "alpine".into(),
            backend: "firecracker",
            vcpus: 1,
            mem_mib: 512,
            disk_gib: 2,
            ttl_secs: 600,
            net: "web",
            tag: None,
            guest_proto: Some(2),
            user: Some("burner"),
        });
        r.marks = [
            Some(ms(100)),
            Some(ms(100)),
            Some(ms(500)),
            Some(ms(2100)),
            Some(ms(2600)),
        ];
        r.teardown = Some(Duration::from_millis(300));
        r.output = Some(OutputInfo {
            bytes: Some(1834),
            live_bytes: 1834,
            skipped_bytes: 0,
            dropped: false,
            streams: Some(Streams::Split),
            stdout_bytes: Some(1800),
            stderr_bytes: Some(34),
            stderr_live_bytes: Some(34),
            stderr_skipped_bytes: Some(0),
        });
        let f = r.finish(t, ms(3000), 3, None);
        assert!(f.ok() && f.reason.is_none());
        assert_eq!(
            serde_json::to_string(&f.result).unwrap(),
            r#"{"id":"burner-3f9a1c2b7d10","outcome":"exited","rc":3,"shell_end":null,"guest_error":null,"guest_result":null,"secs":3.0,"timing_secs":{"queue":0.0,"prepare":0.5,"boot":1.6,"command":0.5,"collect":0.1,"teardown":0.3,"inspect":null,"net_capped":null},"vm":{"img":"alpine","backend":"firecracker","vcpus":1,"mem_mib":512,"disk_gib":2,"ttl_secs":600,"net":"web","tag":null,"guest_proto":2,"user":"burner"},"output":{"bytes":1834,"live_bytes":1834,"skipped_bytes":0,"dropped":false,"streams":"split","stdout_bytes":1800,"stderr_bytes":34,"stderr_live_bytes":34,"stderr_skipped_bytes":0},"result_tar":null,"network":null,"files":null,"processes":null}"#
        );
    }

    #[test]
    fn report_shapes() {
        let f = Files {
            seen: false,
            by: None,
            why: Some("image_proto".into()),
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
        };
        let j = serde_json::to_string(&f).unwrap();
        assert_eq!(
            j,
            r#"{"seen":false,"by":null,"why":"image_proto","complete":false,"created":null,"changed":null,"deleted":null,"written_bytes":null,"listed":null,"not_listed":null,"hashed":null,"not_hashed":null,"rows_cut":null,"dirs":null,"entries":null}"#
        );
        assert_eq!(serde_json::from_str::<Files>(&j).unwrap(), f);
        let s: Service = serde_json::from_str(
            r#"{"t":31.5,"tool":"systemctl","argv":["enable","--now","x"],"uid":0,"source":"stand-in","states":["asked"]}"#,
        )
        .unwrap();
        assert_eq!((s.source.as_str(), s.argv.len()), ("stand-in", 3));
        let s: Service = serde_json::from_str(
            r#"{"t":null,"tool":"systemd","argv":["ollama.service"],"uid":null,"source":"systemd","states":["enabled","running"]}"#,
        )
        .unwrap();
        assert_eq!(s.states, ["enabled", "running"]);
        // the record reads back strictly
        assert!(
            serde_json::from_str::<Running>(r#"{"exe":"/bin/sleep","argv":[],"pid":3}"#).is_err()
        );
    }

    #[test]
    fn reasons() {
        let t = Instant::now();
        // a usage error has no result, whatever id it got
        let f = rec(None).finish(t, t, EXIT_USAGE, None);
        assert!(f.result.is_none() && f.usage && !f.ok());
        // the error a run ended with wins over what it noted before
        let mut r = rec(None);
        r.reason = Some(Problem {
            kind: Kind::Timeout,
            message: "a".into(),
        });
        let failed = Problem {
            kind: Kind::Busy,
            message: "b".into(),
        };
        let f = r.finish(t, t, 125, Some(failed.clone()));
        assert_eq!(f.reason, Some(failed));
        // a failure always says why, even where nothing did
        let f = rec(Some((RunOutcome::SandboxError, None))).finish(t, t, 125, None);
        assert_eq!(f.reason.map(|p| p.kind), Some(Kind::Sandbox));
        assert!(
            rec(Some((RunOutcome::Detached, None)))
                .finish(t, t, 0, None)
                .ok()
        );
    }
}
