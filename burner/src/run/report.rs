//! what --report shows, and the guest's records behind it. the parser child
//! turns guest init's lines (the stand-in's calls now; exec events and the
//! file list as they come) into one json object on fd 6, and the parent
//! reads that back as hostile: strict types, every guest string checked to
//! be escaped, every word one burner writes, every list cut to its cap

use serde::{Deserialize, Serialize};

use super::record::{Files, Processes, Service};
use super::records::{arg, text};
use crate::guesttext;

/// result/services as guest init copies it
pub const SERVICES_CAP: u64 = 256 << 10;
/// the stand-in's calls kept as rows; past this they're counted
pub const SERVICE_ROWS: usize = 500;
/// a guest line past this is dropped and counted
const LINE_CAP: usize = 20 << 10;
/// the shortest lines that parse, with their newline: `S - - systemd -
/// systemd` and `S - - stand-in - service`, and the shortest one that's
/// counted unreadable (a byte and its newline). what fits in SERVICES_CAP
/// bounds the counts
const LINE_MIN: u64 = 24;
const STAND_IN_MIN: u64 = 25;
const BAD_MIN: u64 = 2;
/// arguments kept per call, and characters per argument after escaping
const ARGS: usize = 64;
const ARG_CHARS: usize = 256;
/// what the parent reads back of fd 6: files under 512K, processes under
/// 256K, the services rows
pub const REPORT_CAP: u64 = 2 << 20;

/// fd 6's one line
#[derive(Serialize, Deserialize, Debug, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct GuestReport {
    /// the calls, the first SERVICE_ROWS of them
    pub services: Vec<Service>,
    /// every record of result/services, rows or not: the stand-in's calls,
    /// and on an image with systemd as pid 1 the units systemd started
    pub services_calls: u64,
    /// the ones of those that were the stand-in's (source stand-in)
    #[serde(default)]
    pub stand_in_calls: u64,
    /// guest init cut its copy at SERVICES_CAP
    pub services_cut: bool,
    /// lines that didn't parse, dropped
    pub services_bad: u64,
    /// the exec listener's events, folded (--report)
    #[serde(default)]
    pub processes: Option<Processes>,
    /// the inspector VM's file list (--report)
    #[serde(default)]
    pub files: Option<Files>,
}

impl GuestReport {
    pub fn is_empty(&self) -> bool {
        self.services_calls == 0
            && self.services_bad == 0
            && !self.services_cut
            && self.processes.is_none()
            && self.files.is_none()
    }
}

/// the parser's fd 6 as it left it, read back as hostile. None when it
/// doesn't read: not seen, never an empty list
pub fn read_back(path: &std::path::Path) -> Option<GuestReport> {
    use std::io::Read;
    let f = std::fs::File::open(path).ok()?;
    let mut b = Vec::new();
    f.take(REPORT_CAP + 1).read_to_end(&mut b).ok()?;
    reread(&b)
}

/// the words files.why and processes.why take
pub const WHYS: &[&str] = &[
    "image_proto",
    "no_helper",
    "stopped",
    "no_vm",
    "scratch_unreadable",
    "inspector_failed",
    "inspector_timeout",
    "remote_old",
    "no_listener",
];

pub fn why_word(w: &str) -> Option<&'static str> {
    WHYS.iter().copied().find(|x| *x == w)
}

const TOOLS: &[&str] = &["systemctl", "service", "rc-service", "rc-update", "systemd"];
const SOURCES: &[&str] = &["stand-in", "systemd"];
const STATES: &[&str] = &["asked", "enabled", "running", "failed"];

/// `w` when it's one of `words`
fn word(words: &[&'static str], w: &str) -> Option<&'static str> {
    words.iter().copied().find(|x| *x == w)
}

/// one line of result/services: S UPTIME UID SOURCE STATES TOOL ARG...
fn service_line(l: &[u8], t0: Option<f64>) -> Option<Service> {
    if l.len() > LINE_CAP {
        return None;
    }
    let l = std::str::from_utf8(l).ok()?;
    let mut f = l.split(' ');
    if f.next()? != "S" {
        return None;
    }
    let up = f.next()?;
    let t = match up {
        "-" => None,
        u => {
            let u: f64 = u
                .parse()
                .ok()
                .filter(|u: &f64| u.is_finite() && *u >= 0.0)?;
            // an uptime past 1e9 s is the guest's invention: no time, not a
            // number json can't give back
            t0.filter(|_| u < 1e9)
                .map(|t0| ((u - t0).max(0.0) * 1000.0).round() / 1000.0)
        }
    };
    let uid = match f.next()? {
        "-" => None,
        u => Some(u.parse().ok()?),
    };
    let source = word(SOURCES, f.next()?)?;
    let states = match f.next()? {
        "-" => Vec::new(),
        s => s
            .split(',')
            .map(|w| STATES.iter().find(|x| **x == w).map(|x| x.to_string()))
            .collect::<Option<Vec<_>>>()?,
    };
    let tool = word(TOOLS, f.next()?)?;
    let mut argv = Vec::new();
    for w in f {
        let b = arg(w)?;
        if argv.len() < ARGS {
            argv.push(text(&b, ARG_CHARS));
        }
    }
    Some(Service {
        t,
        tool: tool.to_string(),
        argv,
        uid,
        source: source.to_string(),
        states,
    })
}

/// guest init's start time for the job, result/t0: seconds since boot
pub fn t0_of(raw: &str) -> Option<f64> {
    raw.trim()
        .parse()
        .ok()
        .filter(|t: &f64| t.is_finite() && *t >= 0.0)
}

/// the child: result/services into rows
pub fn services(raw: &[u8], t0: Option<f64>, cut: bool) -> GuestReport {
    let mut r = GuestReport {
        services_cut: cut,
        ..GuestReport::default()
    };
    let raw = &raw[..raw.len().min(SERVICES_CAP as usize)];
    let mut lines: Vec<&[u8]> = raw.split(|&b| b == b'\n').collect();
    // a last line without its newline was cut, by the cap or the VM stopping
    if lines.last().is_some_and(|l| !l.is_empty()) && !raw.ends_with(b"\n") {
        lines.pop();
        r.services_bad += 1;
    }
    for l in lines.into_iter().filter(|l| !l.is_empty()) {
        match service_line(l, t0) {
            Some(s) => {
                r.services_calls += 1;
                if s.source == "stand-in" {
                    r.stand_in_calls += 1;
                }
                if r.services.len() < SERVICE_ROWS {
                    r.services.push(s);
                }
            }
            None => r.services_bad += 1,
        }
    }
    r
}

/// the parent: fd 6 as the child left it. None when it isn't one this
/// burner wrote: the caller treats that as not seen, never as empty
pub fn reread(b: &[u8]) -> Option<GuestReport> {
    if b.is_empty() {
        return Some(GuestReport::default());
    }
    if b.len() as u64 > REPORT_CAP {
        return None;
    }
    let r: GuestReport = serde_json::from_slice(b).ok()?;
    let ok_service = |s: &Service| {
        TOOLS.contains(&s.tool.as_str())
            && SOURCES.contains(&s.source.as_str())
            && s.states.iter().all(|w| STATES.contains(&w.as_str()))
            && s.argv.len() <= ARGS
            && s.argv
                .iter()
                .all(|a| a.chars().count() <= ARG_CHARS && guesttext::is_escaped(a))
            && s.t.is_none_or(|t| t.is_finite() && t >= 0.0)
    };
    // the child keeps every record as a row up to SERVICE_ROWS, so below
    // that the counts are the rows' exactly; past it, what the cap can hold
    let rows = r.services.len() as u64;
    let stand_in_rows = r.services.iter().filter(|s| s.source == "stand-in").count() as u64;
    let counts = if r.services.len() < SERVICE_ROWS {
        r.services_calls == rows && r.stand_in_calls == stand_in_rows
    } else {
        r.stand_in_calls <= r.services_calls
            && stand_in_rows <= r.stand_in_calls
            && rows - stand_in_rows <= r.services_calls - r.stand_in_calls
    };
    // a cut last line has no newline: one byte of slack
    let bytes = r
        .stand_in_calls
        .saturating_mul(STAND_IN_MIN)
        .saturating_add(
            (r.services_calls.saturating_sub(r.stand_in_calls)).saturating_mul(LINE_MIN),
        )
        .saturating_add(r.services_bad.saturating_mul(BAD_MIN));
    let counts = counts && bytes <= SERVICES_CAP + 1;
    let fits = r.services.len() <= SERVICE_ROWS && counts && r.services.iter().all(ok_service);
    if !fits {
        return None;
    }
    let mut r = r;
    if let Some(p) = r.processes.take() {
        r.processes = Some(super::records::reread_processes(p)?);
    }
    if let Some(f) = r.files.take() {
        r.files = Some(super::records::reread_files(f)?);
    }
    Some(r)
}

/// the end line a run whose stand-in got calls gets without --report, and
/// the json warning's words (burner's only: the calls are guest text).
/// only the stand-in's: what systemd started on a systemd image is real,
/// and --report lists it
pub fn stand_in_line(r: &GuestReport) -> Option<(String, String)> {
    let n = r.stand_in_calls;
    // records it couldn't read are no proof of no calls
    if n == 0 && (r.services_bad > 0 || r.services_cut) {
        let w = format!(
            "the systemctl stand-in's log had {} records burner couldn't read{}",
            r.services_bad,
            if r.services_cut { ", and was cut" } else { "" }
        );
        return Some((format!("{w} (--report shows what it could)"), w));
    }
    if n == 0 {
        return None;
    }
    let calls = if n == 1 { "call" } else { "calls" };
    let warning = format!("the systemctl stand-in got {n} {calls} and started nothing");
    let shown: Vec<String> = r
        .services
        .iter()
        .filter(|s| s.source == "stand-in")
        .take(2)
        .map(|s| {
            let a = s.argv.join(" ");
            let a = if a.chars().count() > 40 {
                a.chars().take(37).collect::<String>() + "..."
            } else {
                a
            };
            if s.tool == "systemctl" {
                a
            } else {
                format!("{} {a}", s.tool)
            }
        })
        .collect();
    let more = n.saturating_sub(shown.len() as u64);
    let warning = if r.services_bad > 0 || r.services_cut {
        format!("{warning}, and its log had records burner couldn't read")
    } else {
        warning
    };
    let mut line = format!("{warning}: {}", shown.join(", "));
    if more > 0 {
        line += &format!(", +{more} more");
    }
    line += " (--report lists them)";
    Some((line, warning))
}

// ---- the text ----

/// the report's head line: whose run, as kept or as it just ended
pub struct Head<'a> {
    pub id: &'a str,
    pub img: &'a str,
    /// the command as the VM's sh got it, empty for a shell
    pub command: &'a str,
    /// --in stdin fed it
    pub stdin: bool,
    /// the -H host, for a copy
    pub host: Option<&'a str>,
    pub exit: u8,
    pub outcome: &'a str,
    pub rc: Option<i64>,
    pub secs: f64,
    pub net: &'a str,
}

/// the limits lines every report ends with, the roadmap's words
const LIMITS: [&str; 3] = [
    "limits: this is what it did in this VM, not a sign that it's safe. code can wait, look for a VM,",
    "or act only on some machines. files, processes and services come from inside the VM, where it",
    "ran; the network log is the host's own",
];

/// rows shown in the text before the rest is rolled up
const FILE_ROWS: usize = 15;
const DIR_ROWS: usize = 8;
const SERVICE_LINES: usize = 10;
const PROGRAMS: usize = 12;

fn short_cmd(h: &Head) -> String {
    if h.command.is_empty() {
        return "a shell".into();
    }
    let bare = matches!(h.command.trim(), "sh" | "bash" | "/bin/sh" | "/bin/bash");
    if h.stdin && bare {
        return format!("{} with your stdin", h.command.trim());
    }
    let e = crate::output::escape_controls(h.command.replace('\n', "\\n").as_bytes());
    let c = String::from_utf8_lossy(&e);
    if c.chars().count() > 40 {
        c.chars().take(37).collect::<String>() + "..."
    } else {
        c.into_owned()
    }
}

/// 2.2K, 27.1M: the size column
fn size(b: u64) -> String {
    match b {
        b if b < 1024 => format!("{b}B"),
        b if b < 1 << 20 => format!("{:.1}K", b as f64 / 1024.0),
        b if b < 1 << 30 => format!("{:.1}M", b as f64 / f64::from(1 << 20)),
        b => format!("{:.1}G", b as f64 / f64::from(1 << 30)),
    }
}

/// "4755" as ls has it, without the type letter: rwsr-xr-x
fn ls_mode(m: &str) -> String {
    let Ok(n) = u32::from_str_radix(m, 8) else {
        return m.to_string();
    };
    let mut s = String::new();
    for (i, who) in [6u32, 3, 0].iter().enumerate() {
        let bits = (n >> who) & 7;
        s.push(if bits & 4 != 0 { 'r' } else { '-' });
        s.push(if bits & 2 != 0 { 'w' } else { '-' });
        let special = n & (0o4000 >> i) != 0;
        s.push(match (bits & 1 != 0, special, i) {
            (true, true, 2) => 't',
            (false, true, 2) => 'T',
            (true, true, _) => 's',
            (false, true, _) => 'S',
            (true, false, _) => 'x',
            (false, false, _) => '-',
        });
    }
    s
}

/// burner's words for a notable tag
fn tag(w: &str) -> &'static str {
    match w {
        "setuid" => "setuid",
        "startup" => "starts at boot",
        "login" => "login",
        "preload" => "preload",
        "source" => "package source",
        "profile" => "shell profile",
        "cron" => "cron",
        "path" => "",
        _ => "",
    }
}

fn not_seen_lines(why: &str, img: &str) -> Vec<String> {
    let fix =
        format!("burner setup {img} gets one that can (or rebuild it: tools/build-image {img})");
    match why {
        "image_proto" => vec![
            "files, processes and services: not seen. this image is from before 0.4 (guest protocol 1), so".into(),
            "nothing inside the VM was looked at, and its stdout and stderr came back as one stream.".into(),
            fix,
        ],
        "no_helper" => vec!["this image has no burner-guest helper (an image built from a tree before it), so the files and processes weren't listed".into()],
        "stopped" => vec!["the run was stopped (burner kill, ctrl-c, or the host's time limit), so nothing was looked at after it".into()],
        "no_vm" => vec!["the run never got a VM".into()],
        "scratch_unreadable" => vec!["the inspector VM couldn't mount the scratch disk (the job may have written to it raw)".into()],
        "inspector_timeout" => vec!["the inspector VM ran past its time and was stopped, and nothing it had listed could be read back".into()],
        "remote_old" => vec!["the far end's burner doesn't make a report".into()],
        "no_listener" => vec!["the exec listener didn't start, so the processes weren't listed".into()],
        _ => vec!["the inspector VM failed, so the files weren't listed".into()],
    }
}

fn u(v: &serde_json::Value, k: &str) -> Option<u64> {
    v.get(k).and_then(serde_json::Value::as_u64)
}

fn st<'v>(v: &'v serde_json::Value, k: &str) -> Option<&'v str> {
    v.get(k).and_then(serde_json::Value::as_str)
}

/// the files part
fn files_lines(f: &serde_json::Value, out: &mut Vec<String>, limits: &mut Vec<String>) {
    let (c, ch, d) = (u(f, "created"), u(f, "changed"), u(f, "deleted"));
    out.push(format!(
        "  files: {} created, {} changed, {} deleted, {} written (an inspector VM looked after the run)",
        c.unwrap_or(0),
        ch.unwrap_or(0),
        d.unwrap_or(0),
        size(u(f, "written_bytes").unwrap_or(0))
    ));
    let rows = f
        .get("entries")
        .and_then(|e| e.as_array())
        .cloned()
        .unwrap_or_default();
    for e in rows.iter().take(FILE_ROWS) {
        let path = st(e, "path").unwrap_or("?");
        let change = st(e, "change").unwrap_or("?");
        let target = st(e, "target")
            .map(|t| format!(" -> {t}"))
            .unwrap_or_default();
        let mode = st(e, "mode").map(ls_mode).unwrap_or_default();
        let what: Vec<&str> = e
            .get("what")
            .and_then(|w| w.as_array())
            .map(|w| w.iter().filter_map(|x| x.as_str()).collect())
            .unwrap_or_default();
        let sz = u(e, "size_bytes").unwrap_or(0);
        let mut cols = vec![format!("{change:<8} {path}{target}")];
        if st(e, "kind") != Some("link") && change != "deleted" {
            cols.push(mode);
            cols.push(size(sz));
        }
        if change == "changed" && !what.is_empty() {
            cols.push(what.join(","));
        }
        let note = st(e, "notable").map(tag).unwrap_or("");
        let exec =
            st(e, "mode").is_some_and(|m| u32::from_str_radix(m, 8).is_ok_and(|n| n & 0o111 != 0));
        if let Some(h) = st(e, "sha256").filter(|_| exec || !note.is_empty()) {
            cols.push(format!(
                "sha256 {}...",
                h.chars().take(12).collect::<String>()
            ));
        }
        if !note.is_empty() {
            cols.push(note.into());
        }
        out.push(format!("    {}", cols.join("  ")));
    }
    let shown = rows.len().min(FILE_ROWS) as u64;
    let total = c.unwrap_or(0) + ch.unwrap_or(0) + d.unwrap_or(0);
    if total > shown {
        let dirs = f
            .get("dirs")
            .and_then(|d| d.as_array())
            .cloned()
            .unwrap_or_default();
        let mut parts: Vec<String> = dirs
            .iter()
            .take(DIR_ROWS)
            .map(|d| {
                let n = u(d, "created").unwrap_or(0)
                    + u(d, "changed").unwrap_or(0)
                    + u(d, "deleted").unwrap_or(0);
                format!("{} {n}", st(d, "path").unwrap_or("?"))
            })
            .collect();
        if dirs.len() > DIR_ROWS {
            parts.push(format!("+{} dirs", dirs.len() - DIR_ROWS));
        }
        out.push(format!(
            "    and {} more: {}",
            total - shown,
            parts.join(", ")
        ));
    }
    // the image's scratch dirs: never part of a list that looks whole
    let unread: Vec<&str> = f
        .get("not_inspected")
        .and_then(|d| d.as_array())
        .map(|d| d.iter().filter_map(|x| x.as_str()).collect())
        .unwrap_or_default();
    if !unread.is_empty() {
        out.push(format!(
            "    not inspected: {} (this image keeps it on the scratch disk outside the overlay, so what's in it isn't listed)",
            unread.join(", ")
        ));
    }
    if u(f, "not_listed").unwrap_or(0) > 0 {
        limits.push(format!(
            "the file list was cut: {} entries weren't listed",
            u(f, "not_listed").unwrap_or(0)
        ));
    } else if !unread.is_empty() {
        limits.push(format!("the file list doesn't cover {}", unread.join(", ")));
    } else if f.get("complete").and_then(|c| c.as_bool()) == Some(false) {
        limits.push(
            "the file list may be missing some (a cap, the time, or the disk's errors)".into(),
        );
    }
}

/// the line for rows the text leaves out. they're rows of the list as it came,
/// which isn't the real count when the list itself was cut
fn more_rows(n: usize, whole: bool, indent: &str) -> String {
    if whole {
        format!("{indent}+{n} more")
    } else {
        format!("{indent}+{n} more in the list")
    }
}

/// the services part: every call, 10 at most. on an image with systemd as
/// pid 1 the rows are systemd's (source systemd): units it really ran
fn services_lines(p: Option<&serde_json::Value>, out: &mut Vec<String>) {
    let (units, calls): (Vec<serde_json::Value>, Vec<serde_json::Value>) = p
        .and_then(|p| p.get("services"))
        .and_then(|s| s.as_array())
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .partition(|c| st(c, "source") == Some("systemd"));
    let whole = p.and_then(|p| p.get("complete")).and_then(|c| c.as_bool()) == Some(true);
    if !units.is_empty() {
        out.push("  services, as systemd ran them:".into());
        for u in units.iter().take(SERVICE_LINES) {
            let words = |k: &str| -> Vec<&str> {
                u.get(k)
                    .and_then(|a| a.as_array())
                    .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
                    .unwrap_or_default()
            };
            let states = words("states");
            out.push(format!(
                "    {} ({})",
                words("argv").join(" "),
                if states.is_empty() {
                    "no change".to_string()
                } else {
                    states.join(", ")
                }
            ));
        }
        if units.len() > SERVICE_LINES {
            out.push(more_rows(units.len() - SERVICE_LINES, whole, "    "));
        }
        if calls.is_empty() {
            if !whole {
                out.push("    (the list may be missing some)".into());
            }
            return;
        }
    }
    out.push("  services, the systemctl stand-in (nothing was started):".into());
    if calls.is_empty() {
        out.push(if whole || p.is_none() {
            "    none were called".into()
        } else {
            "    none that burner could read (the log may be missing some)".into()
        });
        return;
    }
    for c in calls.iter().take(SERVICE_LINES) {
        let argv: Vec<&str> = c
            .get("argv")
            .and_then(|a| a.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
            .unwrap_or_default();
        out.push(format!(
            "    {} {}",
            st(c, "tool").unwrap_or("?"),
            argv.join(" ")
        ));
    }
    if calls.len() > SERVICE_LINES {
        out.push(more_rows(calls.len() - SERVICE_LINES, whole, "    "));
    }
    if !whole {
        out.push("    (the list may be missing some)".into());
    }
}

/// the processes part
fn processes_lines(p: &serde_json::Value, out: &mut Vec<String>, limits: &mut Vec<String>) {
    let execs = p
        .get("execs")
        .and_then(|e| e.as_array())
        .cloned()
        .unwrap_or_default();
    let mut names: Vec<String> = Vec::new();
    for e in &execs {
        let exe = st(e, "exe").unwrap_or("?");
        let mut n = exe.rsplit('/').next().unwrap_or(exe).to_string();
        // a busybox applet goes by the name it was called by
        if n == "busybox" || n == "?" {
            let a0 = e.pointer("/argv/0").and_then(|a| a.as_str()).unwrap_or("");
            n = a0.rsplit('/').next().unwrap_or(a0).to_string();
        }
        if !n.is_empty() && n != "?" && !names.contains(&n) {
            names.push(n);
        }
    }
    let more = if names.len() > PROGRAMS { ", ..." } else { "" };
    names.truncate(PROGRAMS);
    let mut head = format!(
        "  processes, as the VM reported them: {} started, {} program{} ({}{more})",
        u(p, "started").unwrap_or(0),
        u(p, "programs").unwrap_or(0),
        if u(p, "programs") == Some(1) { "" } else { "s" },
        names.join(", ")
    );
    let (lost, nl) = (u(p, "lost").unwrap_or(0), u(p, "not_listed").unwrap_or(0));
    if lost > 0 {
        head += &format!(", {lost} lost");
        limits.push(format!("{lost} processes went by too fast to list"));
    }
    if nl > 0 {
        head += &format!(", {nl} not listed");
    }
    out.push(head);
    let left = p
        .get("left_running")
        .and_then(|e| e.as_array())
        .cloned()
        .unwrap_or_default();
    let whole = p.get("complete").and_then(|c| c.as_bool()) == Some(true);
    if left.is_empty() && !whole {
        out.push(
            "    still running at the end, stopped by burner: none listed (the list may be missing some)"
                .into(),
        );
    } else if left.is_empty() {
        out.push("    still running at the end, stopped by burner: none".into());
    } else {
        out.push("    still running at the end, stopped by burner:".into());
        for l in left.iter().take(SERVICE_LINES) {
            let argv: Vec<&str> = l
                .get("argv")
                .and_then(|a| a.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
                .unwrap_or_default();
            out.push(format!(
                "      {} {}",
                st(l, "exe").unwrap_or("?"),
                argv.join(" ")
            ));
        }
        if left.len() > SERVICE_LINES {
            out.push(more_rows(left.len() - SERVICE_LINES, whole, "      "));
        }
        if !whole {
            out.push("      (the list may be missing some)".into());
        }
    }
}

/// the report's lines, without burner's prefix: what's there in `r` (a
/// run's result as json, this machine's or a copy's), "not seen" for what
/// isn't. every guest string in it was escaped by the parser and checked
/// again; the caller still puts the whole text through the terminal filter
pub fn lines(h: &Head, r: &serde_json::Value, net: Option<&crate::netlog::NetLog>) -> Vec<String> {
    let mut out = Vec::new();
    let mut limits: Vec<String> = Vec::new();
    let exit = match (h.outcome, h.rc) {
        ("exited", Some(rc)) => format!("exit {rc}"),
        (o, _) => format!("{o}, exit {}", h.exit),
    };
    let on = h.host.map(|x| format!(" on {x}")).unwrap_or_default();
    out.push(format!(
        "report on {}{on}: {}, {}, {exit} after {:.1}s",
        h.id,
        h.img,
        short_cmd(h),
        h.secs
    ));
    match net {
        Some(l) => {
            for line in crate::netlog::report_lines(l) {
                let line = line.strip_prefix("burner: ").unwrap_or(&line).to_string();
                out.push(format!("  {line}"));
            }
            if let Some(c) = r
                .pointer("/timing_secs/net_capped")
                .and_then(|c| c.as_f64())
                && c >= 1.0
            {
                out.push(format!(
                    "    {c:.1}s of the run at the network's rate cap (net.rate)"
                ));
            }
        }
        None if h.net == "none" => {
            out.push("  no network (--net none)".into());
            limits.push("no network, so anything that needed one didn't happen".into());
        }
        None => out.push("  network: no connection log was kept for it".into()),
    }
    let files = r.get("files").filter(|f| f.is_object());
    let procs = r.get("processes").filter(|p| p.is_object());
    let why =
        |v: Option<&serde_json::Value>| v.and_then(|v| st(v, "why")).unwrap_or("no_vm").to_string();
    match files {
        Some(f) if f.get("seen").and_then(|s| s.as_bool()) == Some(true) => {
            files_lines(f, &mut out, &mut limits)
        }
        _ => {
            let w = why(files);
            for l in not_seen_lines(&w, h.img) {
                out.push(format!("  {l}"));
            }
            if w == "image_proto" {
                // the proto 1 paragraph covers processes and services too
                out.extend(LIMITS.iter().map(|l| format!("  {l}")));
                return out;
            }
        }
    }
    services_lines(procs, &mut out);
    match procs {
        Some(p) if p.get("seen").and_then(|s| s.as_bool()) == Some(true) => {
            processes_lines(p, &mut out, &mut limits)
        }
        _ => {
            for l in not_seen_lines(&why(procs), h.img) {
                out.push(format!("  {l}"));
            }
        }
    }
    if h.outcome == "timeout" {
        limits.push("it ran into its time limit, so it may not have finished".into());
    }
    limits.push("files written to /dev/shm or deleted before the end don't show".into());
    out.extend(LIMITS.iter().map(|l| format!("  {l}")));
    for l in limits {
        out.push(format!("  {l}"));
    }
    out.push(format!("  burner log {} --report shows this again", h.id));
    out
}

/// a run that didn't ask for --report, by burner log ID --report
pub fn not_asked() -> &'static str {
    "files and processes weren't looked at: the run didn't ask for --report"
}

// ---- time at the network cap ----

/// linux: seconds the tap ran at net.rate, from the host kernel's own
/// counters for it, read once a second while the VM runs. a second with 90%
/// of the rate or more either way counts. host fact, not the guest's word
#[cfg(target_os = "linux")]
pub struct CapSampler {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    h: std::thread::JoinHandle<f64>,
}

#[cfg(target_os = "linux")]
impl CapSampler {
    pub fn start(tap: &str, rate: u64) -> CapSampler {
        use std::sync::atomic::{AtomicBool, Ordering};
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let s = stop.clone();
        let dir = std::path::PathBuf::from("/sys/class/net")
            .join(tap)
            .join("statistics");
        let read = move |f: &str| -> Option<u64> {
            std::fs::read_to_string(dir.join(f))
                .ok()?
                .trim()
                .parse()
                .ok()
        };
        let h = std::thread::spawn(move || {
            let mut capped = 0.0;
            let mut last = (read("rx_bytes"), read("tx_bytes"));
            let mut t = std::time::Instant::now();
            while !s.load(Ordering::Relaxed) {
                std::thread::sleep(std::time::Duration::from_millis(200));
                if t.elapsed() < std::time::Duration::from_secs(1) {
                    continue;
                }
                let el = t.elapsed().as_secs_f64();
                t = std::time::Instant::now();
                let now = (read("rx_bytes"), read("tx_bytes"));
                let d = |a: Option<u64>, b: Option<u64>| b?.checked_sub(a?);
                let most = d(last.0, now.0).max(d(last.1, now.1)).unwrap_or(0);
                if most as f64 / el >= rate as f64 * 0.9 {
                    capped += el;
                }
                last = now;
            }
            capped
        });
        CapSampler { stop, h }
    }

    pub fn finish(self) -> f64 {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        self.h.join().unwrap_or(0.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> String {
        s.bytes().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn stand_in_calls() {
        let raw = format!(
            "S 12.500 0 stand-in asked systemctl {}\nS 13.000 1000 stand-in - systemctl {} {}\nS - - stand-in asked service {} {} =\n",
            hex("daemon-reload"),
            hex("is-active"),
            hex("foo"),
            hex("tailscaled"),
            hex("start"),
        );
        let r = services(raw.as_bytes(), Some(10.0), false);
        assert_eq!((r.services_calls, r.services_bad), (3, 0));
        assert_eq!(r.services[0].t, Some(2.5));
        assert_eq!(r.services[0].argv, ["daemon-reload"]);
        assert_eq!(r.services[1].uid, Some(1000));
        assert!(r.services[1].states.is_empty());
        assert_eq!(r.services[2].argv, ["tailscaled", "start", ""]);
        assert_eq!((r.services[2].t, r.services[2].uid), (None, None));
        assert_eq!(reread(&serde_json::to_vec(&r).unwrap()), Some(r));
        let (line, warn) = stand_in_line(&services(raw.as_bytes(), None, false)).unwrap();
        assert_eq!(
            line,
            "the systemctl stand-in got 3 calls and started nothing: daemon-reload, is-active foo, +1 more (--report lists them)"
        );
        assert_eq!(
            warn,
            "the systemctl stand-in got 3 calls and started nothing"
        );
    }

    #[test]
    fn hostile_lines() {
        let bad = [
            "X 1 0 stand-in - systemctl 61".to_string(),
            "S 1 0 shim - systemctl 61".into(),
            "S 1 0 stand-in started systemctl 61".into(),
            "S 1 0 stand-in - bash 61".into(),
            "S 1 0 stand-in - systemctl 6".into(),
            "S 1 0 stand-in - systemctl zz".into(),
            "S nan 0 stand-in - systemctl 61".into(),
            "S 1 -3 stand-in - systemctl 61".into(),
            format!("S 1 0 stand-in - systemctl {}", "61".repeat(LINE_CAP)),
        ];
        for l in &bad {
            let r = services(format!("{l}\n").as_bytes(), None, false);
            assert_eq!((r.services_calls, r.services_bad), (0, 1), "{l}");
        }
        // controls, bidi and backslashes come out escaped, long args cut
        let odd = format!(
            "S 1 0 stand-in asked systemctl {} {} {}\n",
            hex("a\u{1b}[31m\u{202e}b\\"),
            "ff00",
            hex(&"x".repeat(400))
        );
        let r = services(odd.as_bytes(), None, false);
        assert_eq!(r.services[0].argv[0], "a\\x1b[31m\\u{202e}b\\x5c");
        assert_eq!(r.services[0].argv[1], "\\xff\\x00");
        assert_eq!(r.services[0].argv[2].len(), ARG_CHARS);
        // a cut last line is dropped, rows stop at their cap
        let many = format!("S 1 0 stand-in - systemctl {}\n", hex("x")).repeat(SERVICE_ROWS + 5);
        let r = services(format!("{many}S 1 0 stand").as_bytes(), None, true);
        assert_eq!(
            (
                r.services.len(),
                r.services_calls,
                r.services_bad,
                r.services_cut
            ),
            (SERVICE_ROWS, SERVICE_ROWS as u64 + 5, 1, true)
        );
        // the parent refuses what the child would never write
        let mut forged = services(odd.as_bytes(), None, false);
        forged.services[0].argv[0] = "\u{1b}]0;x".into();
        assert_eq!(reread(&serde_json::to_vec(&forged).unwrap()), None);
        let mut forged = services(odd.as_bytes(), None, false);
        forged.services[0].tool = "bash".into();
        assert_eq!(reread(&serde_json::to_vec(&forged).unwrap()), None);
        assert_eq!(reread(br#"{"services":[],"services_calls":0,"services_cut":false,"services_bad":0,"x":1}"#), None);
        assert_eq!(reread(b""), Some(GuestReport::default()));
        // records it couldn't read still get the end line
        let (line, _) = stand_in_line(&services(b"S nope\n", None, false)).unwrap();
        assert!(line.contains("1 records burner couldn't read"), "{line}");
        assert!(stand_in_line(&services(b"", None, false)).is_none());
    }

    #[test]
    fn systemd_rows_arent_the_stand_ins() {
        // debian-systemd: init writes what systemd ran, source systemd
        let raw = format!(
            "S 3.000 0 systemd enabled,running systemd {}\nS 4.000 0 systemd failed systemd {}\n",
            hex("held.service"),
            hex("cron.service"),
        );
        let r = services(raw.as_bytes(), None, false);
        assert_eq!((r.services_calls, r.stand_in_calls), (2, 0));
        assert_eq!(reread(&serde_json::to_vec(&r).unwrap()), Some(r));
        assert!(stand_in_line(&services(raw.as_bytes(), None, false)).is_none());
        // one of each: the line counts and shows only the stand-in's
        let mixed = format!(
            "{raw}S 5.000 0 stand-in asked systemctl {} {}\n",
            hex("restart"),
            hex("foo")
        );
        let r = services(mixed.as_bytes(), None, false);
        assert_eq!((r.services_calls, r.stand_in_calls), (3, 1));
        let (line, warn) = stand_in_line(&r).unwrap();
        assert_eq!(
            line,
            "the systemctl stand-in got 1 call and started nothing: restart foo (--report lists them)"
        );
        assert_eq!(
            warn,
            "the systemctl stand-in got 1 call and started nothing"
        );
        // the parent refuses counts the rows can't have come from
        let mut forged = services(mixed.as_bytes(), None, false);
        forged.stand_in_calls = 0;
        assert_eq!(reread(&serde_json::to_vec(&forged).unwrap()), None);
        let mut forged = services(mixed.as_bytes(), None, false);
        forged.stand_in_calls = 3;
        assert_eq!(reread(&serde_json::to_vec(&forged).unwrap()), None);
        let mut forged = services(mixed.as_bytes(), None, false);
        forged.stand_in_calls = 2;
        assert_eq!(reread(&serde_json::to_vec(&forged).unwrap()), None);
        // below the row cap the counts are the rows', exactly
        let forged = GuestReport {
            services_calls: 1,
            stand_in_calls: 1,
            ..GuestReport::default()
        };
        assert_eq!(reread(&serde_json::to_vec(&forged).unwrap()), None);
        // at it, no more records than the capped log can hold
        let line = |src: &str| format!("S 1 0 {src} - systemctl {}\n", hex("x"));
        let full = line("stand-in").repeat(SERVICE_ROWS) + &line("systemd").repeat(10);
        let r = services(full.as_bytes(), None, false);
        assert_eq!(
            (r.services_calls, r.stand_in_calls),
            (SERVICE_ROWS as u64 + 10, SERVICE_ROWS as u64)
        );
        assert_eq!(reread(&serde_json::to_vec(&r).unwrap()), Some(r));
        let mut forged = services(full.as_bytes(), None, false);
        forged.services_calls = SERVICES_CAP / LINE_MIN + 1;
        assert_eq!(reread(&serde_json::to_vec(&forged).unwrap()), None);
        let mut forged = services(full.as_bytes(), None, false);
        forged.stand_in_calls = SERVICES_CAP / STAND_IN_MIN + 1;
        forged.services_calls = forged.stand_in_calls + 10;
        assert_eq!(reread(&serde_json::to_vec(&forged).unwrap()), None);
        let mut forged = services(full.as_bytes(), None, false);
        forged.services_bad = SERVICES_CAP / BAD_MIN;
        assert_eq!(reread(&serde_json::to_vec(&forged).unwrap()), None);
        // a log of nothing but the shortest lines, up to the cap, still reads
        let short = "S - - stand-in - service\n".repeat((SERVICES_CAP / STAND_IN_MIN) as usize);
        let r = services(short.as_bytes(), None, false);
        assert_eq!(r.stand_in_calls, SERVICES_CAP / STAND_IN_MIN);
        assert_eq!(reread(&serde_json::to_vec(&r).unwrap()), Some(r));
        let bad = "x\n".repeat((SERVICES_CAP / BAD_MIN) as usize);
        let r = services(bad.as_bytes(), None, true);
        assert_eq!(reread(&serde_json::to_vec(&r).unwrap()), Some(r));
        assert_eq!(
            services(b"S - - systemd - systemd\n", None, false).services_calls,
            1
        );
        assert_eq!("S - - systemd - systemd\n".len() as u64, LINE_MIN);
        assert_eq!("S - - stand-in - service\n".len() as u64, STAND_IN_MIN);
        // the text: systemd's units under their own heading, with their states
        let p = serde_json::json!({"complete": true, "services": [
            {"tool": "systemd", "argv": ["held.service"], "source": "systemd", "states": ["enabled", "running"]},
            {"tool": "systemd", "argv": ["cron.service"], "source": "systemd", "states": []}]});
        let mut out = Vec::new();
        services_lines(Some(&p), &mut out);
        assert_eq!(
            out,
            [
                "  services, as systemd ran them:",
                "    held.service (enabled, running)",
                "    cron.service (no change)"
            ]
        );
    }

    fn head<'a>(outcome: &'a str) -> Head<'a> {
        Head {
            id: "burner-3fa1c2b7d10e",
            img: "debian",
            command: "sh",
            stdin: true,
            host: None,
            exit: 0,
            outcome,
            rc: Some(0),
            secs: 48.2,
            net: "none",
        }
    }

    #[test]
    fn scratch_dirs_are_said() {
        let r = serde_json::json!({
            "files": {"seen": true, "by": "inspector", "why": null, "complete": false, "created": 0, "changed": 0, "deleted": 0,
              "written_bytes": 0, "listed": 0, "not_listed": 0, "hashed": 0, "not_hashed": 0, "rows_cut": 0,
              "dirs": [], "entries": [], "not_inspected": ["/var/lib/docker"]},
            "processes": {"seen": false, "why": "no_listener"}
        });
        let t = lines(&head("exited"), &r, None).join("\n");
        for want in [
            "  files: 0 created, 0 changed, 0 deleted",
            "    not inspected: /var/lib/docker (this image keeps it on the scratch disk outside the overlay",
            "the file list doesn't cover /var/lib/docker",
        ] {
            assert!(t.contains(want), "{want}\n{t}");
        }
    }

    #[test]
    fn a_cut_list_does_not_count_the_real_rows() {
        let calls: Vec<_> = (0..13)
            .map(|i| serde_json::json!({"t": 1.0, "tool": "systemctl", "argv": [format!("u{i}")], "uid": 0, "source": "stand-in", "states": []}))
            .collect();
        let r = |complete| {
            serde_json::json!({
                "files": {"seen": false, "why": "no_vm"},
                "processes": {"seen": true, "by": "guest", "why": null, "complete": complete, "started": 1, "programs": 1, "lost": 0,
                  "not_listed": 0, "rows_cut": 0, "execs": [], "left_running": [], "services": calls}
            })
        };
        let whole = lines(&head("exited"), &r(true), None).join("\n");
        assert!(whole.contains("    +3 more\n"), "{whole}");
        let cut = lines(&head("exited"), &r(false), None).join("\n");
        assert!(cut.contains("    +3 more in the list\n"), "{cut}");
        assert!(cut.contains("(the list may be missing some)"), "{cut}");
    }

    #[test]
    fn left_running_says_what_it_cut() {
        let left: Vec<_> = (0..13)
            .map(|i| serde_json::json!({"exe": format!("/bin/p{i}"), "argv": []}))
            .collect();
        let r = serde_json::json!({
            "files": {"seen": false, "why": "no_vm"},
            "processes": {"seen": true, "by": "guest", "why": null, "complete": true, "started": 1, "programs": 1, "lost": 0,
              "not_listed": 0, "rows_cut": 0, "execs": [], "left_running": left, "services": []}
        });
        let t = lines(&head("exited"), &r, None).join("\n");
        assert!(t.contains("/bin/p9") && !t.contains("/bin/p10"), "{t}");
        assert!(t.contains("      +3 more"), "{t}");
    }

    #[test]
    fn report_text() {
        let r = serde_json::json!({
            "files": {"seen": true, "by": "inspector", "why": null, "complete": true, "created": 2, "changed": 1, "deleted": 0,
              "written_bytes": 1000, "listed": 3, "not_listed": 0, "hashed": 2, "not_hashed": 0, "rows_cut": 0,
              "dirs": [{"path": "/usr/bin", "created": 1, "changed": 0, "deleted": 0, "bytes": 900}],
              "entries": [{"path": "/usr/bin/x\\x1b", "change": "created", "kind": "file", "mode": "4755", "uid": 0, "gid": 0,
                "size_bytes": 900, "mtime_unix": 1, "sha256": "ab".repeat(32), "target": null, "what": [], "was": null, "notable": "setuid"}]},
            "processes": {"seen": true, "by": "guest", "why": null, "complete": false, "started": 5, "programs": 2, "lost": 3,
              "not_listed": 0, "rows_cut": 0, "execs": [{"t": 0.1, "exe": "/bin/busybox", "argv": ["ls"], "uid": 0, "pid": 2, "ppid": 1, "count": 1, "exit": 0}],
              "left_running": [], "services": [{"t": 1.0, "tool": "systemctl", "argv": ["enable", "--now", "x"], "uid": 0, "source": "stand-in", "states": ["asked"]}]}
        });
        let l = lines(&head("exited"), &r, None);
        assert_eq!(
            l[0],
            "report on burner-3fa1c2b7d10e: debian, sh with your stdin, exit 0 after 48.2s"
        );
        let t = l.join("\n");
        for want in [
            "  no network (--net none)",
            "  files: 2 created, 1 changed, 0 deleted, 1000B written",
            "    created  /usr/bin/x\\x1b  rwsr-xr-x  900B  sha256 abababababab...  setuid",
            "    and 2 more: /usr/bin 1",
            "    systemctl enable --now x",
            "  processes, as the VM reported them: 5 started, 2 programs (ls), 3 lost",
            "  3 processes went by too fast to list",
            "  burner log burner-3fa1c2b7d10e --report shows this again",
        ] {
            assert!(t.contains(want), "{want}\n{t}");
        }
        assert!(!t.chars().any(|c| c.is_control() && c != '\n'), "{t}");
        // an image from before 0.4: the network part and one paragraph
        let old = serde_json::json!({"files": {"seen": false, "why": "image_proto"}, "processes": {"seen": false, "why": "image_proto"}});
        let t = lines(&head("exited"), &old, None).join("\n");
        assert!(
            t.contains("this image is from before 0.4 (guest protocol 1)")
                && !t.contains("services,"),
            "{t}"
        );
        // each why, a word it doesn't know, and nothing at all
        for w in WHYS.iter().chain(&["later"]) {
            let v = serde_json::json!({"files": {"seen": false, "why": w}, "processes": {"seen": false, "why": w}});
            assert!(lines(&head("timeout"), &v, None).len() > 4, "{w}");
        }
        let t = lines(&head("timeout"), &serde_json::Value::Null, None).join("\n");
        assert!(
            t.contains("the run never got a VM") && t.contains("ran into its time limit"),
            "{t}"
        );
        assert_eq!(ls_mode("4755"), "rwsr-xr-x");
        assert_eq!(ls_mode("1777"), "rwxrwxrwt");
        assert_eq!(size(2253), "2.2K");
    }
}
