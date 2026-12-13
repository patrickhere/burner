//! the report's two big guest records: the inspector's file list and the
//! exec listener's lines. the parser child turns them into record.rs's
//! files and processes objects (hex decoded, guest text escaped, folded,
//! cut to the caps), and the parent reads those back with reread_files and
//! reread_processes as hostile. every line is the guest's word: a bad one
//! is dropped and counted, and anything that may be missing makes
//! `complete` false

// the run doesn't call these yet; the tests and the fuzz checks do

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, RandomState};

use serde::Serialize;

use super::record::{DirRollup, Exec, FileEntry, Files, Processes, Running, Service, Was};
use super::report::{self, GuestReport};
use crate::guesttext;

/// result/files read at most, as guest init copies it
pub const FILES_INPUT: usize = 32 << 20;
/// E lines decoded at most; past it they're counted as not listed
pub const E_LINES: usize = 50_000;
/// a guest line past this is dropped and counted
const LINE_CAP: usize = 20 << 10;
/// characters kept after escaping: a path, a link target, a rollup's dir.
/// dirs are short so 200 of them always fit the json cap with no rows
pub const PATH_CHARS: usize = 4096;
pub const TARGET_CHARS: usize = 1024;
pub const DIR_CHARS: usize = 256;
pub const ENTRY_ROWS: usize = 2_000;
pub const DIR_ROWS: usize = 200;
/// files as json stays under this
pub const FILES_JSON: usize = 512 << 10;

/// result/procs and result/strays read at most
pub const PROCS_INPUT: usize = 8 << 20;
pub const STRAYS_INPUT: usize = 64 << 10;
/// X lines read at most
pub const X_LINES: usize = 20_000;
/// exec rows, the first seen, and past them the rows of other uids
pub const EXEC_ROWS: usize = 1_000;
pub const OTHER_UID_ROWS: usize = 1_000;
pub const RUNNING_ROWS: usize = 100;
/// processes as json stays under this
pub const PROCS_JSON: usize = 256 << 10;
/// arguments kept per exec, characters per argument and per exe
const ARGS: usize = 64;
const ARG_CHARS: usize = 256;
const EXE_CHARS: usize = 4096;

/// an END count past this is taken as this: the guest can't make a total
/// overflow
const END_MAX: u64 = 1_000_000_000;
/// an .end file longer than this isn't one the helper wrote
const END_CAP: usize = 4 << 10;

const CHANGES: &[&str] = &["created", "changed", "deleted", "replaced"];
const KINDS: &[&str] = &["file", "dir", "link", "fifo", "socket", "device", "other"];
const WHATS: &[&str] = &["mode", "owner", "size", "content", "kind"];
const CAPS: &[&str] = &["entries", "hash", "time"];
/// in the order rows are shown
const NOTABLES: &[&str] = &[
    "setuid", "startup", "login", "preload", "source", "profile", "cron", "path",
];
const WHYS: &[&str] = &[
    "image_proto",
    "no_helper",
    "stopped",
    "no_vm",
    "scratch_unreadable",
    "inspector_failed",
    "inspector_timeout",
    "remote_old",
];

// the small parsers. rust's own parse takes `+1` and from_str_radix takes
// `FF`, neither of which the helper writes, so these are stricter

fn word(words: &[&'static str], w: &str) -> Option<&'static str> {
    words.iter().copied().find(|x| *x == w)
}

/// lowercase hex, at least one byte
fn unhex(w: &str) -> Option<Vec<u8>> {
    let b = w.as_bytes();
    if b.is_empty() || !b.len().is_multiple_of(2) {
        return None;
    }
    let d = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    b.chunks(2)
        .map(|p| Some((d(p[0])? << 4) | d(p[1])?))
        .collect()
}

/// an argument: hex, or `=` for an empty one
pub(super) fn arg(w: &str) -> Option<Vec<u8>> {
    if w == "=" { Some(Vec::new()) } else { unhex(w) }
}

fn digits(w: &str) -> bool {
    !w.is_empty() && w.len() <= 20 && w.bytes().all(|c| c.is_ascii_digit())
}

fn int<T: std::str::FromStr>(w: &str) -> Option<T> {
    digits(w).then(|| w.parse().ok()).flatten()
}

/// a uid or ppid the listener couldn't read is `-`, kept as 0
fn int_or_zero(w: &str) -> Option<u32> {
    if w == "-" { Some(0) } else { int(w) }
}

fn mtime(w: &str) -> Option<i64> {
    match w.strip_prefix('-') {
        Some(d) => int::<i64>(d)?.checked_neg(),
        None => int(w),
    }
}

/// an END count, saturating at END_MAX
fn end_count(w: &str) -> Option<u64> {
    if w.is_empty() || !w.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    Some(w.parse::<u64>().map_or(END_MAX, |n| n.min(END_MAX)))
}

/// seconds as the helper writes them, 1.005: digits, a point and digits.
/// no sign, exponent, inf or nan
fn secs(w: &str) -> Option<f64> {
    let (whole, frac) = w.split_once('.').unwrap_or((w, "0"));
    let ok = !whole.is_empty()
        && whole.len() <= 10
        && !frac.is_empty()
        && frac.len() <= 9
        && (whole.bytes().chain(frac.bytes())).all(|c| c.is_ascii_digit());
    ok.then(|| w.parse().ok()).flatten()
}

/// 4 octal digits, setuid, setgid and sticky included
fn mode(w: &str) -> Option<u32> {
    let ok = w.len() == 4 && w.bytes().all(|c| (b'0'..=b'7').contains(&c));
    ok.then(|| u32::from_str_radix(w, 8).ok()).flatten()
}

fn sha_ok(w: &str) -> bool {
    w.len() == 64 && w.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

/// guest text as the report keeps it: escaped, cut to `max` characters,
/// never inside an escape. only as many bytes as can make max+1 characters
/// are escaped (a char is at most 4 bytes), so a long name costs no more
/// than a short one
pub(super) fn text(b: &[u8], max: usize) -> String {
    let b = &b[..b.len().min(max.saturating_mul(4).saturating_add(4))];
    let e = guesttext::escape(b);
    match e.char_indices().nth(max) {
        None => e,
        Some((i, _)) => {
            let mut out = e[..i].to_string();
            while !guesttext::is_escaped(&out) {
                out.pop();
            }
            out
        }
    }
}

/// what the parent wants of every guest string
fn is_text(s: &str, max: usize) -> bool {
    s.chars().count() <= max && guesttext::is_escaped(s)
}

/// a guest file's lines, without the empty ones, and its last line when
/// that had no newline: cut by a cap or by the VM stopping, so not a line
/// to trust
fn lines(raw: &[u8]) -> (impl Iterator<Item = &[u8]>, Option<&[u8]>) {
    let (body, cut) = match raw.iter().rposition(|&b| b == b'\n') {
        Some(i) => (&raw[..=i], &raw[i + 1..]),
        None => (&raw[..0], raw),
    };
    let lines = body.split(|&b| b == b'\n').filter(|l| !l.is_empty());
    (lines, (!cut.is_empty()).then_some(cut))
}

/// a line short enough to read, as text
fn line_str(l: &[u8]) -> Option<&str> {
    if l.len() > LINE_CAP {
        return None;
    }
    std::str::from_utf8(l).ok()
}

fn json_len<T: Serialize>(v: &T) -> usize {
    serde_json::to_vec(v).map_or(usize::MAX, |b| b.len())
}

/// how many of rows, in order, fit in room bytes of json (each with its
/// comma), taking what they use from room
fn fitting<T: Serialize>(rows: &[T], room: &mut usize) -> usize {
    let mut n = 0;
    for r in rows {
        let s = json_len(r).saturating_add(1);
        if s > *room {
            break;
        }
        *room -= s;
        n += 1;
    }
    n
}

/// cut rows to what fits, adding what went to dropped. once a list is cut
/// the next ones get no room, so lists go strictly one after the other
fn keep<T: Serialize>(rows: Option<Vec<T>>, room: &mut usize, dropped: &mut u64) -> Option<Vec<T>> {
    rows.map(|mut v| {
        let n = fitting(&v, room);
        if n < v.len() {
            *dropped += (v.len() - n) as u64;
            *room = 0;
        }
        v.truncate(n);
        v
    })
}

/// what an .end file says
enum End {
    Files {
        listed: u64,
        not_listed: u64,
        /// no errors and no cap hit
        clean: bool,
    },
    Procs {
        listed: u64,
        not_listed: u64,
        lost: u64,
        /// started is listed plus not_listed, as the helper counts
        adds_up: bool,
    },
    /// `END error=WORD`: the tool didn't get going
    Error,
}

/// an END line's values for keys, in that order and nothing else, or
/// Err for `END error=WORD`. None when it's neither
fn end_values<'a>(raw: &'a [u8], keys: &[&str]) -> Option<Result<Vec<&'a str>, ()>> {
    if raw.len() > END_CAP {
        return None;
    }
    let l = std::str::from_utf8(raw.strip_suffix(b"\n").unwrap_or(raw)).ok()?;
    let rest: Vec<&str> = l.strip_prefix("END ")?.split(' ').collect();
    if let [one] = rest[..]
        && let Some(w) = one.strip_prefix("error=")
    {
        let ok = (1..=32).contains(&w.len())
            && w.bytes()
                .all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'));
        return ok.then_some(Err(()));
    }
    if rest.len() != keys.len() {
        return None;
    }
    let v = rest
        .iter()
        .zip(keys)
        .map(|(f, k)| f.strip_prefix(k)?.strip_prefix('='))
        .collect::<Option<Vec<_>>>()?;
    Some(Ok(v))
}

/// result/files.end: `END listed=N not_listed=N hashed=N not_hashed=N
/// errors=N secs=S caps=WORDS`
fn files_end(raw: &[u8]) -> Option<End> {
    let keys = [
        "listed",
        "not_listed",
        "hashed",
        "not_hashed",
        "errors",
        "secs",
        "caps",
    ];
    let Ok(v) = end_values(raw, &keys)? else {
        return Some(End::Error);
    };
    let (listed, not_listed) = (end_count(v[0])?, end_count(v[1])?);
    end_count(v[2])?;
    end_count(v[3])?;
    let errors = end_count(v[4])?;
    secs(v[5])?;
    if v[6] != "-" && !v[6].split(',').all(|c| CAPS.contains(&c)) {
        return None;
    }
    // the hash cap only leaves files without a sha256, counted in
    // not_hashed: the list is still whole (stream-y.md 2.7)
    let list_cap = v[6] != "-" && v[6].split(',').any(|c| c != "hash");
    Some(End::Files {
        listed,
        not_listed,
        clean: errors == 0 && !list_cap,
    })
}

/// result/procs.end: `END started=N listed=N not_listed=N lost=N secs=S`
fn procs_end(raw: &[u8]) -> Option<End> {
    let keys = ["started", "listed", "not_listed", "lost", "secs"];
    let Ok(v) = end_values(raw, &keys)? else {
        return Some(End::Error);
    };
    let started = end_count(v[0])?;
    let (listed, not_listed, lost) = (end_count(v[1])?, end_count(v[2])?, end_count(v[3])?);
    secs(v[4])?;
    Some(End::Procs {
        listed,
        not_listed,
        lost,
        adds_up: listed.checked_add(not_listed) == Some(started),
    })
}

// files

/// a path the walk could have written: absolute, no empty, `.` or `..`
/// part and no NUL. the rollups and the notable words go by its parts
fn clean_path(p: &[u8]) -> bool {
    if p == b"/" {
        return true;
    }
    p.first() == Some(&b'/')
        && !p.contains(&0)
        && p[1..]
            .split(|&c| c == b'/')
            .all(|c| !c.is_empty() && c != b"." && c != b"..")
}

fn parts(p: &[u8]) -> Vec<&[u8]> {
    if p == b"/" {
        return Vec::new();
    }
    p[1..].split(|&c| c == b'/').collect()
}

/// /work and /out (what --in put there and what the run hands back) are
/// only ever rollups
fn inner(p: &[u8]) -> bool {
    matches!(parts(p).first(), Some(&b"work") | Some(&b"out"))
}

/// the dir an entry is counted under: /work or /out whole, else the
/// deepest dir of depth 3 or less above it
fn rollup(p: &[u8]) -> Vec<u8> {
    let parts = parts(p);
    let depth = if inner(p) {
        1
    } else {
        parts.len().saturating_sub(1).min(3)
    };
    let mut d = Vec::new();
    for part in &parts[..depth] {
        d.push(b'/');
        d.extend_from_slice(part);
    }
    if d.is_empty() {
        d.push(b'/');
    }
    d
}

/// strictly below one of dirs, each ending in `/`
fn under(p: &[u8], dirs: &[&str]) -> bool {
    dirs.iter()
        .any(|d| p.len() > d.len() && p.starts_with(d.as_bytes()))
}

fn exact(p: &[u8], names: &[&str]) -> bool {
    names.iter().any(|n| p == n.as_bytes())
}

fn ends(p: &[u8], tails: &[&str]) -> bool {
    tails.iter().any(|t| p.ends_with(t.as_bytes()))
}

fn startup(p: &[u8]) -> bool {
    let rc_n = p
        .strip_prefix(b"/etc/rc")
        .and_then(|r| r.split_first())
        .is_some_and(|(n, r)| n.is_ascii_alphanumeric() && r.len() > 3 && r.starts_with(b".d/"));
    rc_n || under(
        p,
        &[
            "/etc/systemd/system/",
            "/lib/systemd/system/",
            "/usr/lib/systemd/system/",
            "/etc/init.d/",
            "/etc/rc.d/",
            "/etc/local.d/",
            "/etc/runlevels/",
            "/etc/xdg/autostart/",
        ],
    )
}

fn login(p: &[u8]) -> bool {
    ends(p, &["/.ssh/authorized_keys", "/.ssh/authorized_keys2"])
        || exact(
            p,
            &[
                "/etc/sudoers",
                "/etc/passwd",
                "/etc/shadow",
                "/etc/group",
                "/etc/gshadow",
            ],
        )
        || under(p, &["/etc/sudoers.d/", "/etc/pam.d/"])
}

fn preload(p: &[u8]) -> bool {
    exact(p, &["/etc/ld.so.preload", "/etc/ld.so.conf"]) || under(p, &["/etc/ld.so.conf.d/"])
}

fn source(p: &[u8]) -> bool {
    exact(
        p,
        &[
            "/etc/apt/sources.list",
            "/etc/apt/trusted.gpg",
            "/etc/apk/repositories",
        ],
    ) || under(
        p,
        &[
            "/etc/apt/sources.list.d/",
            "/etc/apt/trusted.gpg.d/",
            "/etc/apk/keys/",
            "/usr/share/keyrings/",
            "/etc/apt/keyrings/",
        ],
    )
}

fn profile(p: &[u8]) -> bool {
    exact(p, &["/etc/profile", "/etc/bash.bashrc", "/etc/environment"])
        || under(p, &["/etc/profile.d/"])
        || ends(p, &["/.bashrc", "/.profile", "/.bash_profile", "/.zshrc"])
}

fn cron(p: &[u8]) -> bool {
    // /etc/cron.*/*, which has /etc/cron.d/* in it
    let cron_dot = p
        .strip_prefix(b"/etc/cron.")
        .and_then(|r| Some((r.iter().position(|&c| c == b'/')?, r.len())))
        .is_some_and(|(i, n)| i > 0 && i + 1 < n);
    cron_dot || exact(p, &["/etc/crontab"]) || under(p, &["/var/spool/cron/", "/etc/periodic/"])
}

/// directly in one of the dirs a shell finds commands in
fn in_path_dir(p: &[u8]) -> bool {
    const DIRS: &[&str] = &[
        "/usr/local/bin",
        "/usr/local/sbin",
        "/usr/bin",
        "/usr/sbin",
        "/bin",
        "/sbin",
    ];
    match p.iter().rposition(|&c| c == b'/') {
        Some(i) if i + 1 < p.len() => exact(&p[..i], DIRS),
        _ => false,
    }
}

/// burner's word for where an entry is and what it is, first match in
/// NOTABLES order. a deleted file is notable for where it was, never for
/// its mode
/// a notable word and the paths it's for
type Place = (&'static str, fn(&[u8]) -> bool);

fn notable(p: &[u8], kind: &str, mode: u32, change: &str) -> Option<&'static str> {
    let file = kind == "file" && change != "deleted";
    if file && mode & 0o6000 != 0 {
        return Some("setuid");
    }
    let places: [Place; 6] = [
        ("startup", startup),
        ("login", login),
        ("preload", preload),
        ("source", source),
        ("profile", profile),
        ("cron", cron),
    ];
    if let Some(w) = places.iter().find(|(_, f)| f(p)).map(|(w, _)| *w) {
        return Some(w);
    }
    (file && mode & 0o111 != 0 && in_path_dir(p)).then_some("path")
}

/// one E line that parsed, with what the rollups need from its raw path
struct Listed {
    e: FileEntry,
    dir: String,
    inner: bool,
}

/// `E CHANGE KIND MODE UID GID SIZE MTIME SHA256 PATH TARGET WASKIND
/// WASMODE WASUID WASGID WASSIZE WHAT`, tab-separated
fn e_line(l: &[u8]) -> Option<Listed> {
    let f: Vec<&str> = line_str(l)?.split('\t').collect();
    let &[
        "E",
        change,
        kind,
        mode_w,
        uid,
        gid,
        size,
        mtime_w,
        sha,
        path,
        target,
        wkind,
        wmode,
        wuid,
        wgid,
        wsize,
        what,
    ] = f.as_slice()
    else {
        return None;
    };
    let change = word(CHANGES, change)?;
    let kind = word(KINDS, kind)?;
    let m = mode(mode_w)?;
    let raw = unhex(path)?;
    if !clean_path(&raw) {
        return None;
    }
    let target = match target {
        "-" => None,
        t => Some(text(&unhex(t)?, TARGET_CHARS)),
    };
    let was = match wkind {
        "-" if [wmode, wuid, wgid, wsize].iter().all(|w| *w == "-") => None,
        "-" => return None,
        k => {
            mode(wmode)?;
            Some(Was {
                kind: word(KINDS, k)?.into(),
                mode: wmode.into(),
                uid: int(wuid)?,
                gid: int(wgid)?,
                size_bytes: int(wsize)?,
            })
        }
    };
    // the image had nothing at a created path
    if change == "created" && was.is_some() {
        return None;
    }
    let sha = match sha {
        "-" => None,
        s if sha_ok(s) => Some(s.to_string()),
        _ => return None,
    };
    let what = match what {
        "-" => Vec::new(),
        w => w
            .split(',')
            .map(|x| word(WHATS, x).map(String::from))
            .collect::<Option<Vec<_>>>()?,
    };
    let e = FileEntry {
        path: text(&raw, PATH_CHARS),
        change: change.into(),
        kind: kind.into(),
        mode: mode_w.into(),
        uid: int(uid)?,
        gid: int(gid)?,
        size_bytes: int(size)?,
        mtime_unix: mtime(mtime_w)?,
        sha256: sha.filter(|_| kind == "file"),
        target: target.filter(|_| kind == "link"),
        what,
        was,
        notable: notable(&raw, kind, m, change).map(String::from),
    };
    Some(Listed {
        e,
        dir: text(&rollup(&raw), DIR_CHARS),
        inner: inner(&raw),
    })
}

/// what a created or changed regular file wrote
fn written(e: &FileEntry) -> u64 {
    match e.kind == "file" && e.change != "deleted" {
        true => e.size_bytes,
        false => 0,
    }
}

fn dir_total(d: &DirRollup) -> u64 {
    d.created
        .saturating_add(d.changed)
        .saturating_add(d.deleted)
}

fn special_dir(path: &str) -> bool {
    path == "/work" || path == "/out"
}

/// the rollups: the dirs with the most entries (ties by path), /work and
/// /out always among them
fn pick_dirs(listed: &[Listed]) -> Vec<DirRollup> {
    let mut by: HashMap<&str, DirRollup> = HashMap::new();
    for x in listed {
        let d = by.entry(&x.dir).or_insert_with(|| DirRollup {
            path: x.dir.clone(),
            created: 0,
            changed: 0,
            deleted: 0,
            bytes: 0,
        });
        match x.e.change.as_str() {
            "created" => d.created += 1,
            "deleted" => d.deleted += 1,
            _ => d.changed += 1,
        }
        d.bytes = d.bytes.saturating_add(written(&x.e));
    }
    let mut all: Vec<DirRollup> = by.into_values().collect();
    all.sort_by(|a, b| {
        dir_total(b)
            .cmp(&dir_total(a))
            .then_with(|| a.path.cmp(&b.path))
    });
    let room = DIR_ROWS - all.iter().filter(|d| special_dir(&d.path)).count();
    let mut others = 0;
    all.retain(|d| {
        special_dir(&d.path) || {
            others += 1;
            others <= room
        }
    });
    all
}

fn rank(e: &FileEntry) -> usize {
    e.notable
        .as_deref()
        .and_then(|n| NOTABLES.iter().position(|w| *w == n))
        .unwrap_or(NOTABLES.len())
}

/// notable rows first in NOTABLES order then by path, the rest by size,
/// biggest first, then by path
fn row_order(a: &FileEntry, b: &FileEntry) -> Ordering {
    let (ra, rb) = (rank(a), rank(b));
    ra.cmp(&rb)
        .then_with(|| match ra == NOTABLES.len() {
            true => b.size_bytes.cmp(&a.size_bytes),
            false => Ordering::Equal,
        })
        .then_with(|| a.path.cmp(&b.path))
}

fn files_not_seen(why: &str) -> Files {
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
    }
}

/// cuts entries from the end until the json fits. rows_cut and complete
/// are set after, so they're sized here at their longest
fn fit_files(f: &mut Files) {
    let rows = f.entries.take();
    f.rows_cut = Some(u64::MAX);
    f.complete = false;
    f.entries = rows.as_ref().map(|_| Vec::new());
    let mut room = FILES_JSON.saturating_sub(json_len(f).saturating_add(1));
    f.entries = keep(rows, &mut room, &mut 0);
}

/// the child: result/files and result/files.end into the files object.
/// end is None when files.end wasn't there
/// why the inspector listed nothing, from its error word: guest init says
/// mount when the scratch disk didn't mount, helper when the image has none
fn inspector_why(end: Option<&[u8]>) -> &'static str {
    let w = end.map(|e| e.strip_suffix(b"\n").unwrap_or(e));
    match w {
        Some(b"END error=mount") => "scratch_unreadable",
        Some(b"END error=helper") => "no_helper",
        _ => "inspector_failed",
    }
}

/// result/files.unread: the image's scratch dirs the inspector couldn't
/// look in, one hex path a line. what doesn't read as one is skipped, and
/// a file that held any line at all still makes the list not whole
const UNREAD_DIRS: usize = 8;
const UNREAD_CHARS: usize = 256;

fn unread_dirs(raw: &[u8]) -> Vec<String> {
    let (lines, _) = lines(&raw[..raw.len().min(4096)]);
    let mut v: Vec<String> = Vec::new();
    for l in lines {
        let Some(b) = line_str(l).and_then(unhex) else {
            continue;
        };
        let p = text(&b, UNREAD_CHARS);
        if p.starts_with('/') && !v.contains(&p) && v.len() < UNREAD_DIRS {
            v.push(p);
        }
    }
    v
}

#[cfg(test)]
pub fn files(manifest: &[u8], end: Option<&[u8]>) -> Files {
    files_in(manifest, end, None)
}

/// files, with the inspector's files.unread when it sent one
pub fn files_in(manifest: &[u8], end: Option<&[u8]>, unread: Option<&[u8]>) -> Files {
    let unread = unread.map(|u| {
        let v = unread_dirs(u);
        // a file that says something but nothing readable: a dir all the same
        if v.is_empty() {
            vec!["?".to_string()]
        } else {
            v
        }
    });
    let end_raw = end;
    let end = end.map(files_end);
    let (lines, cut) = lines(&manifest[..manifest.len().min(FILES_INPUT)]);
    let mut listed: Vec<Listed> = Vec::new();
    let (mut dropped, mut past) = (u64::from(cut.is_some()), 0u64);
    for (i, l) in lines.enumerate() {
        if i >= E_LINES {
            past += 1;
            continue;
        }
        match e_line(l) {
            Some(x) => listed.push(x),
            None => dropped += 1,
        }
    }
    if matches!(end, Some(Some(End::Error))) && listed.is_empty() {
        return files_not_seen(inspector_why(end_raw));
    }
    let came = listed.len() as u64 + dropped + past;
    let (end_not_listed, end_ok) = match end {
        Some(Some(End::Files {
            listed,
            not_listed,
            clean,
        })) => (not_listed, clean && listed == came),
        _ => (0, false),
    };
    let not_listed = end_not_listed.saturating_add(dropped).saturating_add(past);

    let (mut created, mut changed, mut deleted) = (0u64, 0u64, 0u64);
    let (mut written_bytes, mut hashed, mut not_hashed) = (0u64, 0u64, 0u64);
    for x in &listed {
        let e = &x.e;
        match e.change.as_str() {
            "created" => created += 1,
            "deleted" => deleted += 1,
            _ => changed += 1,
        }
        written_bytes = written_bytes.saturating_add(written(e));
        if e.kind == "file" && e.change != "deleted" {
            match e.sha256.is_some() {
                true => hashed += 1,
                false => not_hashed += 1,
            }
        }
    }
    let dirs = pick_dirs(&listed);
    let mut rows: Vec<FileEntry> = listed
        .into_iter()
        .filter(|x| !x.inner)
        .map(|x| x.e)
        .collect();
    rows.sort_by(row_order);
    let outer = rows.len();
    rows.truncate(ENTRY_ROWS);
    let mut f = Files {
        seen: true,
        by: Some("inspector".into()),
        why: None,
        complete: false,
        created: Some(created),
        changed: Some(changed),
        deleted: Some(deleted),
        written_bytes: Some(written_bytes),
        listed: Some(created + changed + deleted),
        not_listed: Some(not_listed),
        hashed: Some(hashed),
        not_hashed: Some(not_hashed),
        rows_cut: None,
        dirs: Some(dirs),
        entries: Some(rows),
        not_inspected: unread,
    };
    fit_files(&mut f);
    let rows_cut = (outer - f.entries.as_ref().map_or(0, Vec::len)) as u64;
    f.rows_cut = Some(rows_cut);
    f.complete = end_ok && not_listed == 0 && rows_cut == 0 && f.not_inspected.is_none();
    f
}

fn ok_entry(e: &FileEntry) -> bool {
    let p = e.path.as_bytes();
    let notable_fits = match e.notable.as_deref() {
        None => true,
        Some(n) if !NOTABLES.contains(&n) => false,
        // the two that go by mode need a file that's there, with the bits
        Some(n @ ("setuid" | "path")) => {
            let bits = if n == "setuid" { 0o6000 } else { 0o111 };
            e.kind == "file"
                && e.change != "deleted"
                && mode(&e.mode).is_some_and(|m| m & bits != 0)
        }
        Some(_) => true,
    };
    is_text(&e.path, PATH_CHARS)
        && p.first() == Some(&b'/')
        && !inner(p)
        && CHANGES.contains(&e.change.as_str())
        && KINDS.contains(&e.kind.as_str())
        && mode(&e.mode).is_some()
        && e.sha256
            .as_deref()
            .is_none_or(|s| sha_ok(s) && e.kind == "file")
        && e.target
            .as_deref()
            .is_none_or(|t| is_text(t, TARGET_CHARS) && e.kind == "link")
        && e.what.iter().all(|w| WHATS.contains(&w.as_str()))
        && match &e.was {
            None => true,
            Some(w) => {
                e.change != "created" && KINDS.contains(&w.kind.as_str()) && mode(&w.mode).is_some()
            }
        }
        && notable_fits
}

fn ok_dir(d: &DirRollup) -> bool {
    is_text(&d.path, DIR_CHARS)
        && d.path.starts_with('/')
        && (d.path == "/" || d.path.split('/').count() <= 4)
}

fn ok_files(f: &Files) -> bool {
    if !f.seen {
        let counts = [
            f.created,
            f.changed,
            f.deleted,
            f.written_bytes,
            f.listed,
            f.not_listed,
            f.hashed,
            f.not_hashed,
            f.rows_cut,
        ];
        return f.by.is_none()
            && f.not_inspected.is_none()
            && f.why.as_deref().is_some_and(|w| WHYS.contains(&w))
            && !f.complete
            && counts.iter().all(Option::is_none)
            && f.dirs.is_none()
            && f.entries.is_none();
    }
    let (
        Some(created),
        Some(changed),
        Some(deleted),
        Some(written_bytes),
        Some(listed),
        Some(not_listed),
        Some(hashed),
        Some(not_hashed),
        Some(rows_cut),
        Some(dirs),
        Some(entries),
    ) = (
        f.created,
        f.changed,
        f.deleted,
        f.written_bytes,
        f.listed,
        f.not_listed,
        f.hashed,
        f.not_hashed,
        f.rows_cut,
        &f.dirs,
        &f.entries,
    )
    else {
        return false;
    };
    let rows_of = |c: &[&str]| {
        entries
            .iter()
            .filter(|e| c.contains(&e.change.as_str()))
            .count() as u64
    };
    let sum = |g: fn(&DirRollup) -> u64| dirs.iter().fold(0u64, |s, d| s.saturating_add(g(d)));
    let mut paths = HashSet::new();
    f.by.as_deref() == Some("inspector")
        && f.why.is_none()
        && created
            .checked_add(changed)
            .and_then(|n| n.checked_add(deleted))
            == Some(listed)
        && hashed
            .checked_add(not_hashed)
            .is_some_and(|n| n <= created + changed)
        && (entries.len() as u64)
            .checked_add(rows_cut)
            .is_some_and(|n| n <= listed)
        && rows_of(&["created"]) <= created
        && rows_of(&["changed", "replaced"]) <= changed
        && rows_of(&["deleted"]) <= deleted
        && (!f.complete || (not_listed == 0 && rows_cut == 0))
        && dirs.len() <= DIR_ROWS
        && entries.len() <= ENTRY_ROWS
        && f.not_inspected.as_ref().is_none_or(|u| {
            !f.complete
                && !u.is_empty()
                && u.len() <= UNREAD_DIRS
                && u.iter()
                    .all(|p| is_text(p, UNREAD_CHARS) && (p.starts_with('/') || p == "?"))
        })
        && dirs
            .iter()
            .all(|d| ok_dir(d) && paths.insert(d.path.as_str()))
        && sum(|d| d.created) <= created
        && sum(|d| d.changed) <= changed
        && sum(|d| d.deleted) <= deleted
        && sum(|d| d.bytes) <= written_bytes
        && entries.iter().all(ok_entry)
        && json_len(f) < FILES_JSON
}

/// the parent: the child's files object, read back as hostile. None when
/// it isn't one this burner would write: the caller treats that as not
/// seen (inspector_failed), never as an empty list
pub fn reread_files(f: Files) -> Option<Files> {
    ok_files(&f).then_some(f)
}

// processes

/// one X line
struct XLine {
    t: f64,
    pid: u32,
    ppid: u32,
    uid: u32,
    exe: String,
    argv: Vec<String>,
}

impl XLine {
    /// as an X line with nothing read: what was read was another process's
    fn unread(&mut self) {
        self.ppid = 0;
        self.uid = 0;
        self.exe = "?".to_string();
        self.argv.clear();
    }
}

/// a pid's X lines since its last Q: how many, and the ones a U line has
/// yet to reach
type Open = (usize, Vec<(usize, bool, Option<usize>)>);

/// an X or Q line, parsed
enum ProcLine {
    X(XLine),
    Q(u32, i32),
}

/// EXE ARG... as X and R lines have them: `-` for an exe that couldn't be
/// read is `?`
fn exe_argv<'a>(exe: &str, args: impl Iterator<Item = &'a str>) -> Option<(String, Vec<String>)> {
    let exe = match exe {
        "-" => "?".to_string(),
        e => text(&unhex(e)?, EXE_CHARS),
    };
    let mut argv = Vec::new();
    for w in args {
        let b = arg(w)?;
        if argv.len() < ARGS {
            argv.push(text(&b, ARG_CHARS));
        }
    }
    Some((exe, argv))
}

/// `X T PID PPID UID EXE ARG...`
fn x_line(l: &[u8]) -> Option<XLine> {
    let mut f = line_str(l)?.split(' ');
    if f.next()? != "X" {
        return None;
    }
    let t = secs(f.next()?)?;
    let pid = int(f.next()?)?;
    let ppid = int_or_zero(f.next()?)?;
    let uid = int_or_zero(f.next()?)?;
    let (exe, argv) = exe_argv(f.next()?, f)?;
    Some(XLine {
        t: (t * 1000.0).round() / 1000.0,
        pid,
        ppid,
        uid,
        exe,
        argv,
    })
}

/// `Q PID CODE`
fn q_line(l: &[u8]) -> Option<(u32, i32)> {
    let f: Vec<&str> = line_str(l)?.split(' ').collect();
    let &["Q", pid, code] = f.as_slice() else {
        return None;
    };
    let code: i32 = int(code).filter(|c| (0..=255).contains(c))?;
    Some((int(pid)?, code))
}

/// `U PID N`: the last N X lines of PID since its last Q line may name the
/// process that had the pid next, so they're shown as unread
fn u_line(l: &[u8]) -> Option<(u32, usize)> {
    let f: Vec<&str> = line_str(l)?.split(' ').collect();
    let &["U", pid, n] = f.as_slice() else {
        return None;
    };
    Some((int(pid)?, int(n)?))
}

/// `R PID EXE ARG...`
fn r_line(l: &[u8]) -> Option<Running> {
    let mut f = line_str(l)?.split(' ');
    if f.next()? != "R" {
        return None;
    }
    int::<u32>(f.next()?)?;
    let (exe, argv) = exe_argv(f.next()?, f)?;
    Some(Running { exe, argv })
}

/// the execs folded by exe and argv, in first-seen order
#[derive(Default)]
struct Fold {
    rows: Vec<Exec>,
    /// rows by a hash of their exe and argv. a random one, so the guest
    /// can't pick names that all land together
    by_key: HashMap<u64, Vec<usize>>,
    state: RandomState,
    /// a pid's latest exec: the row it opened, None when it folded into an
    /// older row (whose exit is its own first pid's)
    live: HashMap<u32, Option<usize>>,
    parsed: u64,
}

impl Fold {
    fn add(&mut self, x: XLine) {
        self.parsed += 1;
        let h = self.state.hash_one((&x.exe, &x.argv));
        let bucket = self.by_key.entry(h).or_default();
        let rows = &mut self.rows;
        match bucket
            .iter()
            .copied()
            .find(|&i| rows[i].exe == x.exe && rows[i].argv == x.argv)
        {
            Some(i) => {
                rows[i].count = rows[i].count.saturating_add(1);
                self.live.insert(x.pid, None);
            }
            None => {
                bucket.push(rows.len());
                self.live.insert(x.pid, Some(rows.len()));
                rows.push(Exec {
                    t: x.t,
                    exe: x.exe,
                    argv: x.argv,
                    uid: x.uid,
                    pid: x.pid,
                    ppid: x.ppid,
                    count: 1,
                    exit: None,
                });
            }
        }
    }

    /// a Q line: the exit of the pid's latest exec. one for a pid with no
    /// X line (past the cap, or made up) has nothing to go to
    fn exit(&mut self, pid: u32, code: i32) {
        if let Some(Some(i)) = self.live.remove(&pid) {
            self.rows[i].exit.get_or_insert(code);
        }
    }
}

/// the rows kept: the first EXEC_ROWS, then rows that ran as someone else
fn pick_execs(rows: Vec<Exec>, job_uid: u32) -> Vec<Exec> {
    let mut others = 0;
    rows.into_iter()
        .enumerate()
        .filter(|(i, r)| {
            *i < EXEC_ROWS
                || (r.uid != job_uid && {
                    others += 1;
                    others <= OTHER_UID_ROWS
                })
        })
        .map(|(_, r)| r)
        .collect()
}

/// result/strays: the rows, whether every line read, and rows past the cap
fn left_running(raw: &[u8]) -> (Vec<Running>, bool, u64) {
    let (lines, cut) = lines(&raw[..raw.len().min(STRAYS_INPUT)]);
    let (mut rows, mut ok, mut more) = (Vec::new(), cut.is_none(), 0u64);
    for l in lines {
        match r_line(l) {
            Some(r) if rows.len() < RUNNING_ROWS => rows.push(r),
            Some(_) => more += 1,
            None => ok = false,
        }
    }
    (rows, ok, more)
}

/// cuts rows until the json fits: exec rows from the end first, then
/// left_running, then services. gives back how many went
fn fit_processes(p: &mut Processes) -> u64 {
    let (execs, left, services) = (p.execs.take(), p.left_running.take(), p.services.take());
    if p.rows_cut.is_some() {
        p.rows_cut = Some(u64::MAX);
    }
    p.complete = false;
    p.execs = execs.as_ref().map(|_| Vec::new());
    p.left_running = left.as_ref().map(|_| Vec::new());
    p.services = services.as_ref().map(|_| Vec::new());
    let mut room = PROCS_JSON.saturating_sub(json_len(p).saturating_add(1));
    let mut dropped = 0;
    // what goes last takes its room first
    p.services = keep(services, &mut room, &mut dropped);
    p.left_running = keep(left, &mut room, &mut dropped);
    p.execs = keep(execs, &mut room, &mut dropped);
    dropped
}

/// the child: result/procs, procs.end and strays, with the stand-in's
/// calls, into the processes object. end and strays are None when their
/// file wasn't there. job_uid is who the job ran as: rows of other uids
/// are kept past the row cap
pub fn processes(
    procs: &[u8],
    end: Option<&[u8]>,
    strays: Option<&[u8]>,
    services: &GuestReport,
    job_uid: u32,
) -> Processes {
    let end = end.map(procs_end);
    let (lines, cut) = lines(&procs[..procs.len().min(PROCS_INPUT)]);
    let mut fold = Fold::default();
    let (mut read_x, mut came_x) = (0usize, 0u64);
    let (mut dropped, mut past) = (0u64, 0u64);
    if let Some(c) = cut {
        dropped += 1;
        came_x += u64::from(c.first() == Some(&b'X'));
    }
    // execs gone before the listener could read them, or read after their
    // pid may have changed hands: counted, and lost
    let mut unread = 0u64;
    // the lines in order, folded once the U lines have had their say
    let mut read: Vec<ProcLine> = Vec::new();
    // by pid: of the live ones, their number, whether each was unread, and
    // where it is in `read` (None past X_LINES), oldest first
    let mut open: HashMap<u32, Open> = HashMap::new();
    for l in lines {
        if l.first() == Some(&b'X') {
            came_x += 1;
            let mut f = l.split(|&b| b == b' ');
            let pid = f
                .nth(2)
                .and_then(|w| int::<u32>(std::str::from_utf8(w).ok()?));
            let gone = f.nth(2) == Some(b"-");
            unread += u64::from(gone);
            let at = if read_x >= X_LINES {
                past += 1;
                None
            } else {
                read_x += 1;
                match x_line(l) {
                    Some(x) => {
                        read.push(ProcLine::X(x));
                        Some(read.len() - 1)
                    }
                    None => {
                        dropped += 1;
                        continue;
                    }
                }
            };
            if let Some(pid) = pid {
                let (n, live) = open.entry(pid).or_default();
                if !gone || at.is_some() {
                    live.push((*n, gone, at));
                }
                *n += 1;
            }
        } else if l.first() == Some(&b'U') {
            let Some((pid, n)) = u_line(l) else {
                dropped += 1;
                continue;
            };
            let Some((total, live)) = open.get_mut(&pid) else {
                continue;
            };
            let first = total.saturating_sub(n);
            while let Some(&(i, gone, at)) = live.last() {
                if i < first {
                    break;
                }
                live.pop();
                unread += u64::from(!gone);
                if let Some(ProcLine::X(x)) = at.and_then(|i| read.get_mut(i)) {
                    x.unread();
                }
            }
        } else {
            match q_line(l) {
                Some((pid, code)) => {
                    open.remove(&pid);
                    read.push(ProcLine::Q(pid, code));
                }
                None => dropped += 1,
            }
        }
    }
    for l in read {
        match l {
            ProcLine::X(x) => fold.add(x),
            ProcLine::Q(pid, code) => fold.exit(pid, code),
        }
    }
    let rows: Vec<Service> = services
        .services
        .iter()
        .take(report::SERVICE_ROWS)
        .cloned()
        .collect();
    let services_ok = !services.services_cut
        && services.services_bad == 0
        && services.services_calls <= rows.len() as u64;
    if matches!(end, Some(Some(End::Error))) && fold.rows.is_empty() {
        let mut p = Processes {
            seen: false,
            by: None,
            why: Some("no_listener".into()),
            complete: false,
            started: None,
            programs: None,
            lost: None,
            not_listed: None,
            rows_cut: None,
            execs: None,
            left_running: None,
            services: Some(rows),
        };
        fit_processes(&mut p);
        return p;
    }
    let (end_not_listed, lost, end_ok) = match end {
        Some(Some(End::Procs {
            listed,
            not_listed,
            lost,
            adds_up,
        })) => (not_listed, lost, adds_up && listed == came_x),
        _ => (0, 0, false),
    };
    // gone before they could be read: went by too fast to list, like a drop
    let lost = lost.saturating_add(unread).min(END_MAX);
    let not_listed = end_not_listed.saturating_add(dropped).saturating_add(past);
    let programs = fold
        .rows
        .iter()
        .filter(|r| r.exe != "?")
        .map(|r| r.exe.as_str())
        .collect::<HashSet<_>>()
        .len() as u64;
    let folded = fold.rows.len();
    let execs = pick_execs(fold.rows, job_uid);
    let mut rows_cut = (folded - execs.len()) as u64;
    let (running, strays_ok, more) = strays.map_or((Vec::new(), true, 0), left_running);
    rows_cut += more;
    let mut p = Processes {
        seen: true,
        by: Some("guest".into()),
        why: None,
        complete: false,
        started: Some(fold.parsed.saturating_add(end_not_listed)),
        programs: Some(programs),
        lost: Some(lost),
        not_listed: Some(not_listed),
        rows_cut: Some(0),
        execs: Some(execs),
        left_running: Some(running),
        services: Some(rows),
    };
    rows_cut += fit_processes(&mut p);
    p.rows_cut = Some(rows_cut);
    p.complete =
        end_ok && lost == 0 && not_listed == 0 && rows_cut == 0 && services_ok && strays_ok;
    p
}

fn ok_argv(argv: &[String]) -> bool {
    argv.len() <= ARGS && argv.iter().all(|a| is_text(a, ARG_CHARS))
}

fn ok_exec(e: &Exec) -> bool {
    is_text(&e.exe, EXE_CHARS)
        && ok_argv(&e.argv)
        && e.t.is_finite()
        && e.t >= 0.0
        && e.count >= 1
        && e.exit.is_none_or(|c| (0..=255).contains(&c))
}

/// the stand-in's rows, checked the way report::reread checks them
fn ok_services(s: &[Service]) -> bool {
    let r = GuestReport {
        services: s.to_vec(),
        services_calls: s.len() as u64,
        stand_in_calls: s.iter().filter(|r| r.source == "stand-in").count() as u64,
        ..GuestReport::default()
    };
    s.len() <= report::SERVICE_ROWS
        && serde_json::to_vec(&r).is_ok_and(|b| report::reread(&b).is_some())
}

fn ok_processes(p: &Processes) -> bool {
    let services_ok = p.services.as_deref().is_none_or(ok_services);
    if !p.seen {
        let counts = [p.started, p.programs, p.lost, p.not_listed, p.rows_cut];
        return services_ok
            && p.by.is_none()
            && p.why
                .as_deref()
                .is_some_and(|w| w == "no_listener" || WHYS.contains(&w))
            && !p.complete
            && counts.iter().all(Option::is_none)
            && p.execs.is_none()
            && p.left_running.is_none();
    }
    let (
        Some(started),
        Some(programs),
        Some(lost),
        Some(not_listed),
        Some(rows_cut),
        Some(execs),
        Some(left),
        Some(_),
    ) = (
        p.started,
        p.programs,
        p.lost,
        p.not_listed,
        p.rows_cut,
        &p.execs,
        &p.left_running,
        &p.services,
    )
    else {
        return false;
    };
    let runs = execs.iter().fold(0u64, |s, e| s.saturating_add(e.count));
    p.by.as_deref() == Some("guest")
        && p.why.is_none()
        && services_ok
        && execs.len() <= EXEC_ROWS + OTHER_UID_ROWS
        && left.len() <= RUNNING_ROWS
        && programs <= started
        && runs <= started
        && (!p.complete || (lost == 0 && not_listed == 0 && rows_cut == 0))
        && execs.iter().all(ok_exec)
        && left
            .iter()
            .all(|r| is_text(&r.exe, EXE_CHARS) && ok_argv(&r.argv))
        && json_len(p) < PROCS_JSON
}

/// the parent: the child's processes object, read back as hostile. None
/// when it isn't one this burner would write
pub fn reread_processes(p: Processes) -> Option<Processes> {
    ok_processes(&p).then_some(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|c| format!("{c:02x}")).collect()
    }

    const SHA: &str = "1c9e4f0a72b3d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e";

    /// an E line: a hash for regular files that are there, the image's
    /// side for all but created, a target for links
    fn e(change: &str, kind: &str, mode: &str, size: u64, path: &[u8]) -> String {
        let sha = if kind == "file" && change != "deleted" {
            SHA
        } else {
            "-"
        };
        let target = if kind == "link" {
            hex(b"/usr/lib/systemd/system/tailscaled.service")
        } else {
            "-".into()
        };
        let was = if change == "created" {
            "-\t-\t-\t-\t-".to_string()
        } else {
            format!("{kind}\t0644\t0\t0\t69902")
        };
        let what = if change == "changed" { "content" } else { "-" };
        format!(
            "E\t{change}\t{kind}\t{mode}\t0\t0\t{size}\t1795301263\t{sha}\t{}\t{target}\t{was}\t{what}\n",
            hex(path)
        )
    }

    fn end(n: usize) -> Vec<u8> {
        format!("END listed={n} not_listed=0 hashed=0 not_hashed=0 errors=0 secs=1.500 caps=-\n")
            .into_bytes()
    }

    fn check(f: &Files) {
        assert!(serde_json::to_vec(f).unwrap().len() < FILES_JSON);
        assert_eq!(reread_files(f.clone()).as_ref(), Some(f));
    }

    fn row<'a>(f: &'a Files, path: &str) -> &'a FileEntry {
        let rows = f.entries.as_ref().unwrap();
        rows.iter().find(|e| e.path == path).unwrap()
    }

    #[test]
    fn tailscale() {
        let lines = [
            e("created", "file", "0755", 28_417_848, b"/usr/bin/tailscale"),
            e(
                "created",
                "file",
                "0755",
                34_183_168,
                b"/usr/sbin/tailscaled",
            ),
            e(
                "created",
                "file",
                "0644",
                98,
                b"/etc/apt/sources.list.d/tailscale.list",
            ),
            e(
                "created",
                "file",
                "0644",
                2_200,
                b"/usr/share/keyrings/tailscale-archive-keyring.gpg",
            ),
            e(
                "created",
                "link",
                "0777",
                42,
                b"/etc/systemd/system/multi-user.target.wants/tailscaled.service",
            ),
            e("created", "file", "0644", 350, b"/etc/default/tailscaled"),
            e("changed", "file", "0644", 71_840, b"/var/lib/dpkg/status"),
            e("created", "dir", "0755", 4_096, b"/usr/share/doc/tailscale"),
            e(
                "created",
                "file",
                "0644",
                1_000,
                b"/usr/share/doc/tailscale/copyright",
            ),
            e("created", "file", "0644", 5_120, b"/work/in.tar"),
        ]
        .concat();
        let f = files(lines.as_bytes(), Some(&end(10)));
        check(&f);
        assert!(f.seen && f.complete);
        assert_eq!(
            (f.by.as_deref(), f.why.as_deref()),
            (Some("inspector"), None)
        );
        assert_eq!(
            (
                f.created,
                f.changed,
                f.deleted,
                f.listed,
                f.not_listed,
                f.rows_cut
            ),
            (Some(9), Some(1), Some(0), Some(10), Some(0), Some(0))
        );
        assert_eq!((f.hashed, f.not_hashed), (Some(8), Some(0)));
        let files_bytes = 28_417_848 + 34_183_168 + 98 + 2_200 + 350 + 71_840 + 1_000 + 5_120;
        assert_eq!(f.written_bytes, Some(files_bytes));
        // notable first in their order, then by size; /work only as a rollup
        let order: Vec<(&str, Option<&str>)> = f
            .entries
            .as_ref()
            .unwrap()
            .iter()
            .map(|e| (e.path.as_str(), e.notable.as_deref()))
            .collect();
        assert_eq!(
            order,
            [
                (
                    "/etc/systemd/system/multi-user.target.wants/tailscaled.service",
                    Some("startup")
                ),
                ("/etc/apt/sources.list.d/tailscale.list", Some("source")),
                (
                    "/usr/share/keyrings/tailscale-archive-keyring.gpg",
                    Some("source")
                ),
                ("/usr/bin/tailscale", Some("path")),
                ("/usr/sbin/tailscaled", Some("path")),
                ("/var/lib/dpkg/status", None),
                ("/usr/share/doc/tailscale", None),
                ("/usr/share/doc/tailscale/copyright", None),
                ("/etc/default/tailscaled", None),
            ]
        );
        // the json shapes of 1.5
        let link = row(
            &f,
            "/etc/systemd/system/multi-user.target.wants/tailscaled.service",
        );
        assert_eq!(
            serde_json::to_string(link).unwrap(),
            r#"{"path":"/etc/systemd/system/multi-user.target.wants/tailscaled.service","change":"created","kind":"link","mode":"0777","uid":0,"gid":0,"size_bytes":42,"mtime_unix":1795301263,"sha256":null,"target":"/usr/lib/systemd/system/tailscaled.service","what":[],"was":null,"notable":"startup"}"#
        );
        let status = row(&f, "/var/lib/dpkg/status");
        assert_eq!(
            serde_json::to_string(status).unwrap(),
            format!(
                r#"{{"path":"/var/lib/dpkg/status","change":"changed","kind":"file","mode":"0644","uid":0,"gid":0,"size_bytes":71840,"mtime_unix":1795301263,"sha256":"{SHA}","target":null,"what":["content"],"was":{{"kind":"file","mode":"0644","uid":0,"gid":0,"size_bytes":69902}},"notable":null}}"#
            )
        );
        assert_eq!(row(&f, "/usr/share/doc/tailscale").sha256, None);
        let dirs = f.dirs.as_ref().unwrap();
        assert_eq!(
            (dirs[0].path.as_str(), dirs[0].created, dirs[0].bytes),
            ("/usr/share/doc", 2, 1_000)
        );
        let work = dirs.iter().find(|d| d.path == "/work").unwrap();
        assert_eq!((work.created, work.bytes), (1, 5_120));
        assert_eq!(dirs.len(), 9);
    }

    #[test]
    fn each_notable() {
        let t = |change: &str, kind: &str, mode: &str, path: &str| {
            notable(path.as_bytes(), kind, super::mode(mode).unwrap(), change)
        };
        let made = |path: &str| t("created", "file", "0644", path);
        for p in [
            "/etc/systemd/system/x.service",
            "/lib/systemd/system/x.service",
            "/usr/lib/systemd/system/x.service",
            "/etc/init.d/x",
            "/etc/rc.d/x",
            "/etc/rc3.d/S01x",
            "/etc/rcS.d/x",
            "/etc/local.d/x.start",
            "/etc/runlevels/default/x",
            "/etc/xdg/autostart/x.desktop",
        ] {
            assert_eq!(made(p), Some("startup"), "{p}");
        }
        for p in [
            "/root/.ssh/authorized_keys",
            "/home/u/.ssh/authorized_keys2",
            "/etc/sudoers",
            "/etc/sudoers.d/x",
            "/etc/passwd",
            "/etc/shadow",
            "/etc/group",
            "/etc/gshadow",
            "/etc/pam.d/sshd",
        ] {
            assert_eq!(made(p), Some("login"), "{p}");
        }
        for p in [
            "/etc/ld.so.preload",
            "/etc/ld.so.conf",
            "/etc/ld.so.conf.d/x.conf",
        ] {
            assert_eq!(made(p), Some("preload"), "{p}");
        }
        for p in [
            "/etc/apt/sources.list",
            "/etc/apt/sources.list.d/x.list",
            "/etc/apt/trusted.gpg",
            "/etc/apt/trusted.gpg.d/x.gpg",
            "/etc/apk/repositories",
            "/etc/apk/keys/x.pub",
            "/usr/share/keyrings/x.gpg",
            "/etc/apt/keyrings/x.asc",
        ] {
            assert_eq!(made(p), Some("source"), "{p}");
        }
        for p in [
            "/etc/profile",
            "/etc/profile.d/x.sh",
            "/etc/bash.bashrc",
            "/etc/environment",
            "/root/.bashrc",
            "/home/u/.profile",
            "/home/u/.bash_profile",
            "/home/u/.zshrc",
        ] {
            assert_eq!(made(p), Some("profile"), "{p}");
        }
        for p in [
            "/etc/crontab",
            "/etc/cron.daily/x",
            "/etc/cron.d/x",
            "/var/spool/cron/crontabs/root",
            "/etc/periodic/daily/x",
        ] {
            assert_eq!(made(p), Some("cron"), "{p}");
        }
        for (mode, p) in [
            ("0755", "/usr/local/bin/x"),
            ("0700", "/usr/local/sbin/x"),
            ("0744", "/usr/bin/x"),
            ("0701", "/usr/sbin/x"),
            ("0755", "/bin/x"),
            ("0755", "/sbin/x"),
        ] {
            assert_eq!(t("created", "file", mode, p), Some("path"), "{p}");
        }
        assert_eq!(t("created", "file", "4755", "/usr/bin/su"), Some("setuid"));
        assert_eq!(t("changed", "file", "2711", "/opt/x"), Some("setuid"));
        // setuid wins over where it is
        assert_eq!(
            t("created", "file", "4644", "/etc/cron.d/x"),
            Some("setuid")
        );
        // a deleted file is notable for where it was, never for its mode
        assert_eq!(t("deleted", "file", "4755", "/usr/bin/su"), None);
        assert_eq!(t("deleted", "file", "0755", "/usr/bin/x"), None);
        assert_eq!(
            t("deleted", "file", "0644", "/etc/init.d/x"),
            Some("startup")
        );
        assert_eq!(t("deleted", "file", "0644", "/etc/passwd"), Some("login"));
        assert_eq!(t("replaced", "dir", "0755", "/etc/pam.d/x"), Some("login"));
        // not regular files, not directly in a PATH dir, not executable
        assert_eq!(t("created", "dir", "4755", "/opt/x"), None);
        assert_eq!(t("created", "link", "0777", "/usr/bin/x"), None);
        assert_eq!(t("created", "dir", "0755", "/usr/bin/x"), None);
        assert_eq!(t("created", "file", "0755", "/usr/bin/sub/x"), None);
        assert_eq!(t("created", "file", "0644", "/usr/bin/x"), None);
        for p in [
            "/etc/motd",
            "/etc/systemd/system",
            "/etc/systemdx/system/x",
            "/etc/rc.d",
            "/etc/rc10.d/x",
            "/etc/cron.daily",
            "/etc/cron./x",
            "/etc/profile.dx",
            "/home/u/x.bashrc",
            "/etc/passwd-",
            "/usr/share/keyringsx/k",
        ] {
            assert_eq!(made(p), None, "{p}");
        }
        // and it lands in the row
        let raw = e("created", "file", "4755", 10, b"/usr/bin/sudo");
        let f = files(raw.as_bytes(), Some(&end(1)));
        assert_eq!(row(&f, "/usr/bin/sudo").notable.as_deref(), Some("setuid"));
        check(&f);
    }

    #[test]
    fn rollups() {
        let lines = [
            e("created", "file", "0644", 1, b"/a/b/c/d/e"),
            e("created", "file", "0644", 2, b"/a/b/c/x"),
            e("changed", "file", "0644", 4, b"/a/b/f"),
            e("replaced", "dir", "0755", 8, b"/a/b/g"),
            e("deleted", "file", "0644", 16, b"/etc/motd"),
            e("created", "file", "0644", 32, b"/x"),
            e("created", "dir", "0755", 0, b"/work"),
            e("created", "file", "0644", 64, b"/work/deep/a/b/c"),
            e("changed", "file", "0644", 128, b"/out/r.txt"),
        ]
        .concat();
        let f = files(lines.as_bytes(), Some(&end(9)));
        check(&f);
        let got: Vec<(&str, u64, u64, u64, u64)> = f
            .dirs
            .as_ref()
            .unwrap()
            .iter()
            .map(|d| (d.path.as_str(), d.created, d.changed, d.deleted, d.bytes))
            .collect();
        assert_eq!(
            got,
            [
                ("/a/b", 0, 2, 0, 4),
                ("/a/b/c", 2, 0, 0, 3),
                ("/work", 2, 0, 0, 64),
                ("/", 1, 0, 0, 32),
                ("/etc", 0, 0, 1, 0),
                ("/out", 0, 1, 0, 128),
            ]
        );
        // /work and /out are never rows, and not cut either
        let rows = f.entries.as_ref().unwrap();
        assert_eq!(rows.len(), 6);
        assert!(
            rows.iter()
                .all(|e| !e.path.starts_with("/work") && !e.path.starts_with("/out"))
        );
        assert_eq!((f.rows_cut, f.complete), (Some(0), true));
        assert_eq!(
            (f.created, f.changed, f.deleted),
            (Some(5), Some(3), Some(1))
        );

        // 250 dirs with more entries than /work and /out: those two stay
        let mut many = String::new();
        for d in 0..250 {
            for i in 0..2 {
                many += &e(
                    "created",
                    "file",
                    "0644",
                    1,
                    format!("/d/{d:03}/{i}").as_bytes(),
                );
            }
        }
        many += &e("created", "file", "0644", 1, b"/work/x");
        many += &e("created", "file", "0644", 1, b"/out/x");
        let f = files(many.as_bytes(), Some(&end(502)));
        check(&f);
        let dirs = f.dirs.as_ref().unwrap();
        assert_eq!(dirs.len(), DIR_ROWS);
        assert_eq!(dirs[0].path, "/d/000");
        assert_eq!(dirs[197].path, "/d/197");
        assert_eq!(
            (dirs[198].path.as_str(), dirs[199].path.as_str()),
            ("/out", "/work")
        );
        // the cut rollups don't make it incomplete
        assert!(f.complete);
    }

    #[test]
    fn row_and_size_cuts() {
        let mut lines = String::new();
        for i in 0..2_500u64 {
            lines += &e(
                "created",
                "file",
                "0644",
                i,
                format!("/d/f{i:04}").as_bytes(),
            );
        }
        let f = files(lines.as_bytes(), Some(&end(2_500)));
        check(&f);
        let rows = f.entries.as_ref().unwrap();
        assert_eq!(
            (rows.len(), f.rows_cut, f.complete),
            (ENTRY_ROWS, Some(500), false)
        );
        assert_eq!(
            (rows[0].path.as_str(), rows[1999].size_bytes),
            ("/d/f2499", 500)
        );
        assert_eq!(f.listed, Some(2_500));

        // long paths: 2,000 rows don't fit in 512 KiB
        let mut lines = String::new();
        for i in 0..2_000 {
            let p = format!("/long/{}{i:04}", "x".repeat(4_000));
            lines += &e("created", "file", "0644", 1, p.as_bytes());
        }
        let f = files(lines.as_bytes(), Some(&end(2_000)));
        check(&f);
        let n = f.entries.as_ref().unwrap().len();
        assert!(n > 100 && n < 130, "{n}");
        assert_eq!((f.rows_cut, f.complete), (Some(2_000 - n as u64), false));
        let len = serde_json::to_vec(&f).unwrap().len();
        assert!(len < FILES_JSON && len > FILES_JSON - 5_000, "{len}");
    }

    #[test]
    fn long_and_odd_paths() {
        // cut at 4096 characters, never inside an escape
        let mut long = b"/a".to_vec();
        long.extend(std::iter::repeat_n(b'\n', 1_100));
        let f = files(
            e("created", "file", "0644", 1, &long).as_bytes(),
            Some(&end(1)),
        );
        check(&f);
        let p = &f.entries.as_ref().unwrap()[0].path;
        assert_eq!(p.chars().count(), 2 + 1_023 * 4);
        assert!(p.ends_with("\\x0a"));
        let plain = format!("/{}", "y".repeat(5_000));
        let f = files(
            e("created", "file", "0644", 1, plain.as_bytes()).as_bytes(),
            Some(&end(1)),
        );
        assert_eq!(f.entries.as_ref().unwrap()[0].path.len(), PATH_CHARS);
        // a newline, bytes that aren't utf-8, a bidi override and a backslash
        let odd = "/tmp/a\nb\u{202e}c\\d"
            .as_bytes()
            .iter()
            .chain(b"\xff\xfe")
            .copied()
            .collect::<Vec<_>>();
        let mut l = e("created", "link", "0777", 1, &odd);
        l = l.replace(
            &hex(b"/usr/lib/systemd/system/tailscaled.service"),
            &hex(b"\x1b[31m"),
        );
        let f = files(l.as_bytes(), Some(&end(1)));
        check(&f);
        let r = &f.entries.as_ref().unwrap()[0];
        assert_eq!(r.path, "/tmp/a\\x0ab\\u{202e}c\\x5cd\\xff\\xfe");
        assert_eq!(r.target.as_deref(), Some("\\x1b[31m"));
        assert_eq!(f.dirs.as_ref().unwrap()[0].path, "/tmp");
    }

    #[test]
    fn hostile_lines() {
        let good = e("created", "file", "0644", 1, b"/etc/x");
        let field = |i: usize, v: &str| {
            let mut f: Vec<String> = good.trim_end().split('\t').map(String::from).collect();
            f[i] = v.into();
            f.join("\t") + "\n"
        };
        let bad = [
            field(9, &hex(b"/etc/x").to_uppercase()),
            field(9, "2f6"),
            field(9, "zz"),
            field(9, "+f"),
            field(9, &hex(b"etc/x")),
            field(9, &hex(b"/etc//x")),
            field(9, &hex(b"/etc/../x")),
            field(9, &hex(b"/etc/x/")),
            field(9, &hex(b"/etc/\0x")),
            field(9, "="),
            field(10, "zz"),
            field(0, "F"),
            field(1, "moved"),
            field(2, "pipe"),
            field(3, "755"),
            field(3, "0855"),
            field(4, "-1"),
            field(4, "+1"),
            field(4, "4294967296"),
            field(6, "18446744073709551616"),
            field(7, "abc"),
            field(7, "--5"),
            field(8, &SHA.to_uppercase()),
            field(8, &SHA[1..]),
            field(16, "content,evil"),
            field(16, "content,"),
            field(11, "file"),
            field(12, "0644"),
            good.replace("\t-\n", "\t-\textra\n"),
            good.replacen("\t", " ", 1),
            format!(
                "{}\tfile\t0644\t0\t0\t1\t-\n",
                good.split("\t-\t-\t-\t-\t-").next().unwrap()
            ),
            format!(
                "E\tcreated\tfile\t0644\t0\t0\t1\t0\t-\t2f{}\t-\t-\t-\t-\t-\t-\t-\n",
                "61".repeat(LINE_CAP / 2)
            ),
        ];
        for l in &bad {
            let f = files(l.as_bytes(), Some(&end(1)));
            check(&f);
            assert_eq!(
                (f.listed, f.not_listed, f.complete),
                (Some(0), Some(1), false),
                "{l}"
            );
        }
        // a negative mtime is fine, a sha on a dir isn't kept, a cut last
        // line is dropped
        let ok = field(7, "-5");
        let dir = format!(
            "E\tcreated\tdir\t0755\t0\t0\t1\t0\t{SHA}\t{}\t-\t-\t-\t-\t-\t-\t-\n",
            hex(b"/etc/d")
        );
        let raw = format!("{ok}{dir}E\tcreated");
        let f = files(raw.as_bytes(), Some(&end(3)));
        check(&f);
        assert_eq!((f.listed, f.not_listed), (Some(2), Some(1)));
        assert_eq!(row(&f, "/etc/x").mtime_unix, -5);
        assert_eq!(row(&f, "/etc/d").sha256, None);

        // 50,001 lines: the last is counted, not decoded
        let many = e("created", "file", "0644", 1, b"/d/x").repeat(E_LINES + 1);
        let f = files(many.as_bytes(), Some(&end(E_LINES + 1)));
        check(&f);
        assert_eq!(
            (f.listed, f.not_listed, f.complete),
            (Some(E_LINES as u64), Some(1), false)
        );
        // past 32 MiB nothing is read
        let mut huge = vec![b'\n'; FILES_INPUT];
        huge.extend_from_slice(good.as_bytes());
        let f = files(&huge, Some(&end(1)));
        assert_eq!(
            (f.listed, f.not_listed, f.complete),
            (Some(0), Some(0), false)
        );
    }

    #[test]
    fn inspector_errors() {
        let f = files(b"", Some(b"END error=mount\n"));
        assert_eq!(
            (f.seen, f.why.as_deref()),
            (false, Some("scratch_unreadable"))
        );
        assert_eq!(
            files(b"", Some(b"END error=helper")).why.as_deref(),
            Some("no_helper")
        );
        assert_eq!(
            files(b"", Some(b"END error=upper")).why.as_deref(),
            Some("inspector_failed")
        );
    }

    #[test]
    fn end_lines() {
        let one = e("created", "file", "0644", 1, b"/etc/x");
        let with = |end: &[u8]| files(one.as_bytes(), Some(end));
        assert!(with(&end(1)).complete);
        assert!(!files(one.as_bytes(), None).complete);
        // the hash cap leaves files unhashed, not the list short
        let hash = b"END listed=1 not_listed=0 hashed=0 not_hashed=1 errors=0 secs=1.0 caps=hash\n";
        assert!(with(hash).complete);
        // the count has to be the lines that came
        assert!(!with(&end(2)).complete);
        assert!(!with(&end(0)).complete);
        // impossible counts saturate
        let f = with(
            b"END listed=1 not_listed=99999999999999999999999 hashed=0 not_hashed=0 errors=0 secs=1.0 caps=-\n",
        );
        assert_eq!((f.not_listed, f.complete), (Some(END_MAX), false));
        check(&f);
        for bad in [
            &b"END listed=1 not_listed=0 hashed=0 not_hashed=0 errors=2 secs=1.0 caps=-"[..],
            b"END listed=1 not_listed=0 hashed=0 not_hashed=0 errors=0 secs=1.0 caps=entries,time",
            b"END listed=1 not_listed=0 hashed=0 not_hashed=0 errors=0 secs=1.0 caps=hash,time",
            b"END listed=1 not_listed=0 hashed=0 not_hashed=0 errors=0 secs=nan caps=-",
            b"END listed=1 not_listed=0 hashed=0 not_hashed=0 errors=0 secs=1.0 caps=evil",
            b"END listed=1 not_listed=0 hashed=0 not_hashed=0 errors=0 secs=1.0",
            b"END not_listed=0 listed=1 hashed=0 not_hashed=0 errors=0 secs=1.0 caps=-",
            b"END listed=-1 not_listed=0 hashed=0 not_hashed=0 errors=0 secs=1.0 caps=-",
            b"END listed=1 not_listed=0 hashed=0 not_hashed=0 errors=0 secs=1.0 caps=- x=1",
            b"END error=",
            b"END error=Bad",
            b"garbage",
            b"",
        ] {
            let f = with(bad);
            assert!(f.seen && !f.complete, "{}", String::from_utf8_lossy(bad));
            check(&f);
        }
        // the inspector failed: not seen when it listed nothing
        let f = files(b"", Some(b"END error=upper\n"));
        assert_eq!(f, files_not_seen("inspector_failed"));
        check(&f);
        let f = with(b"END error=upper\n");
        assert!(f.seen && !f.complete && f.listed == Some(1));
        // a missing end with nothing listed is seen, empty and incomplete
        let f = files(b"", None);
        assert!(f.seen && !f.complete && f.listed == Some(0));
        check(&f);
    }

    #[test]
    fn scratch_dirs_are_never_a_whole_list() {
        let lines = e("created", "file", "0644", 10, b"/etc/y");
        let whole = files(lines.as_bytes(), Some(&end(1)));
        assert!(whole.complete && whole.not_inspected.is_none());
        // the docker image's /var/lib/docker: listed as not inspected, and
        // the list that's otherwise whole isn't
        let hex = |p: &str| p.bytes().map(|b| format!("{b:02x}")).collect::<String>();
        let unread = format!("{}\n", hex("/var/lib/docker"));
        let f = files_in(lines.as_bytes(), Some(&end(1)), Some(unread.as_bytes()));
        assert!(!f.complete);
        assert_eq!(
            f.not_inspected.as_deref(),
            Some(&["/var/lib/docker".to_string()][..])
        );
        check(&f);
        // json leaves it out when there's none, so older records read the same
        assert!(
            !serde_json::to_string(&whole)
                .unwrap()
                .contains("not_inspected")
        );
        assert!(
            serde_json::to_string(&f)
                .unwrap()
                .contains(r#""not_inspected":["/var/lib/docker"]"#)
        );
        // a file that can't be read as dirs still makes it not whole, and
        // what it says is escaped, cut and capped
        for raw in [&b"zz\n"[..], b"2f61", b"\n\n\x1b[2J\n"] {
            let f = files_in(lines.as_bytes(), Some(&end(1)), Some(raw));
            assert!(!f.complete, "{raw:?}");
            assert_eq!(f.not_inspected.as_deref(), Some(&["?".to_string()][..]));
            check(&f);
        }
        let many: String = (0..20)
            .map(|i| format!("{}\n", hex(&format!("/d{i}\x1b"))))
            .collect();
        let f = files_in(lines.as_bytes(), Some(&end(1)), Some(many.as_bytes()));
        let u = f.not_inspected.clone().unwrap();
        assert_eq!(u.len(), UNREAD_DIRS);
        assert!(u.iter().all(|p| !p.contains('\x1b')), "{u:?}");
        check(&f);
        // a forged copy: a whole list with dirs it didn't inspect, or none
        let mut forged = f.clone();
        forged.complete = true;
        assert!(reread_files(forged).is_none());
        let mut forged = f.clone();
        forged.not_inspected = Some(Vec::new());
        assert!(reread_files(forged).is_none());
        let mut forged = f;
        forged.not_inspected = Some(vec!["var/lib".into()]);
        assert!(reread_files(forged).is_none());
        // and a list that wasn't seen has none
        let mut forged = files_not_seen("no_helper");
        forged.not_inspected = Some(vec!["/var/lib/docker".into()]);
        assert!(reread_files(forged).is_none());
    }

    #[test]
    fn reread_files_refuses_forgeries() {
        let lines = [
            e("created", "file", "4755", 10, b"/usr/bin/x"),
            e("changed", "file", "0644", 10, b"/etc/y"),
        ]
        .concat();
        let good = files(lines.as_bytes(), Some(&end(2)));
        check(&good);
        let forged: &[fn(&mut Files)] = &[
            |f| f.entries.as_mut().unwrap()[0].path = "/usr/bin/\u{1b}]0;x".into(),
            |f| f.entries.as_mut().unwrap()[0].path = "/a\\n".into(),
            |f| f.entries.as_mut().unwrap()[0].path = "usr/x".into(),
            |f| f.entries.as_mut().unwrap()[0].path = format!("/{}", "a".repeat(PATH_CHARS)),
            |f| f.entries.as_mut().unwrap()[0].path = "/work/x".into(),
            |f| f.entries.as_mut().unwrap()[0].mode = "0955".into(),
            |f| f.entries.as_mut().unwrap()[0].mode = "755".into(),
            |f| f.entries.as_mut().unwrap()[0].sha256 = Some(SHA.to_uppercase()),
            |f| f.entries.as_mut().unwrap()[0].kind = "dir".into(),
            |f| f.entries.as_mut().unwrap()[0].change = "moved".into(),
            |f| f.entries.as_mut().unwrap()[0].notable = Some("evil".into()),
            |f| f.entries.as_mut().unwrap()[1].notable = Some("setuid".into()),
            |f| f.entries.as_mut().unwrap()[1].what = vec!["evil".into()],
            |f| f.entries.as_mut().unwrap()[1].target = Some("/x".into()),
            |f| f.entries.as_mut().unwrap()[1].was.as_mut().unwrap().mode = "x".into(),
            |f| {
                let w = f.entries.as_ref().unwrap()[1].was.clone();
                f.entries.as_mut().unwrap()[0].was = w;
            },
            |f| f.dirs.as_mut().unwrap()[0].path = "/a/b/c/d".into(),
            |f| f.dirs.as_mut().unwrap()[0].path = "x".into(),
            |f| f.dirs.as_mut().unwrap()[0].created = 99,
            |f| {
                let d = f.dirs.as_ref().unwrap()[0].clone();
                f.dirs.as_mut().unwrap().push(d);
            },
            |f| f.by = Some("someone".into()),
            |f| f.why = Some("stopped".into()),
            |f| f.listed = Some(5),
            |f| f.created = Some(0),
            |f| f.hashed = Some(9),
            |f| f.rows_cut = Some(1),
            |f| f.not_listed = Some(1),
            |f| f.written_bytes = Some(0),
            |f| f.entries = None,
            |f| {
                let r = f.entries.as_ref().unwrap()[1].clone();
                f.entries
                    .as_mut()
                    .unwrap()
                    .extend(std::iter::repeat_n(r, ENTRY_ROWS));
                f.listed = Some(u64::MAX);
            },
            |f| f.seen = false,
        ];
        for (i, edit) in forged.iter().enumerate() {
            let mut f = good.clone();
            edit(&mut f);
            assert_eq!(reread_files(f), None, "forgery {i}");
        }
        let mut not_seen = files_not_seen("stopped");
        assert!(reread_files(not_seen.clone()).is_some());
        not_seen.why = Some("bored".into());
        assert_eq!(reread_files(not_seen), None);
        let mut not_seen = files_not_seen("stopped");
        not_seen.listed = Some(0);
        assert_eq!(reread_files(not_seen), None);
    }

    // processes

    fn x(t: &str, pid: u32, uid: &str, exe: &str, args: &[&str]) -> String {
        let mut l = format!(
            "X {t} {pid} 1 {uid} {}",
            if exe == "-" {
                "-".into()
            } else {
                hex(exe.as_bytes())
            }
        );
        for a in args {
            l.push(' ');
            l += &if a.is_empty() {
                "=".into()
            } else {
                hex(a.as_bytes())
            };
        }
        l + "\n"
    }

    fn pend(started: u64, listed: u64, not_listed: u64, lost: u64) -> Vec<u8> {
        format!(
            "END started={started} listed={listed} not_listed={not_listed} lost={lost} secs=2.500\n"
        )
        .into_bytes()
    }

    fn no_services() -> GuestReport {
        GuestReport::default()
    }

    fn pcheck(p: &Processes) {
        assert!(serde_json::to_vec(p).unwrap().len() < PROCS_JSON);
        assert_eq!(reread_processes(p.clone()).as_ref(), Some(p));
    }

    #[test]
    fn folding_and_exits() {
        let raw = [
            x("0.081", 10, "0", "/bin/sh", &["sh", "-c", "install"]),
            x("0.100", 11, "0", "/usr/bin/curl", &["curl", "-fsSL", "a"]),
            x("0.2", 12, "0", "/usr/bin/curl", &["curl", "-fsSL", "a"]),
            x("0.3006", 13, "0", "/usr/bin/curl", &["curl", "", "b"]),
            "Q 12 6\n".into(),
            "Q 11 0\n".into(),
            "Q 13 22\n".into(),
            "Q 99 1\n".into(),
            // an exec without a fork: the exit is the newest program's
            x("1.000", 20, "-", "/bin/sh", &["sh"]),
            x("1.100", 20, "0", "-", &["ls"]),
            "Q 20 3\n".into(),
        ]
        .concat();
        let svc = report::services(
            format!(
                "S 1.5 0 stand-in asked systemctl {}\n",
                hex(b"daemon-reload")
            )
            .as_bytes(),
            Some(0.0),
            false,
        );
        let p = processes(raw.as_bytes(), Some(&pend(6, 6, 0, 0)), None, &svc, 0);
        pcheck(&p);
        // the one whose exe went before it was read: lost, so not complete
        assert!(p.seen && !p.complete);
        assert_eq!((p.by.as_deref(), p.why.as_deref()), (Some("guest"), None));
        assert_eq!(
            (p.started, p.programs, p.lost, p.not_listed, p.rows_cut),
            (Some(6), Some(2), Some(1), Some(0), Some(0))
        );
        let ex = p.execs.as_ref().unwrap();
        let got: Vec<_> = ex
            .iter()
            .map(|e| {
                (
                    e.t,
                    e.exe.as_str(),
                    e.argv.len(),
                    e.pid,
                    e.uid,
                    e.count,
                    e.exit,
                )
            })
            .collect();
        assert_eq!(
            got,
            [
                (0.081, "/bin/sh", 3, 10, 0, 1, None),
                (0.1, "/usr/bin/curl", 3, 11, 0, 2, Some(0)),
                (0.301, "/usr/bin/curl", 3, 13, 0, 1, Some(22)),
                (1.0, "/bin/sh", 1, 20, 0, 1, None),
                (1.1, "?", 1, 20, 0, 1, Some(3)),
            ]
        );
        assert_eq!(ex[2].argv, ["curl", "", "b"]);
        assert_eq!(ex[0].ppid, 1);
        assert_eq!(
            serde_json::to_string(&ex[1]).unwrap(),
            r#"{"t":0.1,"exe":"/usr/bin/curl","argv":["curl","-fsSL","a"],"uid":0,"pid":11,"ppid":1,"count":2,"exit":0}"#
        );
        assert_eq!(p.services.as_ref().unwrap()[0].argv, ["daemon-reload"]);
        assert_eq!(p.left_running, Some(vec![]));
    }

    #[test]
    fn u_lines_make_rows_unread() {
        // 20's exit came before the listener read it: what it read, sh, may
        // be the next process on that pid, so the row can't name it
        let raw = [
            x("0.1", 20, "0", "/bin/sh", &["sh", "-c", "x"]),
            "U 20 1\n".into(),
            "Q 20 0\n".into(),
            x("0.2", 21, "0", "/bin/true", &["true"]),
            "Q 21 0\n".into(),
        ]
        .concat();
        let p = processes(
            raw.as_bytes(),
            Some(&pend(2, 2, 0, 0)),
            None,
            &no_services(),
            0,
        );
        pcheck(&p);
        let ex = p.execs.as_ref().unwrap();
        assert_eq!(
            (ex[0].exe.as_str(), ex[0].argv.len(), ex[0].exit),
            ("?", 0, Some(0))
        );
        assert_eq!(ex[1].exe, "/bin/true");
        assert_eq!(
            (p.started, p.lost, p.programs, p.complete),
            (Some(2), Some(1), Some(1), false)
        );

        // a process that exec'd twice: only the last N are unread. one
        // already unread isn't counted twice, a U for a pid with nothing
        // open since its Q does nothing, and one past X_LINES still counts
        let raw = [
            x("0.1", 30, "0", "/bin/sh", &["sh"]),
            x("0.2", 30, "0", "/bin/ls", &["ls"]),
            "U 30 1\n".into(),
            "Q 30 0\n".into(),
            "U 30 1\n".into(),
            x("0.3", 31, "0", "-", &[]),
            x("0.4", 31, "0", "/bin/cat", &["cat"]),
            "U 31 5\n".into(),
            "U 99 1\n".into(),
        ]
        .concat();
        let p = processes(
            raw.as_bytes(),
            Some(&pend(4, 4, 0, 0)),
            None,
            &no_services(),
            0,
        );
        pcheck(&p);
        let ex = p.execs.as_ref().unwrap();
        let names: Vec<&str> = ex.iter().map(|e| e.exe.as_str()).collect();
        assert_eq!(names, ["/bin/sh", "?"]);
        assert_eq!(ex[1].count, 3);
        assert_eq!((p.lost, p.not_listed), (Some(3), Some(0)));

        // a U between two X lines of one pid, as the guest writes when the
        // pid's next exec shows the first read may have been of it: only
        // the first is unread
        let raw = [
            x("0.1", 40, "0", "/bin/b", &["b"]),
            "U 40 1\n".into(),
            x("0.2", 40, "0", "/bin/b", &["b"]),
            "Q 40 0\n".into(),
        ]
        .concat();
        let p = processes(
            raw.as_bytes(),
            Some(&pend(2, 2, 0, 0)),
            None,
            &no_services(),
            0,
        );
        pcheck(&p);
        let ex = p.execs.as_ref().unwrap();
        let rows: Vec<(&str, u64)> = ex.iter().map(|e| (e.exe.as_str(), e.count)).collect();
        assert_eq!(rows, [("?", 1), ("/bin/b", 1)]);
        assert_eq!((p.lost, p.complete), (Some(1), false));

        let raw = x("0.5", 7, "0", "/bin/x", &[]).repeat(X_LINES + 1) + "U 7 1\n";
        let n = (X_LINES + 1) as u64;
        let p = processes(
            raw.as_bytes(),
            Some(&pend(n, n, 0, 0)),
            None,
            &no_services(),
            0,
        );
        assert_eq!((p.lost, p.not_listed), (Some(1), Some(1)));
        assert_eq!(p.execs.as_ref().unwrap()[0].exe, "/bin/x");

        // a bad one is a dropped line, like any other
        for l in ["U 7\n", "U 7 -1\n", "U x 1\n", "U 7 1 2\n"] {
            let raw = x("0.1", 7, "0", "/bin/x", &[]) + l;
            let p = processes(
                raw.as_bytes(),
                Some(&pend(1, 1, 0, 0)),
                None,
                &no_services(),
                0,
            );
            assert_eq!(p.not_listed, Some(1), "{l}");
            assert_eq!(p.execs.as_ref().unwrap()[0].exe, "/bin/x", "{l}");
        }
    }

    #[test]
    fn u_lines_overlap_the_way_they_always_did() {
        let seen = |raw: String| {
            let p = processes(raw.as_bytes(), None, None, &no_services(), 0);
            let mut v: Vec<(String, u64)> = p
                .execs
                .unwrap()
                .iter()
                .map(|e| (e.exe.clone(), e.count))
                .collect();
            v.sort();
            v
        };
        let a = |exe: &str| x("0.1", 7, "0", exe, &[]);
        let raw = [
            a("/a"),
            a("/b"),
            a("/c"),
            "U 7 2\n".into(),
            a("/d"),
            "U 7 3\n".into(),
        ]
        .concat();
        assert_eq!(seen(raw), [("/a".into(), 1), ("?".into(), 3)]);
        let raw = [a("/a"), a("/b"), "U 7 1000000000\n".into(), a("/c")].concat();
        assert_eq!(seen(raw), [("/c".into(), 1), ("?".into(), 2)]);
        let raw = [a("/a"), "Q 7 0\n".into(), a("/b"), "U 7 5\n".into()].concat();
        assert_eq!(seen(raw), [("/a".into(), 1), ("?".into(), 1)]);
    }

    #[test]
    fn u_lines_over_many_x_lines_stay_linear() {
        let mut raw = String::new();
        for i in 0..X_LINES {
            raw += &format!("X a {i}\n");
        }
        raw += &"X a 1\n".repeat(40_000);
        raw += &"U 1 1000000000\n".repeat(20_000);
        let t = std::time::Instant::now();
        let p = processes(raw.as_bytes(), None, None, &no_services(), 0);
        assert!(t.elapsed().as_secs() < 2, "{:?}", t.elapsed());
        assert!(p.execs.is_some());
    }

    #[test]
    fn hostile_proc_lines() {
        let good = x("0.1", 5, "0", "/bin/true", &["true"]);
        for l in [
            "X 0.1 5 1 0 2F62696e\n".to_string(),
            "X 0.1 5 1 0 2f6\n".into(),
            "X nan 5 1 0 2f\n".into(),
            "X -1.0 5 1 0 2f\n".into(),
            "X 1e3 5 1 0 2f\n".into(),
            "X 0.1 -5 1 0 2f\n".into(),
            "X 0.1 5 1 0 =\n".into(),
            "X 0.1 5 1 0\n".into(),
            "X 0.1 5 1 0 2f zz\n".into(),
            "X  0.1 5 1 0 2f\n".into(),
            format!("X 0.1 5 1 0 2f {}\n", "61".repeat(LINE_CAP)),
            "Q 5 256\n".into(),
            "Q 5 -1\n".into(),
            "Q 5 1 2\n".into(),
            "Z 1\n".into(),
        ] {
            let raw = good.clone() + &l;
            let p = processes(raw.as_bytes(), None, None, &no_services(), 0);
            pcheck(&p);
            assert_eq!((p.not_listed, p.complete), (Some(1), false), "{l}");
            assert_eq!(p.execs.as_ref().unwrap()[0].exit, None, "{l}");
        }
        // escaped and cut: 64 args of 256 characters
        let mut args: Vec<String> = vec!["\u{1b}[2J\u{202e}\\".into(), "z".repeat(300)];
        args.extend((0..68).map(|_| "q".to_string()));
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let raw = x("0.1", 5, "0", "/bin/a\nb", &refs);
        let p = processes(
            raw.as_bytes(),
            Some(&pend(1, 1, 0, 0)),
            None,
            &no_services(),
            0,
        );
        pcheck(&p);
        let e = &p.execs.as_ref().unwrap()[0];
        assert_eq!(e.exe, "/bin/a\\x0ab");
        assert_eq!(e.argv.len(), ARGS);
        assert_eq!(e.argv[0], "\\x1b[2J\\u{202e}\\x5c");
        assert_eq!(e.argv[1].len(), ARG_CHARS);
        assert!(p.complete);
    }

    #[test]
    fn exec_row_cut_keeps_other_uids() {
        let mut raw = String::new();
        for i in 0..1_500u32 {
            let uid = if (1_200..1_211).contains(&i) {
                "0"
            } else {
                "1000"
            };
            raw += &x("0.5", i + 100, uid, "/bin/x", &[i.to_string().as_str()]);
        }
        let p = processes(
            raw.as_bytes(),
            Some(&pend(1_500, 1_500, 0, 0)),
            None,
            &no_services(),
            1000,
        );
        pcheck(&p);
        let ex = p.execs.as_ref().unwrap();
        assert_eq!(ex.len(), EXEC_ROWS + 11);
        assert!(ex[EXEC_ROWS..].iter().all(|e| e.uid == 0));
        assert_eq!(ex[EXEC_ROWS].argv, ["1200"]);
        assert_eq!(
            (p.rows_cut, p.complete, p.programs),
            (Some(489), false, Some(1))
        );

        // past 20,000 X lines they're counted, not read
        let raw = x("0.5", 7, "0", "/bin/x", &[]).repeat(X_LINES + 5);
        let n = (X_LINES + 5) as u64;
        let p = processes(
            raw.as_bytes(),
            Some(&pend(n, n, 0, 0)),
            None,
            &no_services(),
            0,
        );
        pcheck(&p);
        assert_eq!((p.started, p.not_listed), (Some(X_LINES as u64), Some(5)));
        assert_eq!(p.execs.as_ref().unwrap()[0].count, X_LINES as u64);
    }

    #[test]
    fn proc_end_lines() {
        let one = x("0.1", 5, "0", "/bin/true", &[]);
        let with = |end: Option<&[u8]>| processes(one.as_bytes(), end, None, &no_services(), 0);
        assert!(with(Some(&pend(1, 1, 0, 0))).complete);
        assert!(!with(None).complete);
        // lost events and ones the listener didn't list
        let p = with(Some(&pend(1, 1, 0, 3)));
        assert_eq!((p.lost, p.complete), (Some(3), false));
        let p = with(Some(&pend(5, 1, 4, 0)));
        assert_eq!(
            (p.started, p.not_listed, p.complete),
            (Some(5), Some(4), false)
        );
        // counts that don't add up, or don't match the lines
        assert!(!with(Some(&pend(9, 1, 0, 0))).complete);
        assert!(!with(Some(&pend(2, 2, 0, 0))).complete);
        let p = with(Some(
            b"END started=1 listed=1 not_listed=0 lost=99999999999999999999999 secs=1",
        ));
        assert_eq!(p.lost, Some(END_MAX));
        assert!(!with(Some(b"END started=1 listed=1 not_listed=0 lost=0")).complete);
        // the listener didn't start: not seen, but the stand-in's calls stay
        let svc = report::services(
            format!("S 1 0 stand-in asked systemctl {}\n", hex(b"start")).as_bytes(),
            None,
            false,
        );
        let p = processes(b"", Some(b"END error=socket\n"), Some(b"R 9 2f\n"), &svc, 0);
        pcheck(&p);
        assert_eq!(
            (p.seen, p.why.as_deref(), p.complete),
            (false, Some("no_listener"), false)
        );
        assert_eq!((p.started, &p.execs, &p.left_running), (None, &None, &None));
        assert_eq!(p.services.as_ref().unwrap().len(), 1);
        // with exec lines it's seen, and incomplete
        let p = processes(one.as_bytes(), Some(b"END error=socket\n"), None, &svc, 0);
        assert!(p.seen && !p.complete);
        // services the stand-in couldn't keep
        let mut cut = svc;
        cut.services_cut = true;
        assert!(!processes(one.as_bytes(), Some(&pend(1, 1, 0, 0)), None, &cut, 0).complete);
    }

    #[test]
    fn strays() {
        let one = x("0.1", 5, "0", "/bin/true", &[]);
        let strays = format!(
            "R 40 {} {} {}\nR 41 - =\n",
            hex(b"/usr/sbin/sshd"),
            hex(b"sshd"),
            hex(b"-D")
        );
        let p = processes(
            one.as_bytes(),
            Some(&pend(1, 1, 0, 0)),
            Some(strays.as_bytes()),
            &no_services(),
            0,
        );
        pcheck(&p);
        let left = p.left_running.as_ref().unwrap();
        assert_eq!(
            left[0],
            Running {
                exe: "/usr/sbin/sshd".into(),
                argv: vec!["sshd".into(), "-D".into()]
            }
        );
        assert_eq!(
            left[1],
            Running {
                exe: "?".into(),
                argv: vec![String::new()]
            }
        );
        assert!(p.complete);
        // 100 rows at most, the rest counted
        let many = format!("R 40 {}\n", hex(b"/bin/sleep")).repeat(RUNNING_ROWS + 5);
        let p = processes(
            one.as_bytes(),
            Some(&pend(1, 1, 0, 0)),
            Some(many.as_bytes()),
            &no_services(),
            0,
        );
        pcheck(&p);
        assert_eq!(p.left_running.as_ref().unwrap().len(), RUNNING_ROWS);
        assert_eq!((p.rows_cut, p.complete), (Some(5), false));
        // a bad line or a cut one makes it incomplete
        for bad in [&b"R x 2f\n"[..], b"R 1 2F\n", b"Q 1 2\n", b"R 1 2f"] {
            let p = processes(
                one.as_bytes(),
                Some(&pend(1, 1, 0, 0)),
                Some(bad),
                &no_services(),
                0,
            );
            assert!(!p.complete, "{}", String::from_utf8_lossy(bad));
            pcheck(&p);
        }
    }

    /// the stand-in's rows at their densest json: 64 args of 64 escapes
    fn big_services(n: usize) -> GuestReport {
        let row = Service {
            t: Some(1.0),
            tool: "systemctl".into(),
            argv: vec!["\\x01".repeat(64); ARGS],
            uid: Some(0),
            source: "stand-in".into(),
            states: vec!["asked".into()],
        };
        GuestReport {
            services: vec![row; n],
            services_calls: n as u64,
            stand_in_calls: n as u64,
            ..GuestReport::default()
        }
    }

    #[test]
    fn size_cut() {
        // exec rows at their densest: execs go first, then what was left
        // running, then the stand-in's calls
        let dense = "\u{1}".repeat(64);
        let args = vec![dense.as_str(); ARGS];
        let mut raw = String::new();
        for i in 0..50 {
            raw += &x("0.1", i, "0", &format!("/bin/{i}"), &args);
        }
        let end = pend(50, 50, 0, 0);
        let small = format!("R 1 {} {}\n", hex(b"/bin/s"), hex(b"s")).repeat(10);
        let p = processes(
            raw.as_bytes(),
            Some(&end),
            Some(small.as_bytes()),
            &big_services(3),
            0,
        );
        pcheck(&p);
        let n = p.execs.as_ref().unwrap().len();
        assert!(n > 0 && n < 50, "{n}");
        assert_eq!((p.rows_cut, p.complete), (Some(50 - n as u64), false));
        assert_eq!(p.left_running.as_ref().unwrap().len(), 10);
        assert_eq!(p.services.as_ref().unwrap().len(), 3);
        // past the execs, left_running goes too
        let wide = format!(
            "R 1 {} {}\n",
            hex(b"/bin/s"),
            vec![hex(dense.as_bytes()); 4].join(" ")
        )
        .repeat(RUNNING_ROWS);
        assert!(wide.len() < STRAYS_INPUT);
        let p = processes(
            raw.as_bytes(),
            Some(&end),
            Some(wide.as_bytes()),
            &big_services(8),
            0,
        );
        pcheck(&p);
        let left = p.left_running.as_ref().unwrap().len();
        assert!(left > 0 && left < RUNNING_ROWS, "{left}");
        assert_eq!(p.execs.as_ref().unwrap().len(), 0);
        assert_eq!(p.services.as_ref().unwrap().len(), 8);
        assert_eq!(p.rows_cut, Some(50 + 100 - left as u64));
        // and the services last of all
        let p = processes(
            raw.as_bytes(),
            Some(&end),
            Some(wide.as_bytes()),
            &big_services(14),
            0,
        );
        pcheck(&p);
        let kept = p.services.as_ref().unwrap().len();
        assert!(kept > 0 && kept < 14, "{kept}");
        assert_eq!(p.left_running.as_ref().unwrap().len(), 0);
        assert_eq!(p.rows_cut, Some(50 + 100 + 14 - kept as u64));
    }

    #[test]
    fn reread_processes_refuses_forgeries() {
        let raw = [
            x("0.1", 5, "0", "/bin/sh", &["sh"]),
            x("0.2", 6, "0", "/bin/ls", &["ls"]),
            "Q 6 0\n".into(),
        ]
        .concat();
        let svc = report::services(
            format!("S 1 0 stand-in asked systemctl {}\n", hex(b"start")).as_bytes(),
            None,
            false,
        );
        let good = processes(
            raw.as_bytes(),
            Some(&pend(2, 2, 0, 0)),
            Some(b"R 9 2f62\n"),
            &svc,
            0,
        );
        pcheck(&good);
        fn ex(p: &mut Processes) -> &mut Exec {
            &mut p.execs.as_mut().unwrap()[0]
        }
        let forged: &[fn(&mut Processes)] = &[
            |p| ex(p).exe = "/bin/\u{1b}[2J".into(),
            |p| ex(p).exe = "/bin/\\".into(),
            |p| ex(p).argv = vec!["a".into(); ARGS + 1],
            |p| ex(p).argv = vec!["a".repeat(ARG_CHARS + 1)],
            |p| ex(p).t = f64::NAN,
            |p| ex(p).t = -1.0,
            |p| ex(p).t = f64::INFINITY,
            |p| ex(p).exit = Some(256),
            |p| ex(p).exit = Some(-1),
            |p| ex(p).count = 0,
            |p| ex(p).count = 99,
            |p| p.left_running.as_mut().unwrap()[0].exe = "\u{202e}".into(),
            |p| {
                p.left_running = Some(vec![
                    Running {
                        exe: "/x".into(),
                        argv: vec![]
                    };
                    RUNNING_ROWS + 1
                ])
            },
            |p| p.services.as_mut().unwrap()[0].tool = "bash".into(),
            |p| p.services.as_mut().unwrap()[0].argv[0] = "\n".into(),
            |p| p.by = Some("kernel".into()),
            |p| p.why = Some("no_listener".into()),
            |p| p.lost = Some(1),
            |p| p.rows_cut = Some(1),
            |p| p.not_listed = Some(1),
            |p| p.programs = Some(3),
            |p| p.started = Some(1),
            |p| p.execs = None,
            |p| {
                let e = p.execs.as_ref().unwrap()[0].clone();
                p.execs = Some(vec![e; EXEC_ROWS + OTHER_UID_ROWS + 1]);
                p.started = Some(u64::MAX);
            },
            |p| p.seen = false,
        ];
        for (i, edit) in forged.iter().enumerate() {
            let mut p = good.clone();
            edit(&mut p);
            assert_eq!(reread_processes(p), None, "forgery {i}");
        }
        let mut nl = processes(b"", Some(b"END error=socket\n"), None, &svc, 0);
        assert!(reread_processes(nl.clone()).is_some());
        nl.why = Some("bored".into());
        assert_eq!(reread_processes(nl), None);
        let mut nl = processes(b"", Some(b"END error=socket\n"), None, &svc, 0);
        nl.execs = Some(vec![]);
        assert_eq!(reread_processes(nl), None);
    }
}
