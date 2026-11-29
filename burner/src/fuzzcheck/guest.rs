//! the guest side's fuzz checks: guest protocol 2's records, the report's
//! parsers and the text they keep

use super::Check;
use crate::guesttext;
use crate::run::console::Splitter;

pub const TARGETS: &[(&str, Check)] = &[
    ("guest_text", guest_text),
    ("console_frames", console_frames),
    ("guest_report", guest_report),
    ("result_clean2", result_clean2),
    ("report_copy", report_copy),
    ("report_text", report_text),
    ("inspect_manifest", inspect_manifest),
    ("guest_procs", guest_procs),
];

/// guest bytes as burner shows them: whatever comes in, what goes out passes
/// is_escaped, and is_escaped takes any string without panicking
pub fn guest_text(data: &[u8]) {
    let e = guesttext::escape(data);
    assert!(guesttext::is_escaped(&e), "{e:?}");
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = guesttext::is_escaped(s);
    }
}

/// a protocol 2 console with stderr frames: the first byte picks where the
/// reads are cut, the rest is the console. the same bytes give the same two
/// streams however they're cut, nothing comes out that didn't go in, and
/// the stderr count is what went to stderr
pub fn console_frames(data: &[u8]) {
    let Some((&cut, console)) = data.split_first() else {
        return;
    };
    let run = |step: usize| {
        let mut sp = Splitter::split_keyed("t0k", "t0k");
        let (mut out, mut err) = (Vec::new(), Vec::new());
        for c in console.chunks(step.max(1)) {
            sp.feed_split(c, &mut |b| out.extend_from_slice(b), &mut |b| {
                err.extend_from_slice(b)
            });
        }
        sp.quiet(&mut |b| out.extend_from_slice(b));
        sp.finish(&mut |b| out.extend_from_slice(b));
        assert_eq!(sp.stderr_shown(), err.len() as u64);
        (out, err)
    };
    let whole = run(console.len());
    assert_eq!(run(usize::from(cut) + 1), whole);
    assert!(whole.0.len() + whole.1.len() <= console.len());
}

/// guest init's records for the report (the stand-in's calls): whatever comes
/// in, what the child writes the parent takes back, and every string in it is
/// escaped and within its cap
pub fn guest_report(data: &[u8]) {
    use crate::run::report;
    let r = report::services(data, Some(1.0), false);
    let b = serde_json::to_vec(&r).unwrap();
    assert_eq!(report::reread(&b).as_ref(), Some(&r));
    assert!(r.services.len() <= report::SERVICE_ROWS);
}

/// the inspector's manifest, its end line and its files.unread, split at
/// NULs (no NUL: no files.end, one: no files.unread). whatever comes in,
/// the child's files object fits its cap and the parent takes it back as
/// it was, through json too
pub fn inspect_manifest(data: &[u8]) {
    use crate::run::record::Files;
    use crate::run::records;
    let (manifest, end) = match data.iter().position(|&b| b == 0) {
        Some(i) => (&data[..i], Some(&data[i + 1..])),
        None => (data, None),
    };
    // a second NUL starts files.unread
    let (end, unread) = match end.and_then(|e| e.iter().position(|&b| b == 0).map(|i| (e, i))) {
        Some((e, i)) => (Some(&e[..i]), Some(&e[i + 1..])),
        None => (end, None),
    };
    let f = records::files_in(manifest, end, unread);
    let b = serde_json::to_vec(&f).unwrap();
    assert!(b.len() < records::FILES_JSON, "{}", b.len());
    let back: Files = serde_json::from_slice(&b).unwrap();
    assert_eq!(records::reread_files(back).as_ref(), Some(&f));
}

/// the exec listener's lines, procs.end and strays, split at NULs (a part
/// that isn't there is a missing file), and a fourth part read as the
/// stand-in's calls. whatever comes in, the child's processes object fits
/// its cap and the parent takes it back, through json too
pub fn guest_procs(data: &[u8]) {
    use crate::run::record::Processes;
    use crate::run::{records, report};
    let mut parts = data.splitn(4, |&b| b == 0);
    let procs = parts.next().unwrap_or_default();
    let (end, strays) = (parts.next(), parts.next());
    let services = parts
        .next()
        .map(|s| report::services(s, Some(1.0), false))
        .unwrap_or_default();
    let p = records::processes(procs, end, strays, &services, 1000);
    let b = serde_json::to_vec(&p).unwrap();
    assert!(b.len() < records::PROCS_JSON, "{}", b.len());
    assert_eq!(records::reread_processes(p.clone()).as_ref(), Some(&p));
    let back: Processes = serde_json::from_slice(&b).unwrap();
    assert!(records::reread_processes(back).is_some());
}

/// a clean tar from a far end on remote protocol 2, err.txt and all: what
/// the check passes, it writes out in a shape that passes again unchanged,
/// and stderr's log is the same both times
pub fn result_clean2(data: &[u8]) {
    use crate::result::{Layout, Logs, Meta, prescan, walk_layout};
    use std::io::Cursor;
    let once = |d: &[u8]| -> Option<(Vec<u8>, Vec<u8>, Vec<u8>)> {
        let mut src = Cursor::new(d);
        prescan(&mut src, d.len() as u64).ok()?;
        let (mut log, mut err, mut meta) = (Vec::new(), Vec::new(), Meta::default());
        let mut b = tar::Builder::new(Vec::new());
        let logs = Logs {
            log: &mut log,
            err: &mut err,
            tar_err: true,
        };
        walk_layout(src, logs, Some(&mut b), &mut meta, Layout::Clean2).ok()?;
        if meta.fatal {
            return None;
        }
        Some((b.into_inner().ok()?, log, err))
    };
    if let Some((tar, log, err)) = once(data) {
        let (tar2, log2, err2) = once(&tar).expect("a tar the check wrote passes again");
        assert_eq!((log2, err2), (log, err));
        assert_eq!(tar2, tar);
    }
}

/// a -H copy's report as the far end (or anyone editing the file) wrote it:
/// what's kept is null or an object that checks out again unchanged
pub fn report_copy(data: &[u8]) {
    use crate::runlog::{checked_files, checked_processes};
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(data) else {
        return;
    };
    for (part, check) in [
        (
            "files",
            checked_files as fn(Option<&serde_json::Value>) -> serde_json::Value,
        ),
        ("processes", checked_processes),
    ] {
        let once = check(v.get(part).or(Some(&v)));
        assert!(once.is_null() || once.is_object());
        assert_eq!(check(Some(&once)), once, "{part}");
    }
}

/// the report's text from any json: no panic, and the head line first
/// whatever the json holds. json that didn't come through the parser can
/// put anything in the rest: keeping that off a terminal is the caller's
/// filter's job (escape_controls), not lines'
pub fn report_text(data: &[u8]) {
    use crate::run::report::{Head, lines};
    let v: serde_json::Value = serde_json::from_slice(data)
        .unwrap_or_else(|_| serde_json::Value::String(String::from_utf8_lossy(data).into()));
    let h = Head {
        id: "burner-0123456789ab",
        img: "alpine",
        command: "sh",
        stdin: true,
        host: Some("mini"),
        exit: 0,
        outcome: "exited",
        rc: Some(0),
        secs: 1.0,
        net: "none",
    };
    let l = lines(&h, &v, None);
    assert!(
        l[0].starts_with("report on burner-0123456789ab on mini: alpine, "),
        "{:?}",
        l[0]
    );
}
