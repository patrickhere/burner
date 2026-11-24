//! the guest side's fuzz checks: guest protocol 2's records, the report's
//! parsers and the text they keep

use super::Check;
use crate::guesttext;
use crate::run::console::Splitter;

pub const TARGETS: &[(&str, Check)] = &[
    ("guest_text", guest_text),
    ("console_frames", console_frames),
    ("guest_report", guest_report),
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
        let mut sp = Splitter::split("t0k");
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

/// the inspector's manifest and its end line, split at the first NUL (no
/// NUL: no files.end). whatever comes in, the child's files object fits
/// its cap and the parent takes it back as it was, through json too
pub fn inspect_manifest(data: &[u8]) {
    use crate::run::record::Files;
    use crate::run::records;
    let (manifest, end) = match data.iter().position(|&b| b == 0) {
        Some(i) => (&data[..i], Some(&data[i + 1..])),
        None => (data, None),
    };
    let f = records::files(manifest, end);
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
