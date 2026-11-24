//! the guest side's fuzz checks: guest protocol 2's records, the report's
//! parsers and the text they keep

use super::Check;
use crate::guesttext;
use crate::run::console::Splitter;

pub const TARGETS: &[(&str, Check)] = &[
    ("guest_text", guest_text),
    ("console_frames", console_frames),
    ("guest_report", guest_report),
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
