//! what each fuzz target checks, beyond not panicking. the targets in
//! fuzz/fuzz_targets are one line each and call these, and the test below
//! runs every saved input through them, so plain `cargo test` on stable
//! replays fuzz/seeds and fuzz/regressions. none of this is in a release
//! build

use crate::guesttext;
use crate::result::accept_meta;

/// a target's check: the bytes libFuzzer made, or a saved input
pub type Check = fn(&[u8]);

/// the fuzz targets, each with the function it runs. a target in
/// fuzz/fuzz_targets that isn't here fails the replay test
pub const TARGETS: &[(&str, Check)] = &[("guest_text", guest_text), ("meta_json", meta_json)];

/// guest bytes as burner shows them: whatever comes in, what goes out passes
/// is_escaped, and is_escaped takes any string without panicking
pub fn guest_text(data: &[u8]) {
    let e = guesttext::escape(data);
    assert!(guesttext::is_escaped(&e), "{e:?}");
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = guesttext::is_escaped(s);
    }
}

/// the parser child's answer on stdout, as the parent reads it: at most 64K
/// of utf-8, anything else is already an error there
pub fn meta_json(data: &[u8]) {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    if s.len() > 64 << 10 {
        return;
    }
    let Ok(m) = accept_meta(s) else {
        return;
    };
    if let Some(rc) = m.rc {
        assert!((0..=255).contains(&rc), "rc {rc}");
        assert!(!m.fatal, "fatal with an rc");
    } else {
        assert!(m.fatal, "no rc and not fatal");
    }
    if let Some(p) = &m.problem {
        assert!(p.chars().count() <= 300 && !p.chars().any(char::is_control));
    }
    for w in [&m.fail, &m.ended].into_iter().flatten() {
        assert!(w.len() <= 16 && w.bytes().all(|b| b.is_ascii_lowercase()));
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};

    use super::TARGETS;

    fn fuzz_dir() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../fuzz")
    }

    /// the files in fuzz/<kind>/<target>, a dir that isn't there is empty
    fn inputs(kind: &str, target: &str) -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = fs::read_dir(fuzz_dir().join(kind).join(target))
            .into_iter()
            .flatten()
            .filter_map(|e| Some(e.ok()?.path()))
            .filter(|p| p.is_file())
            .collect();
        v.sort();
        v
    }

    /// the crates.io package has no fuzz dir, the repo always has one
    fn in_repo() -> bool {
        fuzz_dir().join("Cargo.toml").is_file()
    }

    #[test]
    fn every_target_is_replayed() {
        if !in_repo() {
            return;
        }
        let mut names: Vec<String> = fs::read_dir(fuzz_dir().join("fuzz_targets"))
            .unwrap()
            .filter_map(|e| {
                let p = e.ok()?.path();
                (p.extension()? == "rs").then(|| p.file_stem()?.to_str().map(String::from))?
            })
            .collect();
        names.sort();
        let mut known: Vec<String> = TARGETS.iter().map(|(n, _)| n.to_string()).collect();
        known.sort();
        assert_eq!(names, known, "fuzz_targets and fuzzcheck::TARGETS differ");
        for kind in ["seeds", "regressions"] {
            for e in fs::read_dir(fuzz_dir().join(kind)).into_iter().flatten() {
                let n = e.unwrap().file_name().into_string().unwrap();
                assert!(known.contains(&n), "fuzz/{kind}/{n} has no target");
            }
        }
    }

    #[test]
    fn saved_inputs_replay() {
        if !in_repo() {
            return;
        }
        for (name, check) in TARGETS {
            let seeds = inputs("seeds", name);
            assert!(!seeds.is_empty(), "fuzz/seeds/{name} is empty");
            for p in seeds.iter().chain(&inputs("regressions", name)) {
                let data = fs::read(p).unwrap();
                if std::panic::catch_unwind(|| check(&data)).is_err() {
                    panic!("{name}: {} fails", p.display());
                }
            }
        }
    }
}
