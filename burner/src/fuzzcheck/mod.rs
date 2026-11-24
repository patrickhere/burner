//! what each fuzz target checks, beyond not panicking. the targets in
//! fuzz/fuzz_targets are one line each and call these, and the test below
//! runs every saved input through them, so plain `cargo test` on stable
//! replays fuzz/seeds and fuzz/regressions. none of this is in a release
//! build. host.rs has the checks for what the host side parses (result
//! tars, the console, the network log, -H), guest.rs the ones for the guest
//! protocol and the report

pub mod guest;
pub mod host;

/// a target's check: the bytes libFuzzer made, or a saved input
pub type Check = fn(&[u8]);

/// every target, each with the function it runs. a target in
/// fuzz/fuzz_targets that isn't here fails the replay test
pub fn targets() -> impl Iterator<Item = (&'static str, Check)> {
    host::TARGETS.iter().chain(guest::TARGETS).copied()
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};

    use super::{host, targets};

    fn fuzz_dir() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../fuzz")
    }

    /// what's in a dir, sorted. one that isn't there is empty, one that
    /// won't read fails the test: a crash input must never go unreplayed
    fn entries(dir: &Path) -> Vec<PathBuf> {
        let rd = match fs::read_dir(dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
            Err(e) => panic!("{}: {e}", dir.display()),
        };
        let mut v: Vec<PathBuf> = rd
            .map(|e| {
                e.unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
                    .path()
            })
            .collect();
        v.sort();
        v
    }

    /// the saved inputs in fuzz/<kind>/<target>
    fn inputs(kind: &str, target: &str) -> Vec<PathBuf> {
        let v = entries(&fuzz_dir().join(kind).join(target));
        for p in &v {
            assert!(p.is_file(), "{} isn't a file", p.display());
        }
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
        let mut known: Vec<String> = targets().map(|(n, _)| n.to_string()).collect();
        known.sort();
        // each target's file, its [[bin]] in fuzz/Cargo.toml, and the check it calls
        let mut files: Vec<String> = Vec::new();
        for p in entries(&fuzz_dir().join("fuzz_targets")) {
            let name = p.file_stem().unwrap().to_str().unwrap().to_string();
            let side = if host::TARGETS.iter().any(|(n, _)| *n == name) {
                "host"
            } else {
                "guest"
            };
            // the whole target is the one call, so what libFuzzer runs is
            // what this test replays
            assert_eq!(
                fs::read_to_string(&p).unwrap(),
                format!(
                    "#![no_main]\nlibfuzzer_sys::fuzz_target!(|d: &[u8]| burnervm::fuzzcheck::{side}::{name}(d));\n"
                ),
                "{}",
                p.display()
            );
            files.push(name);
        }
        files.sort();
        assert_eq!(files, known, "fuzz_targets and the TARGETS lists differ");
        let manifest: toml::Table =
            toml::from_str(&fs::read_to_string(fuzz_dir().join("Cargo.toml")).unwrap()).unwrap();
        let mut bins: Vec<String> = manifest["bin"]
            .as_array()
            .unwrap()
            .iter()
            .map(|b| {
                let name = b["name"].as_str().unwrap();
                assert_eq!(
                    b["path"].as_str(),
                    Some(format!("fuzz_targets/{name}.rs").as_str())
                );
                name.to_string()
            })
            .collect();
        bins.sort();
        assert_eq!(
            bins, known,
            "fuzz/Cargo.toml's [[bin]]s and the TARGETS lists differ"
        );
        for kind in ["seeds", "regressions"] {
            for p in entries(&fuzz_dir().join(kind)) {
                let n = p.file_name().unwrap().to_str().unwrap().to_string();
                assert!(known.contains(&n), "fuzz/{kind}/{n} has no target");
            }
        }
    }

    #[test]
    fn saved_inputs_replay() {
        if !in_repo() {
            return;
        }
        for (name, check) in targets() {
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
