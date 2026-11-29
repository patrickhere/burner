//! `running [PID]`: for --report, run by pid 1 of the job's namespace once
//! the job has exited: what the job left running there, as `R PID EXE ARG...` lines
//! on stdout (hex, `-` for an exe that can't be read, `=` for an empty arg),
//! the same lines guest init's shell writes without the helper. one exec
//! that reads /proc itself, where the shell's way forks a few short tools per
//! process, each an exec the listener may not get to before it's gone. pid 1
//! and this process aren't listed. past 100 processes or 60,000 bytes a
//! `MORE` line says the list was cut. with PID, that process's line only,
//! for what guest init's strays stops

// what it writes is plain code tested everywhere, /proc is read on linux
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use crate::procs::{hex, split_cmdline};
use std::process::ExitCode;

const ROWS: usize = 100;
const BYTES: usize = 60_000;
const ARGS: usize = 64;

/// one R line: what /proc had for PID, exe and the first 1K of its cmdline
pub fn r_line(pid: u32, exe: Option<&[u8]>, cmdline: &[u8]) -> String {
    let mut l = format!(
        "R {pid} {}",
        exe.filter(|e| !e.is_empty())
            .map_or_else(|| "-".to_string(), hex)
    );
    let cmdline = &cmdline[..cmdline.len().min(1024)];
    for a in split_cmdline(cmdline).into_iter().take(ARGS) {
        l.push(' ');
        if a.is_empty() {
            l.push('=');
        } else {
            l.push_str(&hex(a));
        }
    }
    l
}

/// the lines for these processes, cut the way the shell's list is
pub fn lines(procs: impl IntoIterator<Item = String>) -> Vec<String> {
    let (mut out, mut bytes) = (Vec::new(), 0usize);
    for l in procs {
        if out.len() >= ROWS || bytes >= BYTES {
            out.push("MORE".to_string());
            break;
        }
        bytes += l.len() + 1;
        out.push(l);
    }
    out
}

fn usage() -> ExitCode {
    eprintln!("usage: burner-guest running [PID]");
    ExitCode::from(2)
}

#[cfg(not(target_os = "linux"))]
pub fn main(_args: &[std::ffi::OsString]) -> ExitCode {
    eprintln!("burner-guest: linux only");
    ExitCode::from(2)
}

#[cfg(target_os = "linux")]
pub fn main(args: &[std::ffi::OsString]) -> ExitCode {
    use std::io::{Read, Write};
    use std::os::unix::ffi::OsStrExt;
    let one: Option<u32> = match args {
        [] => None,
        [p] => match p.to_str().and_then(|p| p.parse().ok()) {
            Some(p) => Some(p),
            None => return usage(),
        },
        _ => return usage(),
    };
    let me = std::process::id();
    // the pids first, before anything is read, as the shell's list does
    let mut pids: Vec<u32> = match one {
        Some(p) => vec![p],
        None => std::fs::read_dir("/proc")
            .map(|d| {
                d.flatten()
                    .filter_map(|e| e.file_name().to_str()?.parse().ok())
                    .filter(|p| *p != 1 && *p != me)
                    .collect()
            })
            .unwrap_or_default(),
    };
    pids.sort_unstable();
    let procs = pids.into_iter().filter_map(|pid| {
        // gone since: not left running. one asked for by pid gets its
        // line anyway, as the shell's does
        if one.is_none() {
            std::fs::metadata(format!("/proc/{pid}")).ok()?;
        }
        let exe = std::fs::read_link(format!("/proc/{pid}/exe")).ok();
        let mut cmdline = Vec::new();
        if let Ok(f) = std::fs::File::open(format!("/proc/{pid}/cmdline")) {
            let _ = f.take(1024).read_to_end(&mut cmdline);
        }
        Some(r_line(
            pid,
            exe.as_deref().map(|e| e.as_os_str().as_bytes()),
            &cmdline,
        ))
    });
    let mut out = std::io::stdout().lock();
    for l in lines(procs) {
        if writeln!(out, "{l}").is_err() {
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn as_the_shell_writes_them() {
        assert_eq!(
            r_line(7, Some(b"/bin/sleep"), b"sleep\x00300\x00"),
            format!(
                "R 7 {} {} {}",
                hex(b"/bin/sleep"),
                hex(b"sleep"),
                hex(b"300")
            )
        );
        assert_eq!(r_line(8, None, b""), "R 8 -");
        assert_eq!(
            r_line(9, Some(b""), b"a\x00\x00b\x00"),
            format!("R 9 - {} = {}", hex(b"a"), hex(b"b"))
        );
        let many: Vec<u8> = (0..100).flat_map(|_| b"x\x00".to_vec()).collect();
        assert_eq!(r_line(1, None, &many).split(' ').count(), 3 + ARGS);
        let long = vec![b'y'; 4000];
        assert_eq!(
            r_line(1, None, &long),
            format!("R 1 - {}", hex(&long[..1024]))
        );
    }

    #[test]
    fn cut_like_the_shells() {
        let l = lines((0..150).map(|i| format!("R {i} -")));
        assert_eq!(l.len(), ROWS + 1);
        assert_eq!(l.last().unwrap(), "MORE");
        let big = "R 1 ".to_string() + &"a".repeat(30_000);
        let l = lines(vec![big.clone(), big.clone(), big]);
        assert_eq!(l.len(), 3);
        assert_eq!(l[2], "MORE");
        assert_eq!(lines(vec!["R 1 -".to_string()]), ["R 1 -"]);
    }
}
