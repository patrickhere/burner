//! burner-guest: the helper burner's images carry at /usr/libexec/burner/guest.
//! it runs inside the VM, so nothing it prints is trusted on the host: what
//! it writes goes through the same hostile parse as the rest of the result.
//!
//! - `as-user NAME [--home] -- CMD...`: run CMD as NAME from the image's
//!   /etc/passwd and /etc/group, with HOME, USER and LOGNAME set
//! - `default-signals -- CMD...`: CMD with every signal at its default,
//!   how guest init starts the job
//! - `head N FILE [--frames TOKEN] [--rest DIR SIZE KEEP TOTAL] [--error
//!   FILE MSG] [--state FILE]`: the first N bytes of the job's stdout (or
//!   as frames its stderr) onto the console a line at a time, and FILE, and
//!   the rest in rolling chunks, a failure and the live view's state said
//!   as they happen
//! - `procs [--job-ns] [--mark SOCK [--end SOCK]] OUT`: the exec listener
//!   for --report
//! - `procs-mark SOCK [DIR]`: guest init's mark that its own setup is done,
//!   for a listener started with --mark, unmounting DIR on the way
//! - `procs-end SOCK`: guest init's mark that the job is done, for a
//!   listener started with --end, asked for with SIGUSR1
//! - `reboot-guard FILE -- CMD...`: CMD with reboot(2) in its pid namespace
//!   held until that namespace is killed
//! - `halt-watch -- CMD...`: CMD as pid 1 with reboot(2)'s halt turned
//!   into a power off
//! - `running [PID]`: what the job left running in its namespace, or one
//!   process, as R lines for --report
//! - `inspect ...`: the inspector VM's walk of the job's scratch disk
//! - `check`: its version, for image-setup's check that it runs in the image

use std::ffi::OsString;
use std::process::ExitCode;

mod frame;
mod guard;
mod inspect;
mod procs;
mod running;
mod signals;
mod user;

fn usage() -> ExitCode {
    eprintln!(
        "usage: burner-guest as-user NAME [--home] -- CMD...
       burner-guest default-signals -- CMD...
       burner-guest head N FILE [--frames TOKEN] [--rest DIR SIZE KEEP TOTAL] [--error FILE MSG] [--state FILE]
       burner-guest procs [--job-ns] [--mark SOCK [--end SOCK]] OUT
       burner-guest procs-mark SOCK [DIR]
       burner-guest procs-end SOCK
       burner-guest reboot-guard FILE -- CMD...
       burner-guest halt-watch -- CMD...
       burner-guest running [PID]
       burner-guest inspect --upper U --lower L --out F [--skip PATH]... [--resolv HEX] [--ca HEX]
       burner-guest check"
    );
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let Some(sub) = args.first().and_then(|a| a.to_str()) else {
        return usage();
    };
    match sub {
        "as-user" => user::main(&args[1..]),
        "default-signals" => signals::main(&args[1..]),
        "head" => frame::head_main(&args[1..]),
        "procs" => procs::main(&args[1..]),
        "procs-mark" => procs::mark_main(&args[1..]),
        "procs-end" => procs::end_main(&args[1..]),
        "reboot-guard" => guard::main(&args[1..]),
        "halt-watch" => guard::halt_main(&args[1..]),
        "running" => running::main(&args[1..]),
        "inspect" => inspect::main(&args[1..]),
        // image-setup's check that it runs in the image at all
        "check" => {
            println!("burner-guest {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        _ => usage(),
    }
}
