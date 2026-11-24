//! `as-user NAME [--home] -- CMD...`: the job or the login shell as the
//! image's burner user. the account comes from the image's own /etc/passwd
//! and /etc/group, read here, so nothing depends on the libc's name service
//! in a static binary. it fails closed: CMD never runs unless every id is
//! the account's and getting root back is refused

use std::ffi::OsString;
use std::io::Read;
use std::os::unix::process::CommandExt;
use std::process::{Command, ExitCode};

/// an account as /etc/passwd has it
#[derive(Debug, PartialEq)]
pub struct Account {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
}

/// the most supplementary groups it takes, past which the rest are left out
const GROUPS_MAX: usize = 64;
/// /etc/passwd and /etc/group are read up to this much
const FILE_CAP: u64 = 1 << 20;

/// NAME's line in a passwd file: name:pw:uid:gid:gecos:home:shell
pub fn find(passwd: &str, name: &str) -> Option<Account> {
    passwd.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        if f.len() < 7 || f[0] != name || name.is_empty() {
            return None;
        }
        Some(Account {
            name: name.to_string(),
            uid: f[2].parse().ok()?,
            gid: f[3].parse().ok()?,
            home: f[5].to_string(),
        })
    })
}

/// the account's groups: its own first, then every group that lists it
pub fn groups(group: &str, name: &str, gid: u32) -> Vec<u32> {
    let mut v = vec![gid];
    for l in group.lines() {
        let f: Vec<&str> = l.split(':').collect();
        if f.len() < 4 {
            continue;
        }
        let Ok(g) = f[2].parse::<u32>() else {
            continue;
        };
        if f[3].split(',').any(|m| m == name) && !v.contains(&g) && v.len() < GROUPS_MAX {
            v.push(g);
        }
    }
    v
}

/// NAME, whether to start in its home, and the command
pub fn parse(args: &[OsString]) -> Option<(String, bool, Vec<OsString>)> {
    let name = args.first()?.to_str()?.to_string();
    let mut home = false;
    let mut i = 1;
    if args.get(i).and_then(|a| a.to_str()) == Some("--home") {
        home = true;
        i += 1;
    }
    if args.get(i).and_then(|a| a.to_str()) != Some("--") {
        return None;
    }
    let cmd = args[i + 1..].to_vec();
    (!cmd.is_empty()).then_some((name, home, cmd))
}

fn read_capped(path: &str) -> std::io::Result<String> {
    let mut s = String::new();
    std::fs::File::open(path)?
        .take(FILE_CAP)
        .read_to_string(&mut s)?;
    Ok(s)
}

fn fail(msg: &str) -> ExitCode {
    eprintln!("burner-guest: {msg}");
    ExitCode::from(126)
}

/// setgroups, setgid and setuid, then checks that every id is the account's
/// and that root can't be had back
fn drop_to(a: &Account, gids: &[u32]) -> Result<(), String> {
    let list: Vec<libc::gid_t> = gids.iter().map(|g| *g as libc::gid_t).collect();
    // SAFETY: plain syscalls on ids and a slice that outlives the call
    unsafe {
        if libc::setgroups(list.len() as _, list.as_ptr()) != 0 {
            return Err("setgroups failed".into());
        }
        if libc::setgid(a.gid as libc::gid_t) != 0 {
            return Err("setgid failed".into());
        }
        if libc::setuid(a.uid as libc::uid_t) != 0 {
            return Err("setuid failed".into());
        }
        let ids = (
            libc::getuid(),
            libc::geteuid(),
            libc::getgid(),
            libc::getegid(),
        );
        if ids != (a.uid, a.uid, a.gid, a.gid) {
            return Err("the ids didn't all change".into());
        }
        if a.uid != 0 && libc::setuid(0) == 0 {
            return Err("root could be had back".into());
        }
    }
    Ok(())
}

pub fn main(args: &[OsString]) -> ExitCode {
    let Some((name, home, cmd)) = parse(args) else {
        return super::usage();
    };
    let (passwd, group) = match (read_capped("/etc/passwd"), read_capped("/etc/group")) {
        (Ok(p), Ok(g)) => (p, g),
        _ => return fail("can't read /etc/passwd or /etc/group"),
    };
    let Some(a) = find(&passwd, &name) else {
        return fail(&format!("no {name} user in this image"));
    };
    let gids = groups(&group, &name, a.gid);
    if let Err(e) = drop_to(&a, &gids) {
        return fail(&e);
    }
    let mut c = Command::new(&cmd[0]);
    c.args(&cmd[1..])
        .env("HOME", &a.home)
        .env("USER", &a.name)
        .env("LOGNAME", &a.name);
    if home {
        c.current_dir(&a.home);
    }
    let e = c.exec();
    eprintln!("burner-guest: {}: {e}", cmd[0].to_string_lossy());
    ExitCode::from(if e.kind() == std::io::ErrorKind::NotFound {
        127
    } else {
        126
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWD: &str = "root:x:0:0:root:/root:/bin/sh\n\
        nobody:x:65534:65534:nobody:/:/sbin/nologin\n\
        burner:x:1000:1000::/home/burner:/bin/bash\n\
        bad:x:notanumber:1::/:/bin/sh\n";
    const GROUP: &str = "root:x:0:\nwheel:x:10:root,burner\nburner:x:1000:\n\
        audio:x:29:burnerx,burner\nodd:x:zz:burner\nshort:x:5\n";

    #[test]
    fn accounts() {
        assert_eq!(
            find(PASSWD, "burner"),
            Some(Account {
                name: "burner".into(),
                uid: 1000,
                gid: 1000,
                home: "/home/burner".into()
            })
        );
        assert_eq!(find(PASSWD, "bur"), None);
        assert_eq!(find(PASSWD, "bad"), None);
        assert_eq!(find(PASSWD, ""), None);
        assert_eq!(find("burner:x:1000\n", "burner"), None);
    }

    #[test]
    fn group_list() {
        assert_eq!(groups(GROUP, "burner", 1000), [1000, 10, 29]);
        assert_eq!(groups(GROUP, "nobody", 65534), [65534]);
        let many: String = (0..100)
            .map(|i| format!("g{i}:x:{}:burner\n", 2000 + i))
            .collect();
        assert_eq!(groups(&many, "burner", 1000).len(), GROUPS_MAX);
    }

    #[test]
    fn arguments() {
        let a = |v: &[&str]| -> Vec<OsString> { v.iter().map(OsString::from).collect() };
        assert_eq!(
            parse(&a(&["burner", "--", "id", "-u"])),
            Some(("burner".into(), false, a(&["id", "-u"])))
        );
        assert_eq!(
            parse(&a(&["burner", "--home", "--", "sh", "-l"])),
            Some(("burner".into(), true, a(&["sh", "-l"])))
        );
        assert_eq!(parse(&a(&["burner", "--"])), None);
        assert_eq!(parse(&a(&["burner", "id"])), None);
        assert_eq!(parse(&a(&[])), None);
    }
}
