//! who holds which VM slot. one json file per VM under the state dir, all
//! changes under one flock so admission, updates and cleanup never interleave.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::sys;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Ident {
    pub pid: u32,
    pub start: u64,
    pub boot: String,
}

impl Ident {
    pub fn me() -> Ident {
        let pid = std::process::id();
        Ident {
            pid,
            start: sys::proc_start(pid).unwrap_or(0),
            boot: sys::boot_id(),
        }
    }

    pub fn alive(&self) -> bool {
        self.boot == sys::boot_id() && sys::proc_start(self.pid) == Some(self.start)
    }

    /// confirmed not running: another boot, or the pid gone, or taken by a
    /// later process. false when that could not be established (the process
    /// couldn't be looked at), where `!alive()` would say it was gone. for
    /// whoever deletes things on the word of a dead owner
    pub fn gone(&self) -> bool {
        is_gone(self, &sys::boot_id(), sys::proc_start_checked(self.pid))
    }
}

/// Ident::gone, with what the system said passed in
fn is_gone(who: &Ident, boot: &str, start: std::io::Result<Option<u64>>) -> bool {
    if boot.is_empty() {
        return false;
    }
    if who.boot != boot {
        return true;
    }
    match start {
        Ok(Some(s)) => s != who.start,
        Ok(None) => true,
        Err(_) => false,
    }
}

/// where a VM is in its life. stored as the same strings older versions wrote
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Status {
    #[default]
    Preparing,
    Running,
    /// the run's inspector VM is up (--report)
    Inspecting,
    CleanupFailed,
}

impl Status {
    pub fn name(self) -> &'static str {
        match self {
            Status::Preparing => "preparing",
            Status::Running => "running",
            Status::Inspecting => "inspecting",
            Status::CleanupFailed => "cleanup-failed",
        }
    }
}

/// bumped when an entry's meaning changes. every field has a default, so an
/// entry written by an older or newer burner still reads during an upgrade
pub const VERSION: u32 = 1;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Vm {
    pub version: u32,
    pub id: String,
    pub tag: String,
    pub img: String,
    pub vcpus: u32,
    pub mem_mib: u32,
    pub disk_gib: u32,
    pub net: String,
    pub ttl_secs: u32,
    pub wrapper: Option<Ident>,
    /// the uid that asked for it (the sudo caller), for burner kill
    pub owner: Option<u32>,
    pub status: Status,
    pub cancel: bool,
    pub started: u64,
    pub deadline_boot: Option<f64>,
    pub net_slot: Option<u32>,
    /// the uid and gid its firecracker runs as. taken as long as the entry is,
    /// and cleanup only drops the entry once the VM's processes, jail and tap are gone
    pub uid: Option<u32>,
    /// run --expose while its forward is open, for burner ls
    pub expose: Option<Expose>,
}

/// a forward from the host's loopback into the VM
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct Expose {
    /// the port on 127.0.0.1
    pub local: u16,
    /// the port in the VM
    pub vm: u16,
}

pub struct Ledger {
    dir: PathBuf,
    _lock: sys::Lock,
}

impl Ledger {
    pub fn open(state: &Path) -> Result<Ledger> {
        let dir = state.join("vms");
        sys::private_dir(state)?;
        sys::private_dir(&dir)?;
        let lock = sys::Lock::exclusive(&state.join("ledger.lock"))?;
        Ok(Ledger { dir, _lock: lock })
    }

    fn path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }

    pub fn all(&self) -> Vec<Vm> {
        let Ok(entries) = fs::read_dir(&self.dir) else {
            return Vec::new();
        };
        entries
            .filter_map(|e| e.ok())
            .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
            .filter_map(|e| serde_json::from_slice(&fs::read(e.path()).ok()?).ok())
            .collect()
    }

    pub fn get(&self, id: &str) -> Option<Vm> {
        serde_json::from_slice(&fs::read(self.path(id)).ok()?).ok()
    }

    /// entry files that don't parse. admission refuses to guess what they held
    pub fn unreadable(&self) -> Vec<String> {
        let Ok(entries) = fs::read_dir(&self.dir) else {
            return Vec::new();
        };
        entries
            .filter_map(|e| e.ok())
            .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
            .filter(|e| {
                fs::read(e.path())
                    .ok()
                    .and_then(|b| serde_json::from_slice::<Vm>(&b).ok())
                    .is_none()
            })
            .map(|e| e.path().display().to_string())
            .collect()
    }

    /// false when the id is already taken. the entry shows up whole or not at all
    pub fn create(&self, vm: &Vm) -> Result<bool> {
        // a unique staging name, opened exclusively: a crash between link and
        // unlink can never leave a name a later create would truncate
        let tmp = self
            .dir
            .join(format!("{}.{}.new", vm.id, sys::random_hex(6)?));
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        f.write_all(&serde_json::to_vec(vm)?)?;
        f.sync_all()?;
        let res = fs::hard_link(&tmp, self.path(&vm.id));
        let _ = fs::remove_file(&tmp);
        match res {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    /// changes an existing entry; a deleted one stays deleted
    pub fn update(&self, id: &str, f: impl FnOnce(&mut Vm)) -> Result<Option<Vm>> {
        let Some(mut vm) = self.get(id) else {
            return Ok(None);
        };
        f(&mut vm);
        let tmp = self.dir.join(format!("{id}.json.tmp"));
        fs::write(&tmp, serde_json::to_vec(&vm)?)?;
        fs::rename(tmp, self.path(id))?;
        Ok(Some(vm))
    }

    pub fn delete(&self, id: &str) {
        let _ = fs::remove_file(self.path(id));
    }
}

/// one VM's entry without taking the lock. writes are tmp + rename, so a
/// reader sees the old or the new file, never half of one
pub fn peek(state: &Path, id: &str) -> Option<Vm> {
    peek_strict(state, id).ok().flatten()
}

/// like peek, but an entry that exists and can't be read is an error, not "gone"
pub fn peek_strict(state: &Path, id: &str) -> io::Result<Option<Vm>> {
    match fs::read(state.join("vms").join(format!("{id}.json"))) {
        Ok(b) => serde_json::from_slice(&b)
            .map(Some)
            .map_err(io::Error::other),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

pub fn valid_id(id: &str) -> bool {
    id.len() == 19
        && id.starts_with("burner-")
        && id[7..]
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

#[cfg(test)]
mod tests {
    #[test]
    fn an_owner_is_gone_only_when_that_is_known() {
        let who = Ident {
            pid: 7,
            start: 100,
            boot: "b".into(),
        };
        let err = || Err(std::io::Error::from_raw_os_error(libc::EMFILE));
        assert!(!is_gone(&who, "b", Ok(Some(100))));
        assert!(is_gone(&who, "b", Ok(Some(101))), "the pid was reused");
        assert!(is_gone(&who, "b", Ok(None)));
        assert!(is_gone(&who, "c", Ok(Some(100))), "another boot");
        assert!(!is_gone(&who, "b", err()), "could not look: not known gone");
        assert!(!is_gone(&who, "", Ok(None)), "no boot id to compare");
        // the same process, for real
        assert!(!Ident::me().gone());
    }

    use super::*;

    #[test]
    fn old_entries_still_read() {
        // as written before the version and owner fields existed
        let old = r#"{"id":"burner-0123456789ab","tag":"-","img":"alpine","vcpus":1,"mem_mib":512,
            "disk_gib":2,"net":"web","ttl_secs":60,"wrapper":null,"status":"cleanup-failed",
            "cancel":false,"started":1,"deadline_boot":null,"net_slot":3}"#;
        let v: Vm = serde_json::from_str(old).unwrap();
        assert_eq!(v.status, Status::CleanupFailed);
        assert_eq!(
            (v.version, v.owner, v.net_slot, v.uid),
            (0, None, Some(3), None)
        );
        // and a newer one with fields this version doesn't know
        let newer = r#"{"version":9,"id":"burner-0123456789ab","status":"running","later":true}"#;
        assert_eq!(
            serde_json::from_str::<Vm>(newer).unwrap().status,
            Status::Running
        );
    }

    #[test]
    fn ids() {
        assert!(valid_id("burner-0123456789ab"));
        assert!(!valid_id("burner-0123456789AB"));
        assert!(!valid_id("burner-../../etc/x"));
        assert!(!valid_id("sbx-0123456789ab"));
    }

    #[test]
    fn dead_ident() {
        let me = Ident::me();
        assert!(me.alive());
        assert!(
            !Ident {
                boot: "other-boot".into(),
                ..me.clone()
            }
            .alive()
        );
        assert!(
            !Ident {
                start: me.start + 1,
                ..me
            }
            .alive()
        );
    }
}
