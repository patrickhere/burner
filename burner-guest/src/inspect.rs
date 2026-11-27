//! `inspect --upper U --lower L --out F [--skip PATH]... [--resolv HEX] [--ca HEX]`:
//! the inspector VM's walk of the job's overlay upper dir. it runs after the
//! job VM stopped, with the job's scratch disk mounted read-only at U and
//! the pristine image as L, and lists what the job created, changed and
//! deleted. one tab-separated `E` line per entry goes to F, and the counts
//! to F.end. paths and link targets are hex, so no file name can break a
//! line, and the host parses all of it as hostile anyway
//!
//! nothing here follows a symlink: every look is an lstat, dirs are only
//! read once an lstat said they're dirs on a read-only mount, and the lower
//! side is only looked into below dirs that are real dirs there too. the one
//! place a link is followed is the sha256 farm, whose links we make
//! ourselves and point at files an lstat said are regular

// the formatting and argument parsing are plain code tested everywhere,
// the walk is linux only
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use crate::procs::{hex, secs};
use std::ffi::OsString;
use std::os::unix::ffi::OsStrExt;
use std::process::ExitCode;
use std::time::Duration;

/// the caps, in one place so the tests can make them small
#[derive(Clone, Debug)]
pub struct Limits {
    /// E lines written at most; past it the walk only counts
    pub entries: u64,
    /// a longer line (a very long path) isn't written, only counted
    pub line_max: usize,
    /// bigger files aren't hashed
    pub hash_file_max: u64,
    /// hashing stops after this many bytes in all
    pub hash_total: u64,
    /// or after this long spent in sha256sum
    pub hash_time: Duration,
    /// the walk stops after this long, hashing included
    pub walk_time: Duration,
    /// files per sha256sum run
    pub batch: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            entries: 50_000,
            line_max: 20 << 10,
            hash_file_max: 64 << 20,
            hash_total: 2 << 30,
            hash_time: Duration::from_secs(60),
            walk_time: Duration::from_secs(80),
            batch: 64,
        }
    }
}

/// what guest init itself makes in the job's root, never the job's doing
const SKIP: [&[u8]; 5] = [
    b"/rom",
    b"/job",
    b"/result",
    b"/run/burner",
    b"/run/systemd",
];

#[derive(Debug, PartialEq)]
pub struct Args {
    pub upper: OsString,
    pub lower: OsString,
    pub out: OsString,
    pub skip: Vec<Vec<u8>>,
    pub resolv: Option<Vec<u8>>,
    /// the run's CA as init installed it (--net fake)
    pub ca: Option<Vec<u8>>,
}

/// where init puts the run's CA: its own copy, and the system bundle it
/// appends it to
pub const CA_COPY: &[u8] = b"/usr/local/share/ca-certificates/burner-run.crt";
pub const CA_BUNDLE: &[u8] = b"/etc/ssl/certs/ca-certificates.crt";
/// a bundle bigger than this is the job's, whatever it holds
const CA_BUNDLE_MAX: u64 = 8 << 20;

/// hex as --resolv takes it, either case
pub fn unhex(s: &[u8]) -> Option<Vec<u8>> {
    fn nib(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    }
    if !s.len().is_multiple_of(2) {
        return None;
    }
    s.chunks(2)
        .map(|p| Some((nib(p[0])? << 4) | nib(p[1])?))
        .collect()
}

/// a guest path as --skip gives it: absolute, a trailing / dropped
fn skip_path(p: &[u8]) -> Option<Vec<u8>> {
    if !p.starts_with(b"/") {
        return None;
    }
    let mut v = p.to_vec();
    while v.len() > 1 && v.ends_with(b"/") {
        v.pop();
    }
    Some(v)
}

/// the flags, each value the next argument. anything unknown, missing or
/// given twice (but --skip) is a usage error
pub fn parse_args(args: &[OsString]) -> Option<Args> {
    let (mut upper, mut lower, mut out, mut resolv, mut ca) = (None, None, None, None, None);
    let mut skip = Vec::new();
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let v = it.next()?;
        let once = |slot: &mut Option<OsString>| slot.replace(v.clone()).is_none();
        let ok = match flag.to_str()? {
            "--upper" => once(&mut upper),
            "--lower" => once(&mut lower),
            "--out" => once(&mut out),
            "--skip" => {
                skip.push(skip_path(v.as_bytes())?);
                true
            }
            "--resolv" => resolv.replace(unhex(v.as_bytes())?).is_none(),
            "--ca" => ca.replace(unhex(v.as_bytes())?).is_none(),
            _ => false,
        };
        if !ok {
            return None;
        }
    }
    Some(Args {
        upper: upper?,
        lower: lower?,
        out: out?,
        skip,
        resolv,
        ca,
    })
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Kind {
    File,
    Dir,
    Link,
    Fifo,
    Socket,
    Device,
    Other,
}

impl Kind {
    pub fn word(self) -> &'static str {
        match self {
            Kind::File => "file",
            Kind::Dir => "dir",
            Kind::Link => "link",
            Kind::Fifo => "fifo",
            Kind::Socket => "socket",
            Kind::Device => "device",
            Kind::Other => "other",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Change {
    Created,
    Changed,
    Deleted,
    Replaced,
}

impl Change {
    pub fn word(self) -> &'static str {
        match self {
            Change::Created => "created",
            Change::Changed => "changed",
            Change::Deleted => "deleted",
            Change::Replaced => "replaced",
        }
    }
}

/// what an entry is compared on, from one side's lstat
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Meta {
    pub kind: Kind,
    /// permission bits with setuid, setgid and sticky
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub mtime: i64,
}

/// one E line before its hash is known
#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    pub change: Change,
    /// U's side, or for `deleted` what L had
    pub now: Meta,
    /// the guest path, raw bytes
    pub path: Vec<u8>,
    pub target: Option<Vec<u8>>,
    /// L's side, None when L has nothing there
    pub was: Option<Meta>,
    pub what: Vec<&'static str>,
}

/// 4 octal digits, setuid, setgid and sticky included
pub fn mode_str(m: u32) -> String {
    format!("{:04o}", m & 0o7777)
}

/// mode and owner, the part of a change every kind has
pub fn meta_diff(now: &Meta, was: &Meta) -> Vec<&'static str> {
    let mut v = Vec::new();
    if now.mode != was.mode {
        v.push("mode");
    }
    if now.uid != was.uid || now.gid != was.gid {
        v.push("owner");
    }
    v
}

/// `E CHANGE KIND MODE UID GID SIZE MTIME SHA256 PATH TARGET WASKIND
/// WASMODE WASUID WASGID WASSIZE WHAT`, tab-separated, `-` for nothing
pub fn e_line(e: &Entry, sha: Option<&str>) -> String {
    let n = &e.now;
    let was = match &e.was {
        Some(w) => format!(
            "{}\t{}\t{}\t{}\t{}",
            w.kind.word(),
            mode_str(w.mode),
            w.uid,
            w.gid,
            w.size
        ),
        None => "-\t-\t-\t-\t-".to_string(),
    };
    let what = if e.what.is_empty() {
        "-".to_string()
    } else {
        e.what.join(",")
    };
    format!(
        "E\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{was}\t{what}\n",
        e.change.word(),
        n.kind.word(),
        mode_str(n.mode),
        n.uid,
        n.gid,
        n.size,
        n.mtime,
        sha.unwrap_or("-"),
        hex(&e.path),
        e.target.as_deref().map_or_else(|| "-".to_string(), hex),
    )
}

/// the hashes in sha256sum's output for the links 0..n. a line is `HEX  N`,
/// or `HEX *N` in binary mode, and coreutils puts a `\` first when it
/// escaped the name. anything else, a name out of range or a second line
/// for the same name is left out, and a name with no line has no hash
pub fn parse_sums(out: &[u8], n: usize) -> Vec<Option<String>> {
    let mut v = vec![None; n];
    for l in out.split(|c| *c == b'\n') {
        let l = l.strip_prefix(b"\\").unwrap_or(l);
        if l.len() < 67 {
            continue;
        }
        let (h, rest) = l.split_at(64);
        if !h.iter().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
            continue;
        }
        let Some(name) = rest
            .strip_prefix(b"  ")
            .or_else(|| rest.strip_prefix(b" *"))
        else {
            continue;
        };
        if name.is_empty() || name.len() > 6 || !name.iter().all(u8::is_ascii_digit) {
            continue;
        }
        // digits only, so this is ascii
        let i: usize = std::str::from_utf8(name)
            .unwrap_or("x")
            .parse()
            .unwrap_or(usize::MAX);
        if i < n && v[i].is_none() {
            v[i] = Some(String::from_utf8_lossy(h).into_owned());
        }
    }
    v
}

/// what the walk counted, for F.end
#[derive(Debug, Default, PartialEq)]
pub struct Summary {
    pub listed: u64,
    pub not_listed: u64,
    pub hashed: u64,
    pub not_hashed: u64,
    pub errors: u64,
    pub cap_entries: bool,
    pub cap_hash: bool,
    pub cap_time: bool,
}

pub fn end_line(s: &Summary, d: Duration) -> String {
    let caps: Vec<&str> = [
        (s.cap_entries, "entries"),
        (s.cap_hash, "hash"),
        (s.cap_time, "time"),
    ]
    .iter()
    .filter(|c| c.0)
    .map(|c| c.1)
    .collect();
    format!(
        "END listed={} not_listed={} hashed={} not_hashed={} errors={} secs={} caps={}\n",
        s.listed,
        s.not_listed,
        s.hashed,
        s.not_hashed,
        s.errors,
        secs(d),
        if caps.is_empty() {
            "-".to_string()
        } else {
            caps.join(",")
        }
    )
}

fn usage() -> ExitCode {
    eprintln!(
        "usage: burner-guest inspect --upper U --lower L --out F [--skip PATH]... [--resolv HEX] [--ca HEX]"
    );
    ExitCode::from(2)
}

#[cfg(not(target_os = "linux"))]
pub fn main(_args: &[OsString]) -> ExitCode {
    eprintln!("burner-guest: linux only");
    ExitCode::from(2)
}

#[cfg(target_os = "linux")]
pub fn main(args: &[OsString]) -> ExitCode {
    let Some(a) = parse_args(args) else {
        return usage();
    };
    match walk::run(&a, &Limits::default()) {
        Ok(_) => ExitCode::SUCCESS,
        Err(()) => ExitCode::from(1),
    }
}

#[cfg(target_os = "linux")]
pub mod walk {
    use super::*;
    use crate::procs::linux::{create, write_end};
    use std::collections::HashSet;
    use std::ffi::CString;
    use std::fs::{File, Metadata, OpenOptions};
    use std::io::{BufWriter, Read, Write};
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStringExt;
    use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::time::Instant;

    /// sha256sum's output is read up to this much; 64 lines are ~4.5K
    const SUMS_MAX: usize = 1 << 20;
    /// E lines held back for their hashes at most, so memory stays small
    const PENDING_MAX: usize = 1024;

    /// base/rel, without a doubled / when base is /
    fn join(base: &[u8], rel: &[u8]) -> PathBuf {
        let mut v = base.to_vec();
        if !rel.is_empty() {
            while v.ends_with(b"/") {
                v.pop();
            }
            v.push(b'/');
            v.extend_from_slice(rel);
        }
        PathBuf::from(OsString::from_vec(v))
    }

    fn absolute(p: &OsString) -> Vec<u8> {
        let p = PathBuf::from(p);
        let p = if p.is_absolute() {
            p
        } else {
            std::env::current_dir().unwrap_or_default().join(p)
        };
        p.into_os_string().into_vec()
    }

    fn kind(m: &Metadata) -> Kind {
        let t = m.file_type();
        if t.is_file() {
            Kind::File
        } else if t.is_dir() {
            Kind::Dir
        } else if t.is_symlink() {
            Kind::Link
        } else if t.is_fifo() {
            Kind::Fifo
        } else if t.is_socket() {
            Kind::Socket
        } else if t.is_char_device() || t.is_block_device() {
            Kind::Device
        } else {
            Kind::Other
        }
    }

    fn meta(m: &Metadata) -> Meta {
        Meta {
            kind: kind(m),
            mode: m.mode() & 0o7777,
            uid: m.uid(),
            gid: m.gid(),
            size: m.size(),
            mtime: m.mtime(),
        }
    }

    /// overlayfs marks a deleted lower entry with a char device 0:0
    fn whiteout(m: &Metadata) -> bool {
        m.file_type().is_char_device() && m.rdev() == 0
    }

    /// overlayfs marks a dir that hides all of the lower one with this
    /// xattr, trusted.* normally and user.* when mounted with userxattr
    fn opaque(path: &std::path::Path) -> bool {
        let Ok(c) = CString::new(path.as_os_str().as_bytes()) else {
            return false;
        };
        for name in [c"trusted.overlay.opaque", c"user.overlay.opaque"] {
            let mut buf = [0u8; 8];
            // SAFETY: lgetxattr into a buffer we own, its size given; it
            // doesn't follow a final symlink
            let n = unsafe {
                libc::lgetxattr(
                    c.as_ptr(),
                    name.as_ptr(),
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                )
            };
            if n == 1 && buf[0] == b'y' {
                return true;
            }
        }
        false
    }

    /// runs the image's own sha256sum on batches of files, through links
    /// named 0, 1, 2... in a private dir, so no file name reaches its
    /// command line or its output
    struct Hasher {
        lim: Limits,
        dir: Option<PathBuf>,
        /// the farm couldn't be made or sha256sum didn't start: no more tries
        broken: bool,
        /// links made in the farm by the last batch
        links: usize,
        slots: Vec<PathBuf>,
        bytes: u64,
        spent: Duration,
        capped: bool,
        hashed: u64,
        not_hashed: u64,
    }

    impl Hasher {
        fn new(lim: &Limits) -> Hasher {
            Hasher {
                lim: lim.clone(),
                dir: None,
                broken: false,
                links: 0,
                slots: Vec::new(),
                bytes: 0,
                spent: Duration::ZERO,
                capped: false,
                hashed: 0,
                not_hashed: 0,
            }
        }

        fn room(&self) -> usize {
            self.lim.batch.saturating_sub(self.slots.len())
        }

        /// a slot in the next batch for the file, or None when a cap says
        /// it isn't hashed
        fn want(&mut self, path: PathBuf, size: u64) -> Option<usize> {
            if self.broken || self.capped || size > self.lim.hash_file_max {
                self.not_hashed += 1;
                return None;
            }
            if self.bytes + size > self.lim.hash_total || self.spent >= self.lim.hash_time {
                self.capped = true;
                self.not_hashed += 1;
                return None;
            }
            self.bytes += size;
            self.slots.push(path);
            Some(self.slots.len() - 1)
        }

        /// the private dir, made once with mkdtemp (0700)
        fn farm(&mut self) -> Option<PathBuf> {
            if self.dir.is_none() {
                let tmp = std::env::var_os("TMPDIR")
                    .filter(|t| !t.is_empty())
                    .unwrap_or_else(|| "/tmp".into());
                let mut t = join(tmp.as_bytes(), b"burner-hash.XXXXXX")
                    .into_os_string()
                    .into_vec();
                t.push(0);
                // SAFETY: mkdtemp fills in the X's of a NUL-ended buffer we own
                let p = unsafe { libc::mkdtemp(t.as_mut_ptr() as *mut libc::c_char) };
                if p.is_null() {
                    return None;
                }
                t.pop();
                self.dir = Some(PathBuf::from(OsString::from_vec(t)));
            }
            self.dir.clone()
        }

        fn clear_links(&mut self) {
            if let Some(d) = &self.dir {
                for i in 0..self.links {
                    let _ = std::fs::remove_file(d.join(i.to_string()));
                }
            }
            self.links = 0;
        }

        /// hashes the batch, by slot. it never runs past `deadline` or the
        /// hashing time cap: sha256sum is killed there and what it printed
        /// by then is kept
        fn run(&mut self, deadline: Instant) -> Vec<Option<String>> {
            let slots = std::mem::take(&mut self.slots);
            let n = slots.len();
            if n == 0 {
                return Vec::new();
            }
            let began = Instant::now();
            let budget = began + self.lim.hash_time.saturating_sub(self.spent);
            let stop = budget.min(deadline);
            let sums = if self.broken || stop <= began {
                if budget <= began {
                    self.capped = true;
                }
                vec![None; n]
            } else {
                let (sums, killed) = self.sha256sum(&slots, stop);
                if killed && budget <= deadline {
                    self.capped = true;
                }
                sums
            };
            self.spent += began.elapsed();
            for s in &sums {
                if s.is_some() {
                    self.hashed += 1;
                } else {
                    self.not_hashed += 1;
                }
            }
            sums
        }

        /// the hashes and whether it had to be killed
        fn sha256sum(&mut self, slots: &[PathBuf], stop: Instant) -> (Vec<Option<String>>, bool) {
            let n = slots.len();
            self.clear_links();
            let Some(dir) = self.farm() else {
                self.broken = true;
                return (vec![None; n], false);
            };
            for (i, p) in slots.iter().enumerate() {
                // a link that can't be made gets no line, so no hash
                let _ = std::os::unix::fs::symlink(p, dir.join(i.to_string()));
            }
            self.links = n;
            let child = Command::new("sha256sum")
                .args((0..n).map(|i| i.to_string()))
                .current_dir(&dir)
                .env("LC_ALL", "C")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn();
            let Ok(mut child) = child else {
                // no sha256sum in the image: the rest isn't hashed either
                self.broken = true;
                return (vec![None; n], false);
            };
            let mut out = Vec::new();
            let mut killed = false;
            if let Some(mut so) = child.stdout.take() {
                let mut buf = [0u8; 4096];
                loop {
                    let left = stop.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        killed = true;
                        break;
                    }
                    let mut p = libc::pollfd {
                        fd: so.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    let ms = left.as_millis().clamp(1, 1000) as libc::c_int;
                    // SAFETY: one pollfd we own
                    if unsafe { libc::poll(&mut p, 1, ms) } <= 0 {
                        continue;
                    }
                    match so.read(&mut buf) {
                        Ok(0) => break,
                        Ok(k) => {
                            if out.len() < SUMS_MAX {
                                out.extend_from_slice(&buf[..k]);
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                        Err(_) => break,
                    }
                }
            }
            if killed {
                let _ = child.kill();
            }
            let _ = child.wait();
            (parse_sums(&out, n), killed)
        }
    }

    impl Drop for Hasher {
        fn drop(&mut self) {
            self.clear_links();
            if let Some(d) = &self.dir {
                let _ = std::fs::remove_dir(d);
            }
        }
    }

    /// a line waiting for its batch's hashes
    struct Pending {
        e: Entry,
        upper: Option<usize>,
        lower: Option<usize>,
        /// equal sizes: the hashes tell whether the content changed
        compare: bool,
    }

    /// a dir to read, and what its lower side is
    struct DirJob {
        rel: Vec<u8>,
        /// L has a real dir here, on L's own filesystem, reached only
        /// through real dirs: only then are L's children looked at
        lower_dir: bool,
        /// this dir hides L's: it or a dir above it is opaque
        opaque: bool,
    }

    struct Walk<'a> {
        lim: &'a Limits,
        upper: Vec<u8>,
        lower: Vec<u8>,
        udev: u64,
        ldev: u64,
        skip: HashSet<Vec<u8>>,
        resolv: Option<&'a [u8]>,
        ca: Option<&'a [u8]>,
        out: BufWriter<File>,
        /// a write to F failed: nothing more is written, and what wasn't
        /// is counted not listed
        full: bool,
        hasher: Hasher,
        pending: Vec<Pending>,
        sum: Summary,
        start: Instant,
    }

    /// what the job did to one path, before the caps
    struct Found {
        e: Entry,
        /// U's regular file to hash, and its size
        hash: Option<(PathBuf, u64)>,
        /// L's file to hash against it when the sizes are equal
        compare: Option<(PathBuf, u64)>,
    }

    impl Walk<'_> {
        fn deadline(&self) -> Instant {
            self.start + self.lim.walk_time
        }

        fn out_of_time(&mut self) -> bool {
            if Instant::now() >= self.deadline() {
                self.sum.cap_time = true;
            }
            self.sum.cap_time
        }

        fn lstat_upper(&mut self, rel: &[u8]) -> Option<Metadata> {
            match std::fs::symlink_metadata(join(&self.upper, rel)) {
                Ok(m) => Some(m),
                Err(_) => {
                    self.sum.errors += 1;
                    None
                }
            }
        }

        /// L's side; not being there isn't an error
        fn lstat_lower(&mut self, rel: &[u8]) -> Option<Metadata> {
            match std::fs::symlink_metadata(join(&self.lower, rel)) {
                Ok(m) => Some(m),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) if e.raw_os_error() == Some(libc::ENOTDIR) => None,
                Err(_) => {
                    self.sum.errors += 1;
                    None
                }
            }
        }

        fn readlink(&mut self, p: PathBuf) -> Option<Vec<u8>> {
            match std::fs::read_link(p) {
                Ok(t) => Some(t.into_os_string().into_vec()),
                Err(_) => {
                    self.sum.errors += 1;
                    None
                }
            }
        }

        /// a dir's names, sorted so the output doesn't depend on the order
        /// the filesystem keeps them in
        fn names(&mut self, p: PathBuf) -> Option<Vec<Vec<u8>>> {
            let rd = match std::fs::read_dir(p) {
                Ok(rd) => rd,
                Err(_) => {
                    self.sum.errors += 1;
                    return None;
                }
            };
            let mut v = Vec::new();
            for d in rd {
                match d {
                    Ok(d) => v.push(d.file_name().into_vec()),
                    Err(_) => self.sum.errors += 1,
                }
            }
            v.sort();
            Some(v)
        }

        /// up to `max` bytes of U's or L's regular file, without following
        /// a link or blocking on anything that isn't one
        fn read_side(&self, upper: bool, rel: &[u8], max: u64) -> Option<Vec<u8>> {
            let base = if upper { &self.upper } else { &self.lower };
            let f = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
                .open(join(base, rel))
                .ok()?;
            let mut got = Vec::new();
            f.take(max + 1).read_to_end(&mut got).ok()?;
            (got.len() as u64 <= max).then_some(got)
        }

        /// the run's CA files are init's when they hold exactly what init
        /// wrote (--net fake): its copy holding the cert alone, as 0644 and
        /// owned like the image's bundle, and the bundle holding the
        /// image's bytes with the cert after them, its mode and owner
        /// unchanged. one the job changed after that is the job's
        fn init_ca(&mut self, path: &[u8], rel: &[u8], m: &Metadata, lower_dir: bool) -> bool {
            let Some(ca) = self.ca else {
                return false;
            };
            if (path != CA_COPY && path != CA_BUNDLE) || !m.file_type().is_file() || !lower_dir {
                return false;
            }
            let bundle_rel = &CA_BUNDLE[1..];
            let Some(lb) = self
                .lstat_lower(bundle_rel)
                .filter(|l| l.file_type().is_file())
            else {
                return false;
            };
            if path == CA_COPY {
                return m.mode() & 0o7777 == 0o644
                    && (m.uid(), m.gid()) == (lb.uid(), lb.gid())
                    && m.size() == ca.len() as u64
                    && self.read_side(true, rel, ca.len() as u64).as_deref() == Some(ca);
            }
            if m.size() != lb.size() + ca.len() as u64
                || m.size() > CA_BUNDLE_MAX
                || (m.mode() & 0o7777, m.uid(), m.gid()) != (lb.mode() & 0o7777, lb.uid(), lb.gid())
            {
                return false;
            }
            let (Some(now), Some(was)) = (
                self.read_side(true, rel, m.size()),
                self.read_side(false, rel, lb.size()),
            ) else {
                return false;
            };
            now.len() == was.len() + ca.len() && now.starts_with(&was) && now.ends_with(ca)
        }

        /// /etc/resolv.conf is init's when it holds exactly what init wrote
        /// for the run
        fn init_resolv(&self, rel: &[u8], m: &Metadata) -> bool {
            let Some(want) = self.resolv else {
                return false;
            };
            if !m.file_type().is_file() || m.size() != want.len() as u64 {
                return false;
            }
            let f = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
                .open(join(&self.upper, rel));
            let mut got = Vec::new();
            match f {
                Ok(f) => f.take(want.len() as u64 + 1).read_to_end(&mut got).is_ok() && got == want,
                Err(_) => false,
            }
        }

        fn run(&mut self, root_lower: bool) {
            let mut stack = vec![DirJob {
                rel: Vec::new(),
                lower_dir: root_lower,
                opaque: false,
            }];
            while let Some(job) = stack.pop() {
                if self.out_of_time() {
                    break;
                }
                self.dir(job, &mut stack);
            }
            self.flush();
        }

        fn dir(&mut self, job: DirJob, stack: &mut Vec<DirJob>) {
            let Some(names) = self.names(join(&self.upper, &job.rel)) else {
                return;
            };
            if job.opaque && job.lower_dir {
                self.hidden(&job, &names);
            }
            let mut subdirs = Vec::new();
            for name in &names {
                if self.out_of_time() {
                    return;
                }
                if let Some(sub) = self.entry(&job, name) {
                    subdirs.push(sub);
                }
            }
            stack.extend(subdirs.into_iter().rev());
        }

        /// L's children an opaque dir hides, the ones U doesn't have again
        /// under the same name: deleted, and not walked into
        fn hidden(&mut self, job: &DirJob, upper_names: &[Vec<u8>]) {
            let Some(lower_names) = self.names(join(&self.lower, &job.rel)) else {
                return;
            };
            for name in lower_names {
                if upper_names.binary_search(&name).is_ok() {
                    continue;
                }
                if self.out_of_time() {
                    return;
                }
                let rel = child(&job.rel, &name);
                let guest = guest(&rel);
                if self.skip.contains(&guest) {
                    continue;
                }
                if let Some(lm) = self.lstat_lower(&rel) {
                    self.deleted(guest, &lm);
                }
            }
        }

        fn deleted(&mut self, path: Vec<u8>, lm: &Metadata) {
            let was = meta(lm);
            let e = Entry {
                change: Change::Deleted,
                now: was,
                path,
                target: None,
                was: Some(was),
                what: Vec::new(),
            };
            self.emit(Found {
                e,
                hash: None,
                compare: None,
            });
        }

        /// one name in a dir: lists it, and gives back the dir to walk
        /// into when it's one
        fn entry(&mut self, job: &DirJob, name: &[u8]) -> Option<DirJob> {
            let rel = child(&job.rel, name);
            let path = guest(&rel);
            if self.skip.contains(&path) {
                return None;
            }
            let um = self.lstat_upper(&rel)?;
            // something else mounted here; it isn't the job's disk
            if um.dev() != self.udev {
                return None;
            }
            if path == b"/etc/resolv.conf" && self.init_resolv(&rel, &um) {
                return None;
            }
            if self.init_ca(&path, &rel, &um, job.lower_dir) {
                return None;
            }
            let lm = if job.lower_dir {
                self.lstat_lower(&rel)
            } else {
                None
            };
            if whiteout(&um) {
                // a whiteout over nothing hides nothing
                if let Some(lm) = lm {
                    self.deleted(path, &lm);
                }
                return None;
            }
            let now = meta(&um);
            let was = lm.as_ref().map(meta);
            if now.kind == Kind::Dir {
                let sub = self.dir_entry(job, rel, path, now, lm.as_ref());
                return Some(sub);
            }
            let up = join(&self.upper, &rel);
            let target = if now.kind == Kind::Link {
                self.readlink(up.clone())
            } else {
                None
            };
            let hash = (now.kind == Kind::File).then_some((up, now.size));
            let mut compare = None;
            let (change, what) = match (&lm, was) {
                (None, _) | (_, None) => (Change::Created, Vec::new()),
                (Some(_), Some(w)) if w.kind != now.kind => (Change::Replaced, vec!["kind"]),
                (Some(lm), Some(w)) => {
                    let mut what = meta_diff(&now, &w);
                    match now.kind {
                        Kind::File if now.size != w.size => what.extend(["size", "content"]),
                        Kind::File if now.size <= self.lim.hash_file_max => {
                            compare = Some((join(&self.lower, &rel), w.size));
                        }
                        Kind::Link => {
                            let lt = self.readlink(join(&self.lower, &rel));
                            if target.is_some() && lt.is_some() && lt != target {
                                what.push("content");
                            }
                        }
                        Kind::Device if um.rdev() != lm.rdev() => what.push("content"),
                        _ => {}
                    }
                    (Change::Changed, what)
                }
            };
            let e = Entry {
                change,
                now,
                path,
                target,
                was,
                what,
            };
            self.emit(Found { e, hash, compare });
            None
        }

        /// a dir in U: created when L has none, replaced when L has
        /// something else or the dir is opaque, else only listed when its
        /// mode or owner changed. it's always walked into
        fn dir_entry(
            &mut self,
            job: &DirJob,
            rel: Vec<u8>,
            path: Vec<u8>,
            now: Meta,
            lm: Option<&Metadata>,
        ) -> DirJob {
            let up = join(&self.upper, &rel);
            let mut sub = DirJob {
                rel,
                lower_dir: false,
                opaque: false,
            };
            let entry = |change, was, what| Entry {
                change,
                now,
                path,
                target: None,
                was,
                what,
            };
            let e = match lm {
                None => Some(entry(Change::Created, None, Vec::new())),
                Some(lm) if !lm.is_dir() => {
                    Some(entry(Change::Replaced, Some(meta(lm)), vec!["kind"]))
                }
                Some(lm) => {
                    let w = meta(lm);
                    // a mount point in the inspector (/tmp, /proc) shows the
                    // mounted fs, not the image, so nothing below it is L's
                    sub.lower_dir = lm.dev() == self.ldev;
                    // below an opaque dir nothing of L shows, so a dir there
                    // hides L's as much as one with the xattr
                    sub.opaque = job.opaque || opaque(&up);
                    let what = meta_diff(&now, &w);
                    if sub.opaque {
                        Some(entry(Change::Replaced, Some(w), what))
                    } else if !what.is_empty() {
                        Some(entry(Change::Changed, Some(w), what))
                    } else {
                        None
                    }
                }
            };
            if let Some(e) = e {
                self.emit(Found {
                    e,
                    hash: None,
                    compare: None,
                });
            }
            sub
        }

        /// queues the line under the caps, with its hash requests
        fn emit(&mut self, f: Found) {
            if self.full {
                self.sum.not_listed += 1;
                return;
            }
            if self.sum.listed >= self.lim.entries {
                self.sum.cap_entries = true;
                self.sum.not_listed += 1;
                return;
            }
            // the longest the line can get once hashed: a 64 hex hash for
            // the `-`, and `,content` on WHAT
            let longest = e_line(&f.e, None).len()
                + if f.hash.is_some() { 63 } else { 0 }
                + if f.compare.is_some() { 8 } else { 0 };
            if longest > self.lim.line_max {
                self.sum.not_listed += 1;
                return;
            }
            self.sum.listed += 1;
            let slots = usize::from(f.hash.is_some()) + usize::from(f.compare.is_some());
            if self.hasher.room() < slots {
                self.flush();
            }
            let upper = f.hash.and_then(|(p, s)| self.hasher.want(p, s));
            let lower = match (upper, f.compare.as_ref()) {
                (Some(_), Some((p, s))) => self.hasher.want(p.clone(), *s),
                _ => None,
            };
            self.pending.push(Pending {
                e: f.e,
                upper,
                lower,
                compare: f.compare.is_some(),
            });
            if self.pending.len() >= PENDING_MAX {
                self.flush();
            }
        }

        /// hashes the batch and writes the lines waiting for it, in order.
        /// a batch that didn't all reach F is counted not listed, as procs
        /// does a line: F.end never counts lines F may not have
        fn flush(&mut self) {
            let sums = self.hasher.run(self.deadline());
            let get = |i: Option<usize>| i.and_then(|i| sums.get(i).cloned().flatten());
            let batch = self.pending.len() as u64;
            let mut ok = !self.full;
            for mut p in std::mem::take(&mut self.pending) {
                let su = get(p.upper);
                if p.compare
                    && let (Some(a), Some(b)) = (&su, get(p.lower))
                    && *a != b
                {
                    p.e.what.push("content");
                }
                let line = e_line(&p.e, su.as_deref());
                ok = ok && self.out.write_all(line.as_bytes()).is_ok();
            }
            if !(ok && self.out.flush().is_ok()) {
                self.full = true;
                self.sum.listed -= batch;
                self.sum.not_listed += batch;
            }
        }
    }

    fn child(rel: &[u8], name: &[u8]) -> Vec<u8> {
        let mut v = rel.to_vec();
        if !v.is_empty() {
            v.push(b'/');
        }
        v.extend_from_slice(name);
        v
    }

    fn guest(rel: &[u8]) -> Vec<u8> {
        let mut v = b"/".to_vec();
        v.extend_from_slice(rel);
        v
    }

    /// the walk: F and F.end written, the counts back. Err when F can't be
    /// made or U can't be read, F.end saying `error=upper` for the latter
    pub fn run(a: &Args, lim: &Limits) -> Result<Summary, ()> {
        let start = Instant::now();
        match create(&a.out) {
            Ok(f) => run_into(a, lim, f, start),
            Err(e) => {
                eprintln!("burner-guest: {}: {e}", a.out.to_string_lossy());
                Err(())
            }
        }
    }

    /// the walk into F, already made
    pub(crate) fn run_into(
        a: &Args,
        lim: &Limits,
        file: File,
        start: Instant,
    ) -> Result<Summary, ()> {
        let upper = absolute(&a.upper);
        let lower = absolute(&a.lower);
        let um = std::fs::symlink_metadata(join(&upper, b""));
        let readable = std::fs::read_dir(join(&upper, b"")).is_ok();
        let udev = match um {
            Ok(m) if m.is_dir() && readable => m.dev(),
            _ => {
                write_end(&a.out, "END error=upper\n");
                return Err(());
            }
        };
        let mut errors = 0;
        let (ldev, root_lower) = match std::fs::symlink_metadata(join(&lower, b"")) {
            Ok(m) => (m.dev(), m.is_dir()),
            Err(_) => {
                errors += 1;
                (0, false)
            }
        };
        let mut skip: HashSet<Vec<u8>> = SKIP.iter().map(|s| s.to_vec()).collect();
        skip.extend(a.skip.iter().cloned());
        let mut w = Walk {
            lim,
            upper,
            lower,
            udev,
            ldev,
            skip,
            resolv: a.resolv.as_deref(),
            ca: a.ca.as_deref(),
            out: BufWriter::with_capacity(64 << 10, file),
            full: false,
            hasher: Hasher::new(lim),
            pending: Vec::new(),
            sum: Summary {
                errors,
                ..Summary::default()
            },
            start,
        };
        w.run(root_lower);
        let mut sum = std::mem::take(&mut w.sum);
        sum.hashed = w.hasher.hashed;
        sum.not_hashed = w.hasher.not_hashed;
        sum.cap_hash = w.hasher.capped;
        drop(w);
        write_end(&a.out, &end_line(&sum, start.elapsed()));
        Ok(sum)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(v: &[&str]) -> Vec<OsString> {
        v.iter().map(OsString::from).collect()
    }

    fn file(mode: u32, size: u64) -> Meta {
        Meta {
            kind: Kind::File,
            mode,
            uid: 0,
            gid: 0,
            size,
            mtime: 1_700_000_000,
        }
    }

    #[test]
    fn arguments() {
        let a = parse_args(&os(&[
            "--upper", "/o/u", "--lower", "/", "--out", "/r/f", "--skip", "/a/", "--skip", "/b",
            "--resolv", "6E0a",
        ]))
        .unwrap();
        assert_eq!(a.upper, "/o/u");
        assert_eq!(a.lower, "/");
        assert_eq!(a.out, "/r/f");
        assert_eq!(a.skip, [b"/a".to_vec(), b"/b".to_vec()]);
        assert_eq!(a.resolv, Some(b"n\n".to_vec()));
        let ok = ["--upper", "u", "--lower", "l", "--out", "f"];
        assert!(parse_args(&os(&ok)).unwrap().resolv.is_none());
        assert!(parse_args(&os(&ok[..4])).is_none());
        assert!(parse_args(&os(&ok[..5])).is_none());
        let with = |extra: &[&str]| {
            let mut v = ok.to_vec();
            v.extend_from_slice(extra);
            parse_args(&os(&v))
        };
        assert!(with(&["--upper", "x"]).is_none());
        assert!(with(&["--resolv", "6"]).is_none());
        assert!(with(&["--resolv", "zz"]).is_none());
        assert!(with(&["--resolv", "00", "--resolv", "00"]).is_none());
        assert!(with(&["--resolv", ""]).unwrap().resolv == Some(Vec::new()));
        assert_eq!(with(&["--ca", "410a"]).unwrap().ca, Some(b"A\n".to_vec()));
        assert!(with(&["--ca", "41", "--ca", "41"]).is_none());
        assert!(with(&["--ca", "4"]).is_none());
        assert!(parse_args(&os(&ok)).unwrap().ca.is_none());
        assert!(with(&["--skip", "rel"]).is_none());
        assert!(with(&["--skip"]).is_none());
        assert!(with(&["--dns", "x"]).is_none());
        assert_eq!(with(&["--skip", "/"]).unwrap().skip, [b"/".to_vec()]);
    }

    #[test]
    fn hex_both_ways() {
        assert_eq!(unhex(b""), Some(Vec::new()));
        assert_eq!(unhex(b"00ffAb"), Some(vec![0, 0xff, 0xab]));
        assert_eq!(unhex(b"0g"), None);
        assert_eq!(
            unhex(&hex(b"any\n\xffbytes").into_bytes()),
            Some(b"any\n\xffbytes".to_vec())
        );
    }

    #[test]
    fn modes() {
        assert_eq!(mode_str(0o755), "0755");
        assert_eq!(mode_str(0o4755), "4755");
        assert_eq!(mode_str(0o1777), "1777");
        assert_eq!(mode_str(0o100644), "0644");
        assert_eq!(mode_str(0), "0000");
    }

    #[test]
    fn diffs() {
        let a = file(0o644, 1);
        assert!(meta_diff(&a, &a).is_empty());
        assert_eq!(meta_diff(&file(0o4644, 1), &a), ["mode"]);
        let b = Meta { gid: 5, ..a };
        assert_eq!(meta_diff(&b, &a), ["owner"]);
        let c = Meta {
            uid: 1,
            mode: 0o600,
            ..a
        };
        assert_eq!(meta_diff(&c, &a), ["mode", "owner"]);
    }

    #[test]
    fn e_lines() {
        let sha = "a".repeat(64);
        let e = Entry {
            change: Change::Changed,
            now: file(0o4755, 10),
            path: b"/usr/bin/x\n\xff".to_vec(),
            target: None,
            was: Some(file(0o755, 9)),
            what: vec!["mode", "size", "content"],
        };
        assert_eq!(
            e_line(&e, Some(&sha)),
            format!(
                "E\tchanged\tfile\t4755\t0\t0\t10\t1700000000\t{sha}\t2f7573722f62696e2f780aff\t-\
                 \tfile\t0755\t0\t0\t9\tmode,size,content\n"
            )
        );
        let link = Entry {
            change: Change::Created,
            now: Meta {
                kind: Kind::Link,
                mode: 0o777,
                uid: 1000,
                gid: 1000,
                size: 1,
                mtime: -5,
            },
            path: b"/l".to_vec(),
            target: Some(b"x".to_vec()),
            was: None,
            what: Vec::new(),
        };
        assert_eq!(
            e_line(&link, None),
            "E\tcreated\tlink\t0777\t1000\t1000\t1\t-5\t-\t2f6c\t78\t-\t-\t-\t-\t-\t-\n"
        );
        // every line has 17 fields and no field is empty
        for l in [e_line(&e, None), e_line(&link, None)] {
            let f: Vec<&str> = l.trim_end_matches('\n').split('\t').collect();
            assert_eq!(f.len(), 17);
            assert!(f.iter().all(|x| !x.is_empty()));
        }
    }

    #[test]
    fn end_lines() {
        let s = Summary {
            listed: 3,
            not_listed: 1,
            hashed: 2,
            not_hashed: 4,
            errors: 5,
            cap_entries: true,
            cap_time: true,
            ..Summary::default()
        };
        assert_eq!(
            end_line(&s, Duration::from_millis(80_001)),
            "END listed=3 not_listed=1 hashed=2 not_hashed=4 errors=5 secs=80.001 caps=entries,time\n"
        );
        assert!(end_line(&Summary::default(), Duration::ZERO).ends_with(" caps=-\n"));
    }

    #[test]
    fn sums() {
        let a = "0".repeat(64);
        let b = "b".repeat(64);
        let c = "c".repeat(64);
        let out = format!(
            "{a}  0\n\\{b}  1\n{c} *2\n{}  3\n{a}  9\n{b} 4\n{b}  x5\n{b}  \nnot a line\n{c}  0\n{b}  0000002\n{b}  4",
            "A".repeat(64)
        );
        let v = parse_sums(out.as_bytes(), 5);
        assert_eq!(v[0].as_deref(), Some(a.as_str()));
        assert_eq!(v[1].as_deref(), Some(b.as_str()));
        assert_eq!(v[2].as_deref(), Some(c.as_str()));
        // uppercase hex isn't sha256sum's
        assert_eq!(v[3], None);
        // the last line has no newline and still counts
        assert_eq!(v[4].as_deref(), Some(b.as_str()));
        assert_eq!(parse_sums(b"", 2), [None, None]);
        assert_eq!(parse_sums(format!("{a}  0\n").as_bytes(), 0), []);
        // a hash one short
        assert_eq!(
            parse_sums(format!("{}  0\n", &a[1..]).as_bytes(), 1),
            [None]
        );
    }
}

#[cfg(all(test, target_os = "linux"))]
mod linux_tests {
    use super::walk::{run, run_into};
    use super::*;
    use std::ffi::CString;
    use std::fs;
    use std::os::unix::ffi::OsStringExt;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// a fresh dir with upper/ and lower/ in it, removed on drop
    struct Tree(PathBuf);

    impl Tree {
        fn new() -> Tree {
            static N: AtomicUsize = AtomicUsize::new(0);
            let p = std::env::temp_dir().join(format!(
                "burner-guest-test-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(p.join("upper")).unwrap();
            fs::create_dir_all(p.join("lower")).unwrap();
            Tree(p)
        }

        fn u(&self, rel: &str) -> PathBuf {
            self.0.join("upper").join(rel)
        }

        fn l(&self, rel: &str) -> PathBuf {
            self.0.join("lower").join(rel)
        }

        fn args(&self) -> Args {
            Args {
                upper: self.0.join("upper").into(),
                lower: self.0.join("lower").into(),
                out: self.0.join("files").into(),
                skip: Vec::new(),
                resolv: None,
                ca: None,
            }
        }

        /// F's lines, split, by guest path
        fn lines(&self) -> Vec<(Vec<u8>, Vec<String>)> {
            let s = fs::read_to_string(self.0.join("files")).unwrap();
            s.lines()
                .map(|l| {
                    let f: Vec<String> = l.split('\t').map(String::from).collect();
                    assert_eq!(f.len(), 17, "{l}");
                    (unhex(f[9].as_bytes()).unwrap(), f)
                })
                .collect()
        }

        fn end(&self) -> String {
            fs::read_to_string(self.0.join("files.end")).unwrap()
        }
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write(p: &Path, s: &[u8], mode: u32) {
        if let Some(d) = p.parent() {
            fs::create_dir_all(d).unwrap();
        }
        fs::write(p, s).unwrap();
        fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn mkdir(p: &Path, mode: u32) {
        fs::create_dir_all(p).unwrap();
        fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn find<'a>(lines: &'a [(Vec<u8>, Vec<String>)], path: &[u8]) -> Option<&'a Vec<String>> {
        lines.iter().find(|(p, _)| p == path).map(|(_, f)| f)
    }

    fn setxattr(p: &Path, name: &str, v: &[u8]) -> bool {
        let c = CString::new(p.as_os_str().as_encoded_bytes()).unwrap();
        let n = CString::new(name).unwrap();
        // SAFETY: setxattr with NUL-ended strings and a slice we own
        unsafe {
            libc::setxattr(
                c.as_ptr(),
                n.as_ptr(),
                v.as_ptr() as *const libc::c_void,
                v.len(),
                0,
            ) == 0
        }
    }

    fn root_tests() -> bool {
        std::env::var_os("BURNER_GUEST_ROOT_TESTS").is_some_and(|v| v == "1")
    }

    const HELLO_SHA: &str = "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03";

    #[test]
    fn walk_upper_and_lower() {
        let t = Tree::new();
        // the image
        mkdir(&t.l("etc"), 0o755);
        write(&t.l("etc/hosts"), b"aaaa\n", 0o644);
        write(&t.l("etc/same"), b"same\n", 0o644);
        write(&t.l("etc/meta"), b"meta\n", 0o644);
        write(&t.l("etc/grow"), b"x", 0o644);
        symlink("old", t.l("etc/link")).unwrap();
        mkdir(&t.l("var/mod"), 0o755);
        write(&t.l("var/mod/keep"), b"k", 0o644);
        write(&t.l("var/fifo-was-file"), b"f", 0o644);
        // what the job left in the upper dir
        mkdir(&t.u("etc"), 0o755);
        write(&t.u("etc/hosts"), b"bbbb\n", 0o644);
        write(&t.u("etc/same"), b"same\n", 0o644);
        write(&t.u("etc/meta"), b"meta\n", 0o4600);
        write(&t.u("etc/grow"), b"xyz", 0o644);
        symlink("new", t.u("etc/link")).unwrap();
        write(&t.u("etc/new"), b"hello\n", 0o644);
        write(&t.u("etc/resolv.conf"), b"nameserver 10.0.0.1\n", 0o644);
        mkdir(&t.u("var/mod"), 0o700);
        mkdir(&t.u("newdir/inner"), 0o755);
        write(&t.u("newdir/inner/f"), b"hello\n", 0o600);
        let odd = b"new\nline\xff".to_vec();
        let odd_path = t
            .u("var")
            .join(PathBuf::from(OsString::from_vec(odd.clone())));
        write(&odd_path, b"", 0o644);
        // init's own, and one given with --skip
        write(&t.u("result/rc"), b"0", 0o644);
        write(&t.u("run/burner/x"), b"0", 0o644);
        write(&t.u("skipme/deep/x"), b"0", 0o644);
        // a file in L, a dir in U
        mkdir(&t.u("var/fifo-was-file"), 0o755);

        let mut a = t.args();
        a.skip = vec![b"/skipme".to_vec()];
        a.resolv = Some(b"nameserver 10.0.0.1\n".to_vec());
        let s = run(&a, &Limits::default()).unwrap();
        let l = t.lines();
        let get = |p: &[u8]| find(&l, p).unwrap_or_else(|| panic!("{:?} missing", p));

        let f = get(b"/etc/hosts");
        assert_eq!((f[1].as_str(), f[2].as_str()), ("changed", "file"));
        assert_eq!(f[16], "content");
        assert_eq!(f[8].len(), 64);
        assert_eq!(get(b"/etc/same")[16], "-");
        let f = get(b"/etc/meta");
        assert_eq!(
            (f[3].as_str(), f[12].as_str(), f[16].as_str()),
            ("4600", "0644", "mode")
        );
        assert_eq!(get(b"/etc/grow")[16], "size,content");
        let f = get(b"/etc/link");
        assert_eq!(
            (f[2].as_str(), f[10].as_str()),
            ("link", hex(b"new").as_str())
        );
        assert_eq!(f[16], "content");
        let f = get(b"/etc/new");
        assert_eq!((f[1].as_str(), f[8].as_str()), ("created", HELLO_SHA));
        assert_eq!(&f[11..16], ["-", "-", "-", "-", "-"]);
        let f = get(b"/var/mod");
        assert_eq!(
            (f[1].as_str(), f[2].as_str(), f[16].as_str()),
            ("changed", "dir", "mode")
        );
        assert_eq!(get(b"/newdir")[1], "created");
        assert_eq!(get(b"/newdir/inner")[1], "created");
        assert_eq!(get(b"/newdir/inner/f")[8], HELLO_SHA);
        let mut p = b"/var/".to_vec();
        p.extend_from_slice(&odd);
        assert_eq!(get(&p)[1], "created");
        let f = get(b"/var/fifo-was-file");
        assert_eq!(
            (f[1].as_str(), f[2].as_str(), f[11].as_str()),
            ("replaced", "dir", "file")
        );
        assert_eq!(f[16], "kind");
        // unchanged dirs, init's paths, --skip and init's resolv.conf
        for p in [
            &b"/etc"[..],
            b"/var",
            b"/result",
            b"/result/rc",
            b"/run/burner",
            b"/run/burner/x",
            b"/skipme",
            b"/skipme/deep/x",
            b"/etc/resolv.conf",
        ] {
            assert!(
                find(&l, p).is_none(),
                "{:?} listed",
                String::from_utf8_lossy(p)
            );
        }
        // /run itself is the job's as far as the walk knows
        assert_eq!(get(b"/run")[1], "created");
        assert_eq!(s.errors, 0);
        assert_eq!(s.listed, l.len() as u64);
        // hosts and same: both sides; meta: both; new, inner/f, odd, grow:
        // one each
        assert_eq!(s.hashed, 10);
        assert!(
            t.end()
                .starts_with(&format!("END listed={} not_listed=0 hashed=10 ", l.len()))
        );
        assert!(t.end().ends_with(" caps=-\n"));

        // other bytes in resolv.conf and it's the job's
        a.resolv = Some(b"nameserver 10.0.0.2\n".to_vec());
        run(&a, &Limits::default()).unwrap();
        assert_eq!(find(&t.lines(), b"/etc/resolv.conf").unwrap()[1], "created");
    }

    /// the run's CA files as init left them aren't the job's; any change
    /// the job made after, to content, mode or owner, is
    #[test]
    fn walk_leaves_out_inits_ca() {
        let ca = b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
        let base = b"image roots\n";
        let set = |t: &Tree, bundle: &[u8], bmode: u32, copy: &[u8], cmode: u32| {
            mkdir(&t.l("etc/ssl/certs"), 0o755);
            mkdir(&t.l("usr/local/share/ca-certificates"), 0o755);
            write(&t.l("etc/ssl/certs/ca-certificates.crt"), base, 0o644);
            mkdir(&t.u("etc/ssl/certs"), 0o755);
            mkdir(&t.u("usr/local/share/ca-certificates"), 0o755);
            write(&t.u("etc/ssl/certs/ca-certificates.crt"), bundle, bmode);
            write(
                &t.u("usr/local/share/ca-certificates/burner-run.crt"),
                copy,
                cmode,
            );
        };
        let listed = |t: &Tree, ca: Option<&[u8]>| -> Vec<Vec<u8>> {
            let mut a = t.args();
            a.ca = ca.map(|c| c.to_vec());
            run(&a, &Limits::default()).unwrap();
            t.lines().into_iter().map(|(p, _)| p).collect()
        };
        let both = [CA_BUNDLE.to_vec(), CA_COPY.to_vec()];
        let inits = [&base[..], ca].concat();
        // as init wrote them: left out, and without --ca listed
        let t = Tree::new();
        set(&t, &inits, 0o644, ca, 0o644);
        assert!(listed(&t, Some(ca)).is_empty());
        let l = listed(&t, None);
        assert!(both.iter().all(|p| l.contains(p)), "{l:?}");
        // another cert, more after it, a mode the job set, a copy that
        // isn't the cert: each the job's
        for (bundle, bmode, copy, cmode, want) in [
            (
                [&base[..], b"other\n"].concat(),
                0o644,
                ca.to_vec(),
                0o644,
                &both[..1],
            ),
            (
                [&inits[..], b"more\n"].concat(),
                0o644,
                ca.to_vec(),
                0o644,
                &both[..1],
            ),
            (inits.clone(), 0o666, ca.to_vec(), 0o644, &both[..1]),
            (inits.clone(), 0o644, b"x".to_vec(), 0o644, &both[1..]),
            (inits.clone(), 0o644, ca.to_vec(), 0o755, &both[1..]),
        ] {
            let t = Tree::new();
            set(&t, &bundle, bmode, &copy, cmode);
            assert_eq!(listed(&t, Some(ca)), want);
        }
    }

    #[test]
    fn opaque_dir() {
        let t = Tree::new();
        mkdir(&t.l("opq/sub"), 0o755);
        write(&t.l("opq/gone"), b"g", 0o644);
        write(&t.l("opq/keep"), b"k", 0o644);
        write(&t.l("opq/sub/deep"), b"d", 0o644);
        mkdir(&t.l("opq/olddir/x"), 0o755);
        mkdir(&t.u("opq/sub"), 0o755);
        write(&t.u("opq/keep"), b"k", 0o644);
        // trusted.* needs root; user.* works as anyone where the fs has
        // user xattrs (ext4, tmpfs since 6.6)
        let set = setxattr(&t.u("opq"), "trusted.overlay.opaque", b"y")
            || setxattr(&t.u("opq"), "user.overlay.opaque", b"y");
        if !set {
            eprintln!("opaque_dir: no xattrs here, skipped");
            return;
        }
        let s = run(&t.args(), &Limits::default()).unwrap();
        let l = t.lines();
        let get = |p: &[u8]| find(&l, p).unwrap_or_else(|| panic!("{:?} missing", p));
        assert_eq!(get(b"/opq")[1], "replaced");
        assert_eq!(get(b"/opq")[16], "-");
        let f = get(b"/opq/gone");
        assert_eq!(
            (f[1].as_str(), f[2].as_str(), f[11].as_str()),
            ("deleted", "file", "file")
        );
        assert_eq!((f[8].as_str(), f[10].as_str()), ("-", "-"));
        assert_eq!(get(b"/opq/olddir")[1], "deleted");
        // deleted dirs aren't walked into
        assert!(find(&l, b"/opq/olddir/x").is_none());
        // kept the same name: compared as usual
        assert_eq!(get(b"/opq/keep")[1], "changed");
        // a dir below an opaque one hides L's too
        assert_eq!(get(b"/opq/sub")[1], "replaced");
        assert_eq!(get(b"/opq/sub/deep")[1], "deleted");
        assert_eq!(s.errors, 0);
    }

    #[test]
    fn caps() {
        let t = Tree::new();
        for i in 0..10 {
            write(&t.u(&format!("f{i}")), b"x", 0o644);
        }
        write(&t.u(&"n".repeat(200)), b"x", 0o644);
        let lim = Limits {
            entries: 3,
            ..Limits::default()
        };
        let s = run(&t.args(), &lim).unwrap();
        assert_eq!((s.listed, s.not_listed), (3, 8));
        assert_eq!(t.lines().len(), 3);
        assert!(t.end().ends_with(" caps=entries\n"), "{}", t.end());

        // a line too long for line_max isn't written, the rest are
        let lim = Limits {
            line_max: 300,
            ..Limits::default()
        };
        let s = run(&t.args(), &lim).unwrap();
        assert_eq!((s.listed, s.not_listed), (10, 1));

        // the hash caps: by size per file and in all, and small batches
        let lim = Limits {
            hash_total: 5,
            batch: 2,
            ..Limits::default()
        };
        let s = run(&t.args(), &lim).unwrap();
        assert_eq!((s.hashed, s.not_hashed), (5, 6));
        assert!(t.end().ends_with(" caps=hash\n"));
        let lim = Limits {
            hash_file_max: 0,
            ..Limits::default()
        };
        let s = run(&t.args(), &lim).unwrap();
        assert_eq!((s.hashed, s.not_hashed, s.cap_hash), (0, 11, false));

        // out of time before the first dir
        let lim = Limits {
            walk_time: Duration::ZERO,
            ..Limits::default()
        };
        let s = run(&t.args(), &lim).unwrap();
        assert_eq!(s.listed, 0);
        assert!(t.end().ends_with(" caps=time\n"));
    }

    #[test]
    fn no_upper() {
        let t = Tree::new();
        let mut a = t.args();
        a.upper = t.0.join("nope").into();
        assert!(run(&a, &Limits::default()).is_err());
        assert_eq!(t.end(), "END error=upper\n");
        // a link to a dir isn't one
        symlink(t.0.join("upper"), t.0.join("ln")).unwrap();
        a.upper = t.0.join("ln").into();
        assert!(run(&a, &Limits::default()).is_err());
    }

    #[test]
    fn full_output() {
        // F on a full disk: what didn't reach it isn't listed, so F.end
        // claims no line F doesn't have, and the host reads the list as
        // not whole
        let t = Tree::new();
        for i in 0..3 {
            write(&t.u(&format!("f{i}")), b"x", 0o644);
        }
        let full = fs::OpenOptions::new()
            .write(true)
            .open("/dev/full")
            .unwrap();
        let s = run_into(
            &t.args(),
            &Limits::default(),
            full,
            std::time::Instant::now(),
        )
        .unwrap();
        assert_eq!((s.listed, s.not_listed), (0, 3));
        assert!(
            t.end().starts_with("END listed=0 not_listed=3 "),
            "{}",
            t.end()
        );
    }

    #[test]
    fn whiteouts_as_root() {
        if !root_tests() {
            eprintln!("whiteouts_as_root: set BURNER_GUEST_ROOT_TESTS=1 and run as root");
            return;
        }
        let t = Tree::new();
        write(&t.l("etc/gone"), b"gone", 0o640);
        mkdir(&t.l("etc/gonedir/x"), 0o755);
        mkdir(&t.u("etc"), 0o755);
        mkdir(&t.l("opq"), 0o755);
        write(&t.l("opq/old"), b"o", 0o644);
        mkdir(&t.u("opq"), 0o755);
        assert!(setxattr(&t.u("opq"), "trusted.overlay.opaque", b"y"));
        for name in ["etc/gone", "etc/gonedir", "etc/never"] {
            let c = CString::new(t.u(name).into_os_string().into_vec()).unwrap();
            // SAFETY: mknod with a NUL-ended path we own
            let r = unsafe { libc::mknod(c.as_ptr(), libc::S_IFCHR | 0o600, 0) };
            assert_eq!(r, 0, "mknod {name}");
        }
        // owner changes need root too
        write(&t.l("etc/owned"), b"o", 0o644);
        write(&t.u("etc/owned"), b"o", 0o644);
        std::os::unix::fs::lchown(t.u("etc/owned"), Some(1), Some(2)).unwrap();
        let s = run(&t.args(), &Limits::default()).unwrap();
        let l = t.lines();
        let get = |p: &[u8]| find(&l, p).unwrap_or_else(|| panic!("{:?} missing", p));
        let f = get(b"/etc/gone");
        assert_eq!(
            (f[1].as_str(), f[2].as_str(), f[3].as_str()),
            ("deleted", "file", "0640")
        );
        assert_eq!((f[6].as_str(), f[15].as_str()), ("4", "4"));
        assert_eq!(get(b"/etc/gonedir")[2], "dir");
        assert!(find(&l, b"/etc/gonedir/x").is_none());
        // a whiteout over nothing hides nothing
        assert!(find(&l, b"/etc/never").is_none());
        assert_eq!(get(b"/opq")[1], "replaced");
        assert_eq!(get(b"/opq/old")[1], "deleted");
        let f = get(b"/etc/owned");
        assert_eq!(
            (f[4].as_str(), f[5].as_str(), f[16].as_str()),
            ("1", "2", "owner")
        );
        assert_eq!(s.errors, 0);
    }
}
