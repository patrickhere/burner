//! one run's connection log while it's being recorded: the producer (the
//! nflog reader on linux, macnet on macOS), the thread that folds its lines,
//! and what happens at the end. the log never decides anything about the
//! run but this: on linux, a reader that dies or stalls while the VM runs
//! stops the VM, so nothing goes unrecorded

use std::io::{BufRead, BufReader, Read};
#[cfg(target_os = "macos")]
use std::net::Ipv4Addr;
use std::process::Child;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::config::Config;
use crate::net::Mode;
use crate::netlog::{Collector, LINE_CAP, NetLog};
use crate::netmodel::{Model, Platform};

/// the reader's first line, once its limits are on and it's reading
pub const READY: &str = "{\"k\":\"ready\"}\n";

/// how long a reader gets to say it's ready
#[cfg(target_os = "linux")]
const READY_WAIT: Duration = Duration::from_secs(10);

/// what the run says when the reader went away under a running VM
pub const READER_DIED: &str =
    "the network log reader stopped, VM stopped so nothing goes unrecorded";

/// what the run says when burner's dns went away under a running VM
pub const GATEWAY_DIED: &str = "burner's dns stopped, VM stopped so nothing goes unrecorded";

/// and when it was there but stopped passing messages on
#[cfg(target_os = "linux")]
const READER_STALLED: &str =
    "the network log reader stalled, VM stopped so nothing goes unrecorded";

/// and when another tool wiped the filter and it couldn't be put back, by
/// how far stopping the VM got
#[cfg(any(target_os = "linux", test))]
const FILTER_GONE: &str = "the network filter was wiped and couldn't be put back, VM stopped";
#[cfg(any(target_os = "linux", test))]
const FILTER_GONE_NET: &str = "the network filter was wiped and couldn't be put back, the VM couldn't be confirmed stopped, its network was taken away";
#[cfg(any(target_os = "linux", test))]
const FILTER_GONE_LOOSE: &str = "the network filter was wiped and couldn't be put back, the VM couldn't be confirmed stopped and its network couldn't be taken away";

/// and when the watchdog couldn't tell, with the counters unreadable
#[cfg(target_os = "linux")]
const COUNTS_UNREAD: &str =
    "the network log's counters couldn't be read, VM stopped so nothing goes unrecorded";

/// how often the watchdog reads the slot's counters
#[cfg(target_os = "linux")]
const WATCH_EVERY: Duration = Duration::from_secs(3);

/// how long the filter may stay gone while the watchdog puts it back: the
/// VM's packets are unfiltered until then, so past it the VM is stopped
#[cfg(target_os = "linux")]
const REPAIR_BY: Duration = Duration::from_secs(10);

/// one counter read, at most
#[cfg(target_os = "linux")]
const COUNTER_TIMEOUT: Duration = Duration::from_secs(5);

/// how long the reader may pass nothing on while the counters say the
/// kernel sent it messages
#[cfg(any(target_os = "linux", test))]
const STALL_AFTER: Duration = Duration::from_secs(5);

/// how long the counters may stay unreadable before the watchdog gives up
/// on telling, and stops the VM
#[cfg(any(target_os = "linux", test))]
const BLIND_AFTER: Duration = Duration::from_secs(30);

struct Live {
    id: String,
    mode: Mode,
    platform: Platform,
    started_unix: u64,
    coll: Arc<Mutex<Option<Collector>>>,
    /// what the producer itself said was lost, in the collector's lost.
    /// the linux watchdog's
    #[cfg_attr(target_os = "macos", allow(dead_code))]
    said: Arc<AtomicU64>,
    last: Arc<Mutex<Instant>>,
    stopping: Arc<AtomicBool>,
    died: Arc<AtomicBool>,
    /// the watchdog stopped the VM, and why
    stalled: Arc<Mutex<Option<&'static str>>>,
    child: Option<Child>,
    thread: Option<JoinHandle<()>>,
    /// linux: the stall watchdog
    watch: Option<JoinHandle<()>>,
    /// linux: burner's dns for the VM, its log lines' thread, and whether it
    /// went away under a running VM
    gw: Option<Child>,
    gw_thread: Option<JoinHandle<()>>,
    gw_died: Arc<AtomicBool>,
    /// how the VM's dns goes, for the log
    dns_use: Option<crate::netlog::DnsUse>,
    /// --net fake: how https is answered
    fake_use: Option<crate::netlog::FakeUse>,
}

static LIVE: Mutex<Option<Live>> = Mutex::new(None);

/// whether the run prints netlog::RATE_NOTICE as it happens: not with
/// --log none, which asks for none of burner's lines about the network
static NOTICES: AtomicBool = AtomicBool::new(true);

pub(super) fn notices(on: bool) {
    NOTICES.store(on, Ordering::SeqCst);
}

/// the rate notice, once, when the collector has one to give. this runs with
/// the collector's lock held, so it only queues the line: a thread of its own
/// writes it. a stderr that blocks stalls that thread and nothing else, and a
/// queue that is full drops the line (there is one notice a run)
fn notice(c: &mut Collector) {
    if c.rate_notice() && NOTICES.load(Ordering::SeqCst) {
        static OUT: OnceLock<SyncSender<&'static str>> = OnceLock::new();
        let tx = OUT.get_or_init(|| {
            let (tx, rx) = sync_channel(NOTICE_QUEUE);
            std::thread::spawn(move || write_notices(rx, &mut std::io::stderr()));
            tx
        });
        let _ = tx.try_send(crate::netlog::RATE_NOTICE);
    }
}

/// how many notices wait for the writer
const NOTICE_QUEUE: usize = 4;

/// write what comes in, a line each, until the sender is gone. an error on
/// the sink ends nothing: the notice is a courtesy, the run goes on
fn write_notices(rx: Receiver<&'static str>, out: &mut impl std::io::Write) {
    for line in rx {
        let _ = writeln!(out, "{line}");
    }
}

/// `--net fake` for a run: the run's own CA (stream-x.md 2.7), held here
/// for the process that answers the guest's tls, and its cert for the job.
/// a shell gets it on its job disk, which only a protocol 3 init reads, so
/// a shell on an older image shows https names only, as with fake=sni.
/// None for anything else. it's made before the run queues for a slot, so
/// it's good for the longest wait as well as the run's time limit
pub(super) fn make_ca(id: &str, p: &super::plan::Plan) -> anyhow::Result<Option<String>> {
    if !wants_ca(p.net, p.shell, p.proto) {
        return Ok(None);
    }
    let good_for = p.ttl.saturating_add(p.wait_secs);
    let m = crate::fakenet::ca::no_dumps()
        .map_err(anyhow::Error::from)
        .and_then(|()| crate::fakenet::ca::make(id, good_for))
        .map_err(|e| {
            super::exit(
                crate::exit::EXIT_SANDBOX,
                crate::json::Kind::Net,
                format!("the run's CA couldn't be made: {e:#}"),
            )
        })?;
    let pem = m.pem.clone();
    crate::fakenet::ca::hold(m);
    Ok(Some(pem))
}

/// the guest protocol whose init installs the run's CA itself, as root
/// before the job or the login shell (a run's from its job tar, a shell's
/// from its job disk). older images get run.sh's prologue, shells nothing
pub(super) const INIT_CA_PROTO: u32 = super::GUEST_PROTO;

/// whether a run gets the run's CA: --net fake, and for a shell an init
/// that installs it
pub(super) fn wants_ca(net: Mode, shell: bool, proto: u32) -> bool {
    net == Mode::Fake && (!shell || proto >= INIT_CA_PROTO)
}

/// what stopping the VM from a thread of the log needs: the config for the
/// ledger and the network, and the run's slot
#[cfg(target_os = "linux")]
#[derive(Clone)]
struct Stopper {
    cfg: Config,
    slot: u32,
}

#[cfg(target_os = "linux")]
static STOPPER: Mutex<Option<Stopper>> = Mutex::new(None);

/// how far stopping a VM got
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, PartialEq)]
enum Stopped {
    /// everything in its cgroup was signalled
    Killed,
    /// that could not be confirmed, so its network was taken away
    NetDropped,
    /// neither: it may be running, networked, until the reaper gets to it
    Unconfirmed,
}

/// stop a VM whose log or watch failed: mark it cancelled first (the run's own
/// loop then stops it and its direct child), then kill its cgroup, and when
/// that cannot be confirmed take its network away, so nothing that keeps
/// running has one nobody records
#[cfg(any(target_os = "linux", test))]
fn stop_with(
    cancel: impl FnOnce(),
    kill: impl FnOnce() -> bool,
    drop_net: impl FnOnce() -> bool,
) -> Stopped {
    cancel();
    if kill() {
        Stopped::Killed
    } else if drop_net() {
        Stopped::NetDropped
    } else {
        Stopped::Unconfirmed
    }
}

#[cfg(target_os = "linux")]
fn stop_vm(id: &str) -> Stopped {
    let st = STOPPER.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let got = stop_with(
        || {
            if let Some(s) = &st
                && let Ok(led) = crate::ledger::Ledger::open(&s.cfg.paths.state)
            {
                let _ = led.update(id, |x| x.cancel = true);
            }
        },
        || super::admin::kill_cgroup(id),
        || {
            st.as_ref()
                .is_some_and(|s| crate::net::tap_down_for(&s.cfg, s.slot, id))
        },
    );
    match got {
        Stopped::Killed => {}
        Stopped::NetDropped => super::admin::log_line(&format!(
            "{id}: couldn't confirm the VM stopped, its network was taken away"
        )),
        Stopped::Unconfirmed => super::admin::log_line(&format!(
            "{id}: couldn't confirm the VM stopped or take its network away, the reaper retries"
        )),
    }
    got
}

/// a producer's pipe ended: unless the run is closing it down, that is a
/// failure under a running VM, and the VM is stopped
#[cfg(any(target_os = "linux", test))]
fn producer_gone(stopping: &AtomicBool, died: &AtomicBool, stop: impl FnOnce()) {
    if !stopping.load(Ordering::SeqCst) {
        died.store(true, Ordering::SeqCst);
        stop();
    }
}

fn live<T>(f: impl FnOnce(&mut Option<Live>) -> T) -> T {
    let mut g = LIVE.lock().unwrap_or_else(|e| e.into_inner());
    f(&mut g)
}

/// read a producer's lines into the collector until it closes. lines past
/// the cap are skipped to their end and counted
fn pump(
    src: impl Read,
    coll: Arc<Mutex<Option<Collector>>>,
    said: Arc<AtomicU64>,
    last: Arc<Mutex<Instant>>,
    ready: Arc<AtomicBool>,
    on_eof: impl FnOnce(),
) {
    pump_as(src, coll, said, last, ready, on_eof, false)
}

/// pump, for the gateway process when `gateway`: only its own kinds of
/// line count, see Collector::take_gateway
fn pump_as(
    src: impl Read,
    coll: Arc<Mutex<Option<Collector>>>,
    said: Arc<AtomicU64>,
    last: Arc<Mutex<Instant>>,
    ready: Arc<AtomicBool>,
    on_eof: impl FnOnce(),
    gateway: bool,
) {
    let mut r = BufReader::with_capacity(64 << 10, src);
    let mut buf = Vec::with_capacity(LINE_CAP + 1);
    loop {
        buf.clear();
        match (&mut r)
            .take(LINE_CAP as u64 + 1)
            .read_until(b'\n', &mut buf)
        {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        let now = Instant::now();
        *last.lock().unwrap_or_else(|e| e.into_inner()) = now;
        // the reader says it's in its sandbox and reading, once, first
        if buf == READY.as_bytes() && !ready.swap(true, Ordering::SeqCst) {
            continue;
        }
        let mut g = coll.lock().unwrap_or_else(|e| e.into_inner());
        let Some(c) = g.as_mut() else { continue };
        if buf.last() != Some(&b'\n') {
            c.invalid += 1;
            // the gateway's lines have no counter behind them: one cut off
            // is a record lost
            if gateway {
                c.gateway_lost = c.gateway_lost.saturating_add(1);
            }
            drop(g);
            // the rest of an overlong line
            let mut skip = Vec::new();
            loop {
                skip.clear();
                match (&mut r).take(64 << 10).read_until(b'\n', &mut skip) {
                    Ok(0) | Err(_) => break,
                    Ok(_) if skip.last() == Some(&b'\n') => break,
                    Ok(_) => {}
                }
            }
            continue;
        }
        match std::str::from_utf8(&buf[..buf.len() - 1]) {
            Ok(s) => {
                let lost = c.lost;
                if gateway {
                    c.take_gateway(s, now);
                    notice(c);
                    continue;
                }
                c.take(s, now);
                notice(c);
                // what the producer says itself was lost, kept apart from
                // the gaps in nflog's numbering, under the collector's lock
                if s.starts_with(LOST_LINE) {
                    said.fetch_add(c.lost.saturating_sub(lost), Ordering::SeqCst);
                }
            }
            Err(_) => c.invalid += 1,
        }
    }
    on_eof();
}

/// how a producer's own word on lost messages starts
const LOST_LINE: &str = "{\"k\":\"lost\"";

/// what the reader has passed on: the messages the counters count. other
/// lines (ready, junk, a packet from the wrong address, what it says was
/// lost) don't count as keeping up. when nflog drops messages the reader
/// still reads the ones that filled its socket, so it passes those on
#[cfg(any(target_os = "linux", test))]
fn passed_on(c: &Collector) -> u64 {
    c.tries_seen
        .saturating_add(c.up_seen)
        .saturating_add(c.down_seen)
}

/// linux: whether a process is stopped (SIGSTOP, or held by a tracer). a
/// stopped reader passes nothing on, whether or not the VM sends anything
#[cfg(target_os = "linux")]
fn stopped(pid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .ok()
        .is_some_and(|s| stat_stopped(&s))
}

/// the state in a /proc/PID/stat line, after the name in parens (which
/// can hold anything, parens and spaces too)
#[cfg(any(target_os = "linux", test))]
fn stat_stopped(stat: &str) -> bool {
    stat.rsplit_once(')')
        .and_then(|(_, rest)| rest.split_whitespace().next())
        .is_some_and(|st| st == "T" || st == "t")
}

/// what the reader had done at one moment
#[cfg(any(target_os = "linux", test))]
#[derive(Clone, Copy, Default)]
struct Seen {
    /// messages passed on
    passed: u64,
    /// messages lost by the gaps in nflog's numbering: exact, and only
    /// ever messages sent before the one that showed the gap
    gaps: u64,
    /// everything said lost, its own overflow notes too, which say one
    /// whatever was dropped and can be the same message as a gap
    lost: u64,
}

#[cfg(target_os = "linux")]
fn seen(c: &Collector, said: &AtomicU64) -> Seen {
    Seen {
        passed: passed_on(c),
        gaps: c.lost.saturating_sub(said.load(Ordering::SeqCst)),
        lost: c.lost,
    }
}

#[cfg(any(target_os = "linux", test))]
#[derive(Debug, PartialEq)]
enum Health {
    Fine,
    Stalled,
    Blind,
}

/// a slot's log counters, read in this order
#[cfg(any(target_os = "linux", test))]
#[derive(Clone, Copy, Default)]
struct Counts {
    /// attempts past the itemization limit, which get no message
    over: u64,
    /// every new attempt
    tries: u64,
    /// let-out messages
    up: u64,
    /// reply messages
    down: u64,
    /// the handle of the table they're in. the kernel never gives a table
    /// handle out twice. a reload goes in place and keeps the table, so a
    /// new handle means the table was made again (net down and up, which
    /// stops the VMs first, or an older burner's table replaced) and these
    /// are new counters
    table: u64,
}

#[cfg(any(target_os = "linux", test))]
impl Counts {
    /// the messages the kernel sent the reader
    fn sent(self) -> i128 {
        i128::from(self.tries) - i128::from(self.over) + i128::from(self.up) + i128::from(self.down)
    }

    /// not the counters `before` read: the table was made again, or one
    /// went down
    fn reset_since(self, before: Counts) -> bool {
        self.table != before.table
            || self.tries < before.tries
            || self.over < before.over
            || self.up < before.up
            || self.down < before.down
    }
}

/// the stall watchdog's view between two reads of the counters
#[cfg(any(target_os = "linux", test))]
struct Watch {
    /// the counters at the last good read
    counts: Counts,
    /// what the reader had done just before that read started
    before: Seen,
    /// and once it was done
    after: Seen,
    /// messages sent that the reader hadn't passed on by then
    owed: i128,
    /// when that read started
    at: Instant,
    /// since when messages have been owed with nothing passed on
    quiet_since: Option<Instant>,
}

#[cfg(any(target_os = "linux", test))]
impl Watch {
    /// from a read before the VM started, so every message after it is
    /// the VM's
    fn new(now: Instant, counts: Counts, seen: Seen) -> Watch {
        Watch {
            counts,
            before: seen,
            after: seen,
            owed: 0,
            at: now,
            quiet_since: None,
        }
    }

    /// one read that started at `now`, with what the reader had done
    /// `before` it, the counters (None when they couldn't be read), and
    /// what it had done `after`.
    ///
    /// what's owed is what the counters say was sent less what was passed
    /// on or lost in a numbering gap before they were read, so it's never
    /// more than was really outstanding. a live reader passes each message
    /// on within milliseconds: owed with nothing at all passed on or said
    /// lost between two reads is a stall once it lasts STALL_AFTER.
    /// overflow notes don't come off what's owed, since they don't say how
    /// many, and an overflow with the last messages gone and nothing after
    /// looks just like a reader stuck right after one. that's stopped on
    /// purpose: its socket holds 4M, and the log rules' limits let a VM
    /// fill that in no less than tens of seconds, so a reader that overflows
    /// wasn't reading, and messages did go unrecorded. a filter reload
    /// goes in place and keeps the counters, so across one this is the
    /// plain difference like any other read. only a table made again
    /// starts them from zero: what they say then was all sent since the
    /// last read, and what was sent between the last read and that is
    /// only in the counters it threw away. what was owed before stays
    /// owed, even the bit the last read may have said too many (over-limit
    /// attempts between its two lists) that the next read would have taken
    /// back: which part that was can't be told, so it fails closed
    fn tick(&mut self, now: Instant, before: Seen, counts: Option<Counts>, after: Seen) -> Health {
        let Some(c) = counts else {
            if now.duration_since(self.at) >= BLIND_AFTER {
                return Health::Blind;
            }
            return self.health(now);
        };
        let sent = if c.reset_since(self.counts) {
            c.sent()
        } else {
            c.sent() - self.counts.sent()
        };
        let done = i128::from(before.passed.saturating_sub(self.before.passed))
            + i128::from(before.gaps.saturating_sub(self.before.gaps));
        self.owed = (self.owed + sent - done).max(0);
        let moved = after.passed > self.after.passed || after.lost > self.after.lost;
        if self.owed > 0 && !moved {
            self.quiet_since.get_or_insert(now);
        } else {
            self.quiet_since = None;
        }
        (self.counts, self.before, self.after, self.at) = (c, before, after, now);
        self.health(now)
    }

    fn health(&self, now: Instant) -> Health {
        match self.quiet_since {
            Some(t) if now.duration_since(t) >= STALL_AFTER => Health::Stalled,
            _ => Health::Fine,
        }
    }
}

/// linux: the slot's log counters, None when they can't be read in
/// COUNTER_TIMEOUT. the over-limit count comes from one list and the rest
/// from the next, so it's read before the attempts and traffic between can
/// only make what was sent look more, never fewer (the next read takes it
/// back). each list is one ruleset generation, nft starts over when the
/// ruleset changes under it. a reload between the two keeps the counters;
/// a table made again shows as another handle (or a count that went down):
/// then it reads again, so a sample never mixes an old count with a new one
#[cfg(target_os = "linux")]
fn live_counts(tap: &str) -> Option<Counts> {
    let mut first = list_counts(tap)?;
    for _ in 0..3 {
        let next = list_counts(tap)?;
        if let Some(c) = combine(first, next) {
            return Some(c);
        }
        first = next;
    }
    None
}

/// over from the first list, the rest from the second. None when they
/// aren't the same counters
#[cfg(any(target_os = "linux", test))]
fn combine(first: Counts, next: Counts) -> Option<Counts> {
    (!next.reset_since(first)).then_some(Counts {
        over: first.over,
        ..next
    })
}

/// linux: burner's table, its handle and the slot's four counters, from one
/// `nft -j list table`, which is one snapshot of the ruleset. not `nft -j -f`
/// with two lists: nft before 1.1 prints nothing for that and exits 0
#[cfg(target_os = "linux")]
fn list_counts(tap: &str) -> Option<Counts> {
    let out = crate::sys::run_timeout(
        std::process::Command::new("nft").args(["-j", "list", "table", "inet", crate::net::TABLE]),
        None,
        COUNTER_TIMEOUT,
    )
    .ok()?;
    if !out.status.success() {
        return None;
    }
    slot_counts(&out.stdout, tap)
}

/// the handle of table inet burner and the four counters named for `tap`,
/// from `nft -j` output (one json document, or several one per line). None
/// when any of them is missing
#[cfg(any(target_os = "linux", test))]
fn slot_counts(json: &[u8], tap: &str) -> Option<Counts> {
    let mut all: Vec<serde_json::Value> = Vec::new();
    for doc in serde_json::Deserializer::from_slice(json).into_iter::<serde_json::Value>() {
        all.extend(doc.ok()?["nftables"].as_array()?.iter().cloned());
    }
    let ours = |o: &serde_json::Value| o["family"] == "inet" && o["table"] == crate::net::TABLE;
    let table = all
        .iter()
        .filter_map(|o| o.get("table"))
        .find(|t| t["family"] == "inet" && t["name"] == crate::net::TABLE)?["handle"]
        .as_u64()?;
    let get = |c: &str| -> Option<u64> {
        let name = format!("{c}_{tap}");
        all.iter()
            .filter_map(|o| o.get("counter"))
            .find(|c| c["name"] == name.as_str() && ours(c))?["packets"]
            .as_u64()
    };
    Some(Counts {
        over: get("over")?,
        tries: get("n")?,
        up: get("up")?,
        down: get("down")?,
        table,
    })
}

/// ok(left) true before `deadline`, tried every `step`. `left` is what's
/// left of the deadline, so a probe can bound itself by it. one deadline for
/// the whole wait: a probe that answers true after it doesn't count
#[cfg(any(target_os = "linux", test))]
fn wait_until(
    deadline: Instant,
    step: Duration,
    now: impl Fn() -> Instant,
    sleep: impl Fn(Duration),
    mut ok: impl FnMut(Duration) -> bool,
) -> bool {
    loop {
        let left = deadline.saturating_duration_since(now());
        if left.is_zero() {
            return false;
        }
        let got = ok(left);
        let left = deadline.saturating_duration_since(now());
        if left.is_zero() {
            return false;
        }
        if got {
            return true;
        }
        sleep(step.min(left));
    }
}

/// what the run says once the filter couldn't be put back, by how far
/// stopping the VM got: it only says stopped when it was
#[cfg(any(target_os = "linux", test))]
fn filter_gone_why(got: &Stopped) -> &'static str {
    match got {
        Stopped::Killed => FILTER_GONE,
        Stopped::NetDropped => FILTER_GONE_NET,
        Stopped::Unconfirmed => FILTER_GONE_LOOSE,
    }
}

/// linux: whether burner's table is loaded, None when nft didn't answer in
/// `limit`
#[cfg(target_os = "linux")]
fn table_probe(limit: Duration) -> Option<bool> {
    crate::sys::run_timeout(
        std::process::Command::new("nft").args(["list", "table", "inet", crate::net::TABLE]),
        None,
        limit,
    )
    .ok()
    .map(|o| o.status.success())
}

/// linux: put a wiped filter back, and stop the VM if it isn't back one
/// deadline from now. this runs on a thread of its own, so the watchdog
/// keeps reading the reader's health meanwhile. the reload waits on net.lock
/// in a thread nobody waits for; the probes are cut off by what's left of
/// the deadline, and an answer after it is too late
#[cfg(target_os = "linux")]
fn repair(
    cfg: Config,
    id: String,
    stopping: Arc<AtomicBool>,
    stalled: Arc<Mutex<Option<&'static str>>>,
    busy: Arc<AtomicBool>,
) {
    let deadline = Instant::now() + REPAIR_BY;
    let reload = cfg.clone();
    std::thread::spawn(move || crate::net::check(&reload));
    let back = wait_until(
        deadline,
        Duration::from_millis(200),
        Instant::now,
        std::thread::sleep,
        |left| table_probe(left.min(COUNTER_TIMEOUT)) == Some(true),
    );
    if !back && !stopping.load(Ordering::SeqCst) {
        // never says "stopped" before it knows
        *stalled.lock().unwrap_or_else(|e| e.into_inner()) = Some(FILTER_GONE_LOOSE);
        let why = filter_gone_why(&stop_vm(&id));
        *stalled.lock().unwrap_or_else(|e| e.into_inner()) = Some(why);
        super::admin::log_line(&format!("{id}: {why}"));
    }
    busy.store(false, Ordering::SeqCst);
}

/// linux: every few seconds, the messages the slot's counters say the
/// kernel sent the reader. if more came and the reader passes nothing on
/// for STALL_AFTER, it's stopped (SIGSTOP) or stuck; if the counters can't
/// be read for BLIND_AFTER, nobody can tell. either way the VM is stopped,
/// as for a dead reader
#[cfg(target_os = "linux")]
fn watchdog(cfg: &Config, tap: &str, id: &str, mut w: Watch, l: &Watched) {
    let passed = || {
        l.coll
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|c| seen(c, &l.said))
    };
    let repairing = Arc::new(AtomicBool::new(false));
    loop {
        let until = Instant::now() + WATCH_EVERY;
        while Instant::now() < until {
            if l.stopping.load(Ordering::SeqCst) {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let now = Instant::now();
        let Some(before) = passed() else { return };
        let c = live_counts(tap);
        // the table is gone, wiped by another tool's `nft flush ruleset`: put
        // it back now, not at the reaper's next pass. on a thread of its own
        // with its own deadline, so this keeps watching the reader meanwhile
        if c.is_none()
            && !repairing.load(Ordering::SeqCst)
            && table_probe(COUNTER_TIMEOUT) == Some(false)
        {
            repairing.store(true, Ordering::SeqCst);
            let (cfg, id) = (cfg.clone(), id.to_string());
            let (stopping, stalled, busy) =
                (l.stopping.clone(), l.stalled.clone(), repairing.clone());
            std::thread::spawn(move || repair(cfg, id, stopping, stalled, busy));
        }
        let Some(after) = passed() else { return };
        if l.stopping.load(Ordering::SeqCst) {
            return;
        }
        let why = match w.tick(now, before, c, after) {
            _ if stopped(l.pid) => READER_STALLED,
            Health::Fine => continue,
            Health::Stalled => READER_STALLED,
            Health::Blind => COUNTS_UNREAD,
        };
        *l.stalled.lock().unwrap_or_else(|e| e.into_inner()) = Some(why);
        stop_vm(id);
        super::admin::log_line(&format!("{id}: {why}"));
        return;
    }
}

/// what the watchdog shares with the run
#[cfg(target_os = "linux")]
struct Watched {
    /// the reader's
    pid: u32,
    coll: Arc<Mutex<Option<Collector>>>,
    said: Arc<AtomicU64>,
    stopping: Arc<AtomicBool>,
    stalled: Arc<Mutex<Option<&'static str>>>,
}

/// linux, with the slot's tap just up and the VM not started yet: read its
/// counters for a starting point and start the watchdog. counters that
/// can't be read end the run here, no network without the watch
#[cfg(target_os = "linux")]
pub(super) fn watch_linux(cfg: &Config, tap: &str) -> anyhow::Result<()> {
    let Some((id, l)) = live(|l| {
        let l = l.as_ref()?;
        Some((
            l.id.clone(),
            Watched {
                pid: l.child.as_ref()?.id(),
                coll: l.coll.clone(),
                said: l.said.clone(),
                stopping: l.stopping.clone(),
                stalled: l.stalled.clone(),
            },
        ))
    }) else {
        return Ok(());
    };
    let now = Instant::now();
    let got = l
        .coll
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .map_or(Seen::default(), |c| seen(c, &l.said));
    let Some(start) = live_counts(tap) else {
        return Err(super::exit(
            crate::exit::EXIT_SANDBOX,
            crate::json::Kind::Net,
            "the network log's counters can't be read, no network without them",
        ));
    };
    let w = Watch::new(now, start, got);
    let tap = tap.to_string();
    let cfg = cfg.clone();
    let t = std::thread::spawn(move || watchdog(&cfg, &tap, &id, w, &l));
    live(|l| {
        if let Some(l) = l.as_mut() {
            l.watch = Some(t);
        }
    });
    Ok(())
}

/// a pipe holding `secret` and nothing more: its read end, the write end
/// closed so the reader sees the end of it
#[cfg(target_os = "linux")]
fn key_pipe(secret: &[u8]) -> std::io::Result<std::os::fd::OwnedFd> {
    use std::io::Write;
    use std::os::fd::AsRawFd;
    let (r, w) = crate::sys::pipe()?;
    // the reader isn't there yet, so the whole of it has to fit: a pipe can
    // be smaller than the default (a user over its pipe pages gets one page)
    let cap = |cmd| {
        // SAFETY: fcntl on a pipe we own, with no pointer argument
        unsafe { libc::fcntl(w.as_raw_fd(), cmd) }
    };
    if usize::try_from(cap(libc::F_GETPIPE_SZ)).unwrap_or(0) < secret.len() {
        // SAFETY: as above, the size is the argument
        let n = unsafe {
            libc::fcntl(
                w.as_raw_fd(),
                libc::F_SETPIPE_SZ,
                libc::c_int::try_from(secret.len()).unwrap_or(libc::c_int::MAX),
            )
        };
        if usize::try_from(n).unwrap_or(0) < secret.len() {
            return Err(std::io::Error::other("the pipe can't hold it"));
        }
    }
    std::fs::File::from(w).write_all(secret)?;
    Ok(r)
}

/// linux, as root, with the slot's tap up and its watch on, before the VM
/// starts: burner's dns for the VM. root makes its sockets (bound to the
/// slot's gateway address and the tap, and one connected to each upstream)
/// and starts `burner __gateway` on them under the VM's gateway uid, its
/// lines folded into the same log as the reader's. one that never says it's
/// ready ends the run here; one that dies later stops the VM. with the
/// run's CA (`--net fake` for a run), its key goes down a pipe to the
/// gateway once, and this process keeps no copy
#[cfg(target_os = "linux")]
pub(super) fn start_gateway(
    cfg: &Config,
    id: &str,
    s: &crate::net::Slot,
    mode: Mode,
    vm_uid: u32,
) -> anyhow::Result<()> {
    use std::os::fd::AsRawFd;
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};

    use anyhow::Context;

    let no_dns = |why: String| {
        super::exit(
            crate::exit::EXIT_SANDBOX,
            crate::json::Kind::Net,
            format!("burner's dns didn't start, no network without it ({why})"),
        )
    };
    // fake mode asks nobody
    let ups = if mode.fake() {
        Vec::new()
    } else {
        crate::net::dns_upstreams(cfg).map_err(|e| {
            super::exit(
                crate::exit::EXIT_SANDBOX,
                crate::json::Kind::Net,
                format!("{e:#}"),
            )
        })?
    };
    let gu = cfg
        .helper_uid(vm_uid, crate::config::Helper::Gateway)
        .context("the VM's uid is outside jail.uid_base's range")?;
    let ca = if mode == Mode::Fake {
        crate::fakenet::ca::take()
    } else {
        None
    };
    let ca = ca.as_ref();
    let mut socks = gateway_sockets(s, &ups, mode.fake()).map_err(|e| no_dns(e.to_string()))?;
    // what an answer may not hold an address in: the firewall's own list,
    // as it is now
    if !mode.fake() {
        let nets = crate::net::blocked(cfg).map_err(|e| no_dns(format!("{e:#}")))?;
        let text = nets.join("\n");
        if text.len() > crate::gateway::BLOCKED_MAX {
            return Err(no_dns("more blocked ranges than it can be told".into()));
        }
        socks.push((
            key_pipe(text.as_bytes()).map_err(|e| no_dns(e.to_string()))?,
            crate::gateway::BLOCKED,
        ));
    }
    if let Some(ca) = ca {
        socks.push((
            key_pipe(&ca.secret).map_err(|e| no_dns(e.to_string()))?,
            crate::gateway::KEY,
        ));
    }
    // the tls a fake run's gateway answers: with the CA, or the name only
    let word = match (mode.fake(), ca.is_some()) {
        (true, true) => "fake",
        (true, false) => "fake=sni",
        _ => mode.name(),
    };
    // staged above 10 so moving them to 3 to 8 can't clobber each other
    let staged: Vec<(std::os::fd::OwnedFd, i32)> = socks
        .iter()
        .map(|(f, to)| crate::sys::dup_above(f.as_raw_fd(), 10).map(|f| (f, *to)))
        .collect::<std::io::Result<_>>()
        .map_err(|e| no_dns(e.to_string()))?;
    let raw: Vec<(i32, i32)> = staged.iter().map(|(f, to)| (f.as_raw_fd(), *to)).collect();
    let parent = std::process::id() as libc::pid_t;
    let mut cmd = Command::new(crate::sys::self_exe());
    cmd.arg(crate::gateway::GATEWAY_ARG)
        .arg(s.guest.to_string())
        .arg(s.host.to_string())
        .arg(ups.len().to_string())
        .arg(word)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .env_clear()
        .current_dir("/")
        .uid(gu)
        .gid(gu);
    // not in burner's terminal group: a ctrl-c stops the run, not its log
    crate::sys::own_session(&mut cmd);
    // SAFETY: dup2, setrlimit, prctl and getppid only, all async-signal-safe
    unsafe {
        cmd.pre_exec(move || {
            // udp 53 at 3, its tcp listener 4, fake mode's at 5, upstreams
            // from 6, the CA's key at 7, the blocked
            // ranges at 9
            for &(fd, to) in &raw {
                crate::sys::dup_to(fd, to)?;
            }
            // nothing else gets through: an fd burner run was handed open
            // without close-on-exec (a connected socket from whoever started
            // it) would be one more socket a taken-over gateway could send on
            close_all_but(&raw)?;
            crate::sys::limit_child(&[
                (libc::RLIMIT_AS, 256 << 20),
                (libc::RLIMIT_NOFILE, 64),
                (libc::RLIMIT_NPROC, 0),
                (libc::RLIMIT_CORE, 0),
                (libc::RLIMIT_FSIZE, 0),
            ])?;
            // never outlives the run, even one killed with SIGKILL
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 || libc::getppid() != parent
            {
                return Err(std::io::Error::other("parent gone"));
            }
            Ok(())
        });
    }
    let mut child = crate::sys::spawn(&mut cmd).map_err(|e| no_dns(e.to_string()))?;
    drop((socks, staged));
    let out = child.stdout.take().context("the gateway's pipe")?;
    let Some((coll, last, stopping)) = live(|l| {
        l.as_ref()
            .map(|l| (l.coll.clone(), l.last.clone(), l.stopping.clone()))
    }) else {
        let _ = child.kill();
        let _ = child.wait();
        anyhow::bail!("the network log isn't running");
    };
    let died = Arc::new(AtomicBool::new(false));
    let ready = Arc::new(AtomicBool::new(false));
    let thread = {
        let (died, ready, stopping, id) = (
            died.clone(),
            ready.clone(),
            stopping.clone(),
            id.to_string(),
        );
        let said = Arc::new(AtomicU64::new(0));
        std::thread::spawn(move || {
            pump_as(
                out,
                coll,
                said,
                last,
                ready,
                || {
                    producer_gone(&stopping, &died, || {
                        stop_vm(&id);
                        super::admin::log_line(&format!("{id}: {GATEWAY_DIED}"));
                    })
                },
                true,
            )
        })
    };
    let until = Instant::now() + READY_WAIT;
    while !ready.load(Ordering::SeqCst) && !died.load(Ordering::SeqCst) && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(5));
    }
    let ok = ready.load(Ordering::SeqCst) && !died.load(Ordering::SeqCst);
    live(|l| {
        if let Some(l) = l.as_mut() {
            l.gw = Some(child);
            l.gw_thread = Some(thread);
            l.gw_died = died;
            l.dns_use = Some(crate::netlog::DnsUse {
                via: "burner".into(),
                source: if mode.fake() {
                    "fake".into()
                } else {
                    crate::net::dns_source(cfg).into()
                },
                upstreams: ups.iter().map(|u| u.to_string()).collect(),
            });
            l.fake_use = mode.fake().then(|| crate::netlog::FakeUse {
                tls: if ca.is_some() { "ca" } else { "sni" }.into(),
                ca_sha256: ca.map(|c| c.sha256.clone()),
            });
        }
    });
    if !ok {
        return Err(no_dns("it never said it was ready".into()));
    }
    Ok(())
}

/// in a forked child, after the dup2s: close every fd from 3 up but the
/// ones `kept` moved there. close_range where the kernel has it (5.9 and
/// up), else one close per fd up to the fd limit. async-signal-safe
#[cfg(target_os = "linux")]
fn close_all_but(kept: &[(i32, i32)]) -> std::io::Result<()> {
    let top = kept.iter().map(|&(_, to)| to).max().unwrap_or(2);
    // SAFETY: close and close_range only touch the child's fd table
    unsafe {
        for fd in 3..=top {
            if !kept.iter().any(|&(_, to)| to == fd) {
                libc::close(fd);
            }
        }
        let from = (top + 1) as libc::c_uint;
        if libc::syscall(libc::SYS_close_range, from, libc::c_uint::MAX, 0) != 0 {
            let mut r = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::getrlimit(libc::RLIMIT_NOFILE, &mut r) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            for fd in from as u64..r.rlim_cur.min(1 << 20) {
                libc::close(fd as i32);
            }
        }
    }
    Ok(())
}

/// the gateway's sockets: udp and a tcp listener on the slot's gateway
/// address port 53, each bound to the slot's tap so nothing that didn't come
/// in on it reaches them, then a udp socket connected to each upstream's 53
#[cfg(target_os = "linux")]
fn gateway_sockets(
    s: &crate::net::Slot,
    ups: &[std::net::IpAddr],
    fake: bool,
) -> std::io::Result<Vec<(std::os::fd::OwnedFd, i32)>> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    let sock = |family: i32, ty: i32| -> std::io::Result<OwnedFd> {
        // SAFETY: socket returns a fresh fd we then own
        let fd = unsafe { libc::socket(family, ty | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: fd is ours alone
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    };
    let check = |r: libc::c_int, what: &str| -> std::io::Result<()> {
        if r != 0 {
            let e = std::io::Error::last_os_error();
            return Err(std::io::Error::new(e.kind(), format!("{what}: {e}")));
        }
        Ok(())
    };
    let gw = |port: u16| libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: port.to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from_ne_bytes(s.host.octets()),
        },
        sin_zero: [0; 8],
    };
    let mut v = Vec::new();
    let mut listen = vec![(libc::SOCK_DGRAM, 53, 3), (libc::SOCK_STREAM, 53, 4)];
    if fake {
        listen.push((libc::SOCK_STREAM, crate::net::FAKE_PORT, 5));
    }
    for (ty, port, to) in listen {
        let gw = gw(port);
        let f = sock(libc::AF_INET, ty)?;
        let one: libc::c_int = 1;
        // SAFETY: setsockopt and bind with live locals of the right sizes
        unsafe {
            check(
                libc::setsockopt(
                    f.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_BINDTODEVICE,
                    s.tap.as_ptr().cast(),
                    s.tap.len() as u32,
                ),
                "binding to the tap",
            )?;
            check(
                libc::setsockopt(
                    f.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_REUSEADDR,
                    (&one as *const libc::c_int).cast(),
                    size_of::<libc::c_int>() as u32,
                ),
                "SO_REUSEADDR",
            )?;
            check(
                libc::bind(
                    f.as_raw_fd(),
                    (&gw as *const libc::sockaddr_in).cast(),
                    size_of::<libc::sockaddr_in>() as u32,
                ),
                "binding the gateway's port 53",
            )?;
            if ty == libc::SOCK_STREAM {
                check(libc::listen(f.as_raw_fd(), 64), "listening")?;
            }
        }
        v.push((f, to));
    }
    for ip in ups {
        let r = match ip {
            std::net::IpAddr::V4(a) => {
                let f = sock(libc::AF_INET, libc::SOCK_DGRAM)?;
                let sa = libc::sockaddr_in {
                    sin_family: libc::AF_INET as libc::sa_family_t,
                    sin_port: 53u16.to_be(),
                    sin_addr: libc::in_addr {
                        s_addr: u32::from_ne_bytes(a.octets()),
                    },
                    sin_zero: [0; 8],
                };
                // SAFETY: connect with a live address of its size
                let r = unsafe {
                    libc::connect(
                        f.as_raw_fd(),
                        (&sa as *const libc::sockaddr_in).cast(),
                        size_of::<libc::sockaddr_in>() as u32,
                    )
                };
                (r, f)
            }
            std::net::IpAddr::V6(a) => {
                let f = sock(libc::AF_INET6, libc::SOCK_DGRAM)?;
                // SAFETY: a zeroed sockaddr_in6 is valid, then filled in
                let mut sa: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
                sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                sa.sin6_port = 53u16.to_be();
                sa.sin6_addr.s6_addr = a.octets();
                // SAFETY: connect with a live address of its size
                let r = unsafe {
                    libc::connect(
                        f.as_raw_fd(),
                        (&sa as *const libc::sockaddr_in6).cast(),
                        size_of::<libc::sockaddr_in6>() as u32,
                    )
                };
                (r, f)
            }
        };
        check(r.0, &format!("connecting to {ip}:53"))?;
        let to = 6 + v.iter().filter(|(_, t)| *t >= 6).count() as i32;
        v.push((r.1, to));
    }
    Ok(v)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// linux, as root, before the slot's tap exists: bind the slot's nflog group,
/// start the reader under the VM's reader uid (`vm_uid` is the VM's own),
/// and fold what it says. any failure is the run's: no network without a log
#[cfg(target_os = "linux")]
pub(super) fn start_linux(
    cfg: &Config,
    id: &str,
    i: u32,
    mode: Mode,
    vm_uid: u32,
) -> anyhow::Result<()> {
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};

    use anyhow::Context;

    let s = crate::net::slot(cfg, i)?;
    *STOPPER.lock().unwrap_or_else(|e| e.into_inner()) = Some(Stopper {
        cfg: cfg.clone(),
        slot: i,
    });
    let model = Model::new(
        cfg,
        mode,
        Platform::Linux,
        crate::net::blocked_sources(cfg).context("the network log's view of this host")?,
    )
    .with_gateway(s.host);
    let ru = cfg
        .helper_uid(vm_uid, crate::config::Helper::Reader)
        .context("the VM's uid is outside jail.uid_base's range")?;
    let sock = crate::nflog::bind(crate::net::log_group(i)).context("the network log")?;
    let parent = std::process::id() as libc::pid_t;
    let mut cmd = Command::new(crate::sys::self_exe());
    cmd.arg(crate::nflog::READ_ARG)
        .stdin(Stdio::from(sock))
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .env_clear()
        .current_dir("/")
        .uid(ru)
        .gid(ru);
    crate::sys::own_session(&mut cmd);
    // SAFETY: setrlimit, prctl and getppid only, all async-signal-safe
    unsafe {
        cmd.pre_exec(move || {
            crate::sys::limit_child(&[
                (libc::RLIMIT_AS, 64 << 20),
                (libc::RLIMIT_NOFILE, 8),
                (libc::RLIMIT_NPROC, 0),
                (libc::RLIMIT_CORE, 0),
                (libc::RLIMIT_FSIZE, 0),
            ])?;
            // never outlives the run, even one killed with SIGKILL
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 || libc::getppid() != parent
            {
                return Err(std::io::Error::other("parent gone"));
            }
            Ok(())
        });
    }
    let mut child = crate::sys::spawn(&mut cmd).context("starting the network log reader")?;
    let out = child.stdout.take().context("the reader's pipe")?;
    let coll = Arc::new(Mutex::new(Some(Collector::new(
        model,
        s.guest,
        Instant::now(),
    ))));
    let last = Arc::new(Mutex::new(Instant::now()));
    let stopping = Arc::new(AtomicBool::new(false));
    let died = Arc::new(AtomicBool::new(false));
    let ready = Arc::new(AtomicBool::new(false));
    let said = Arc::new(AtomicU64::new(0));
    let thread = {
        let (coll, said, last, stopping, died, ready, id) = (
            coll.clone(),
            said.clone(),
            last.clone(),
            stopping.clone(),
            died.clone(),
            ready.clone(),
            id.to_string(),
        );
        std::thread::spawn(move || {
            pump(out, coll, said, last, ready, || {
                producer_gone(&stopping, &died, || {
                    stop_vm(&id);
                    super::admin::log_line(&format!("{id}: {READER_DIED}"));
                })
            })
        })
    };
    // no tap until the reader is in its sandbox and reading. one that dies
    // or never says so ends the run here
    let until = Instant::now() + READY_WAIT;
    while !ready.load(Ordering::SeqCst) && !died.load(Ordering::SeqCst) && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(5));
    }
    if !ready.load(Ordering::SeqCst) || died.load(Ordering::SeqCst) {
        stopping.store(true, Ordering::SeqCst);
        let _ = child.kill();
        let _ = child.wait();
        let _ = thread.join();
        return Err(super::exit(
            crate::exit::EXIT_SANDBOX,
            crate::json::Kind::Net,
            "the network log reader didn't start, no network without it",
        ));
    }
    live(|l| {
        *l = Some(Live {
            id: id.into(),
            mode,
            platform: Platform::Linux,
            started_unix: unix_now(),
            coll,
            said,
            last,
            stopping,
            died,
            stalled: Arc::new(Mutex::new(None)),
            child: Some(child),
            thread: Some(thread),
            watch: None,
            gw: None,
            gw_thread: None,
            gw_died: Arc::new(AtomicBool::new(false)),
            dns_use: None,
            fake_use: None,
        })
    });
    Ok(())
}

/// macOS: macnet writes to the other end of `events`. its going away isn't
/// the run's business, the network goes with it. `upstreams` is what macnet
/// is started with
#[cfg(target_os = "macos")]
pub(super) fn start_mac(
    cfg: &Config,
    id: &str,
    mode: Mode,
    guest: Ipv4Addr,
    events: std::os::fd::OwnedFd,
    blocked: Vec<crate::net::Blocked>,
    upstreams: &[Ipv4Addr],
) {
    // the slot's gateway is the address just below the guest's
    let gateway = Ipv4Addr::from(u32::from(guest).wrapping_sub(1));
    let model = Model::new(cfg, mode, Platform::Mac, blocked).with_gateway(gateway);
    let dns_use = Some(crate::netlog::DnsUse {
        via: "burner".into(),
        source: if mode.fake() {
            "fake"
        } else {
            crate::net::dns_source(cfg)
        }
        .into(),
        upstreams: upstreams.iter().map(|u| u.to_string()).collect(),
    });
    let sha = crate::fakenet::ca::held_sha256().filter(|_| mode == Mode::Fake);
    let fake_use = mode.fake().then(|| crate::netlog::FakeUse {
        tls: if sha.is_some() { "ca" } else { "sni" }.into(),
        ca_sha256: sha,
    });
    let coll = Arc::new(Mutex::new(Some(Collector::new(
        model,
        guest,
        Instant::now(),
    ))));
    let last = Arc::new(Mutex::new(Instant::now()));
    let said = Arc::new(AtomicU64::new(0));
    let thread = {
        let (coll, said, last) = (coll.clone(), said.clone(), last.clone());
        let f = std::fs::File::from(events);
        let ready = Arc::new(AtomicBool::new(false));
        std::thread::spawn(move || pump(f, coll, said, last, ready, || {}))
    };
    live(|l| {
        *l = Some(Live {
            id: id.into(),
            mode,
            platform: Platform::Mac,
            started_unix: unix_now(),
            coll,
            said,
            last,
            stopping: Arc::new(AtomicBool::new(true)),
            died: Arc::new(AtomicBool::new(false)),
            stalled: Arc::new(Mutex::new(None)),
            child: None,
            thread: Some(thread),
            watch: None,
            gw: None,
            gw_thread: None,
            gw_died: Arc::new(AtomicBool::new(false)),
            dns_use,
            fake_use,
        })
    });
}

/// macOS: wait until macnet has closed its end of the log's pipe, which it
/// does right after its last line, or until `until`
#[cfg(target_os = "macos")]
pub(super) fn net_closed(until: Instant) {
    let open = || {
        live(|l| {
            l.as_ref()
                .and_then(|l| l.thread.as_ref())
                .is_some_and(|t| !t.is_finished())
        })
    };
    while open() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// the VM is gone: let the last messages in (the reader flushes every 10 ms),
/// then stop the reader, so it never overlaps the result parser
pub(super) fn stop() {
    let Some((last, stopping)) = live(|l| l.as_ref().map(|l| (l.last.clone(), l.stopping.clone())))
    else {
        return;
    };
    if stopping.swap(true, Ordering::SeqCst) {
        return;
    }
    let until = Instant::now() + Duration::from_millis(300);
    while Instant::now() < until {
        let quiet = last
            .lock()
            .map(|t| t.elapsed() > Duration::from_millis(50))
            .unwrap_or(true);
        if quiet {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    // the gateway says what its caught connections were in the middle of
    // and ends on its own; one that doesn't in time is killed below, and
    // what it didn't say leaves the log incomplete (the collector counts
    // connections whose end never came)
    let gw = live(|l| {
        l.as_ref().and_then(|l| {
            let pid = l.gw.as_ref()?.id();
            Some((pid, l.gw_thread.as_ref().map(|t| t.is_finished())))
        })
    });
    if let Some((pid, Some(false))) = gw {
        // SAFETY: plain kill(2) of our own child, not yet waited for
        unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
        let until = Instant::now() + Duration::from_secs(1);
        let done = || {
            live(|l| {
                l.as_ref()
                    .and_then(|l| l.gw_thread.as_ref())
                    .is_none_or(|t| t.is_finished())
            })
        };
        while !done() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    live(|l| {
        let Some(l) = l.as_mut() else { return };
        for c in [l.child.as_mut(), l.gw.as_mut()].into_iter().flatten() {
            let _ = c.kill();
            let _ = c.wait();
        }
    });
}

#[cfg(target_os = "linux")]
/// linux, at each step of starting the VM: a reader that's gone by now
/// cancels the launch. after the VMM is in its cgroup, a death kills it there
pub(super) fn alive() -> anyhow::Result<()> {
    if let Some(why) = died() {
        return Err(super::exit(
            crate::exit::EXIT_SANDBOX,
            crate::json::Kind::Net,
            why,
        ));
    }
    Ok(())
}

/// whether the reader died or stalled under a running VM, and what the
/// run says about it
pub(super) fn died() -> Option<&'static str> {
    live(|l| {
        let l = l.as_ref()?;
        if l.died.load(Ordering::SeqCst) {
            Some(READER_DIED)
        } else if l.gw_died.load(Ordering::SeqCst) {
            Some(GATEWAY_DIED)
        } else {
            *l.stalled.lock().unwrap_or_else(|e| e.into_inner())
        }
    })
}

/// what --log prints after a run, each line to go after "burner: "
pub(super) fn words(log: &NetLog, mode: super::plan::LogMode) -> Vec<String> {
    use super::plan::LogMode;
    match mode {
        LogMode::None => Vec::new(),
        LogMode::Summary => crate::netlog::summary_lines(log),
        LogMode::Full => {
            let t = crate::netlog::table(log);
            let mut lines = t.lines();
            let head = lines.next().unwrap_or_default().to_string();
            std::iter::once(format!("{head} (burner log {})", log.id))
                .chain(lines.map(str::to_string))
                .collect()
        }
    }
}

/// the netcount file teardown wrote
fn counts(cfg: &Config, id: &str) -> Option<crate::netlog::NetCounts> {
    let path = cfg.paths.state.join("netcount").join(id);
    let text = std::fs::read_to_string(&path).ok();
    let _ = std::fs::remove_file(&path);
    let v: serde_json::Value = serde_json::from_str(&text?).ok()?;
    Some(crate::netlog::NetCounts {
        tries: v["tries"].as_u64()?,
        over: v["over"].as_u64()?,
        up: v["up"].as_u64()?,
        down: v["down"].as_u64()?,
    })
}

/// after teardown: the run's log, whole. None for a run without a network
pub(super) fn finish(cfg: &Config) -> Option<NetLog> {
    stop();
    #[cfg(target_os = "linux")]
    STOPPER.lock().unwrap_or_else(|e| e.into_inner()).take();
    let mut l = live(|l| l.take())?;
    for t in [l.thread.take(), l.watch.take(), l.gw_thread.take()]
        .into_iter()
        .flatten()
    {
        let _ = t.join();
    }
    let c = l.coll.lock().unwrap_or_else(|e| e.into_inner()).take()?;
    let check = match l.platform {
        Platform::Linux => crate::netlog::Check::Linux(counts(cfg, &l.id)),
        Platform::Mac => crate::netlog::Check::Mac(c.saw_counts),
    };
    let owner = super::admin::caller_uid().parse().ok();
    let platform = match l.platform {
        Platform::Linux => "linux",
        Platform::Mac => "macos",
    };
    // linux: the gateway's end line says it read and said everything
    // still queued when the run ended. without it (killed, or past its
    // second) some of that may never have come
    let gw_unsaid = l.gw.is_some() && !c.gateway_end;
    let mut log = c.finish(
        &l.id,
        l.mode.name(),
        platform,
        owner,
        l.started_unix,
        Instant::now(),
        check,
    );
    if gw_unsaid {
        log.complete = false;
    }
    log.dns = l.dns_use.take();
    log.fake = l.fake_use.take();
    Some(log)
}

/// a run's network log with `child` as its reader, for tests of what ends it
#[cfg(test)]
pub(super) fn test_live(child: Child) {
    let cfg = Config::default();
    let model = Model::new(&cfg, Mode::Web, Platform::Linux, Vec::new());
    let guest = std::net::Ipv4Addr::new(172, 29, 217, 2);
    let coll = Collector::new(model, guest, Instant::now());
    live(|l| {
        *l = Some(Live {
            id: "test".into(),
            mode: Mode::Web,
            platform: Platform::Linux,
            started_unix: 0,
            coll: Arc::new(Mutex::new(Some(coll))),
            said: Arc::new(AtomicU64::new(0)),
            last: Arc::new(Mutex::new(Instant::now())),
            stopping: Arc::new(AtomicBool::new(false)),
            died: Arc::new(AtomicBool::new(false)),
            stalled: Arc::new(Mutex::new(None)),
            child: Some(child),
            thread: None,
            watch: None,
            gw: None,
            gw_thread: None,
            gw_died: Arc::new(AtomicBool::new(false)),
            dns_use: None,
            fake_use: None,
        })
    });
}

/// what `test_live` left, its reader taken out
#[cfg(test)]
pub(super) fn test_take() -> Option<Child> {
    live(|l| l.take()).and_then(|mut l| l.child.take())
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    #[test]
    fn a_secret_bigger_than_a_default_pipe_doesnt_wait_for_a_reader() {
        use std::io::Read;
        let secret = vec![b'k'; 70_000];
        let (tx, rx) = std::sync::mpsc::channel();
        let s = secret.clone();
        std::thread::spawn(move || {
            let _ = tx.send(super::key_pipe(&s));
        });
        let r = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("key_pipe waited for a reader that isn't there")
            .unwrap();
        let mut got = Vec::new();
        std::fs::File::from(r).read_to_end(&mut got).unwrap();
        assert_eq!(got, secret);
    }

    use super::*;
    use std::net::Ipv4Addr;

    /// a clock the test moves: sleeping and slow probes advance it
    fn fake_clock() -> (Instant, std::rc::Rc<std::cell::Cell<Duration>>) {
        (
            Instant::now(),
            std::rc::Rc::new(std::cell::Cell::new(Duration::ZERO)),
        )
    }

    #[test]
    fn wait_until_gives_up_at_the_deadline() {
        let (t0, at) = fake_clock();
        let now = || t0 + at.get();
        let sleep = |d: Duration| at.set(at.get() + d);
        let step = Duration::from_millis(200);
        let by = t0 + Duration::from_secs(10);
        assert!(!wait_until(by, step, now, sleep, |_| false));
        assert_eq!(at.get(), Duration::from_secs(10));
        at.set(Duration::ZERO);
        let mut n = 0;
        assert!(wait_until(by, step, now, sleep, |_| {
            n += 1;
            n == 3
        }));
        assert_eq!(n, 3);
    }

    /// a probe that blocks past the deadline and then says yes is late:
    /// the filter wasn't back in time, so the VM is stopped
    #[test]
    fn a_slow_probe_is_too_late() {
        let (t0, at) = fake_clock();
        let now = || t0 + at.get();
        let sleep = |d: Duration| at.set(at.get() + d);
        let by = t0 + Duration::from_secs(10);
        let mut asked = Vec::new();
        let back = wait_until(by, Duration::from_millis(200), now, sleep, |left| {
            asked.push(left);
            // nft answers after 30s, with the table there
            at.set(at.get() + Duration::from_secs(30));
            true
        });
        assert!(!back);
        // asked once, told the whole 10s it had, so it can cut itself off
        assert_eq!(asked, vec![Duration::from_secs(10)]);
    }

    /// each probe is told what's left, never more than the deadline
    #[test]
    fn probes_get_the_time_left() {
        let (t0, at) = fake_clock();
        let now = || t0 + at.get();
        let sleep = |d: Duration| at.set(at.get() + d);
        let by = t0 + Duration::from_secs(1);
        let mut lefts = Vec::new();
        let back = wait_until(by, Duration::from_millis(400), now, sleep, |left| {
            lefts.push(left);
            false
        });
        assert!(!back);
        assert_eq!(lefts, [1000, 600, 200].map(Duration::from_millis).to_vec());
    }

    #[test]
    fn a_failed_stop_is_not_called_a_stop() {
        assert!(filter_gone_why(&Stopped::Killed).ends_with("VM stopped"));
        for got in [Stopped::NetDropped, Stopped::Unconfirmed] {
            let why = filter_gone_why(&got);
            assert!(
                !why.ends_with("VM stopped") && why.contains("couldn't be confirmed stopped"),
                "{why}"
            );
        }
        assert!(filter_gone_why(&Stopped::NetDropped).contains("network was taken away"));
    }

    /// a run with --net fake gets the CA on any image, a shell only where
    /// init installs it, fake=sni and the rest never
    #[test]
    fn who_gets_the_ca() {
        assert!(wants_ca(Mode::Fake, false, 1));
        assert!(wants_ca(Mode::Fake, false, 2));
        assert!(!wants_ca(Mode::Fake, true, 1));
        assert!(wants_ca(Mode::Fake, true, INIT_CA_PROTO));
        for m in [Mode::None, Mode::FakeSni, Mode::Web, Mode::Open] {
            assert!(!wants_ca(m, false, 2) && !wants_ca(m, true, 2), "{m:?}");
        }
    }

    #[test]
    fn slot_counts_from_one_run() {
        let c = |name: &str, table: &str, n: u64| {
            format!(
                r#"{{"counter": {{"family": "inet", "name": "{name}", "table": "{table}", "handle": 9, "packets": {n}, "bytes": 0}}}}"#
            )
        };
        let t = |family: &str, name: &str, handle: u64| {
            format!(
                r#"{{"table": {{"family": "{family}", "name": "{name}", "handle": {handle}}}}}"#
            )
        };
        let list = |rows: Vec<String>| {
            format!(
                r#"{{"nftables": [{{"metainfo": {{"version": "1.1.3", "json_schema_version": 1}}}}, {}]}}"#,
                rows.join(", ")
            )
        };
        let tables = list(vec![
            t("ip", "burner", 5),
            t("inet", "burner", 391),
            t("ip", "nat", 1),
        ]);
        let counters = list(vec![
            c("n_bn1", "burner", 99),
            c("n_bn3", "other", 98),
            c("n_bn3", "burner", 7),
            c("over_bn3", "burner", 2),
            c("up_bn3", "burner", 3),
            c("down_bn3", "burner", 4),
        ]);
        // one document per line still reads
        let out = format!("{tables}\n{counters}\n");
        let got = slot_counts(out.as_bytes(), "bn3").unwrap();
        assert_eq!((got.tries, got.over, got.up, got.down), (7, 2, 3, 4));
        assert_eq!(got.table, 391);
        // no table handle, a counter missing, or nothing that parses: unread
        assert!(slot_counts(counters.as_bytes(), "bn3").is_none());
        let part = list(vec![c("n_bn3", "burner", 7), c("over_bn3", "burner", 2)]);
        assert!(slot_counts(format!("{tables}\n{part}").as_bytes(), "bn3").is_none());
        assert!(slot_counts(b"not json", "bn3").is_none());
    }

    #[test]
    fn counts_from_one_list_table() {
        // what `nft -j list table inet burner` prints on nft 1.0.9 (ubuntu
        // 24.04): one document, the table with its handle, then its counters
        // between chains and rules
        let t = crate::net::TABLE;
        let out = format!(
            r#"{{"nftables": [{{"metainfo": {{"version": "1.0.9", "release_name": "Old Doc Yak #3", "json_schema_version": 1}}}}, {{"table": {{"family": "inet", "name": "{t}", "handle": 12}}}}, {{"counter": {{"family": "inet", "name": "n_bn3", "table": "{t}", "handle": 1, "packets": 7, "bytes": 0}}}}, {{"counter": {{"family": "inet", "name": "over_bn3", "table": "{t}", "handle": 2, "packets": 2, "bytes": 0}}}}, {{"chain": {{"family": "inet", "table": "{t}", "name": "fwd", "handle": 3}}}}, {{"counter": {{"family": "inet", "name": "up_bn3", "table": "{t}", "handle": 4, "packets": 3, "bytes": 0}}}}, {{"counter": {{"family": "inet", "name": "down_bn3", "table": "{t}", "handle": 5, "packets": 4, "bytes": 0}}}}, {{"rule": {{"family": "inet", "table": "{t}", "chain": "fwd", "handle": 6, "expr": [{{"counter": "n_bn3"}}]}}}}]}}"#
        );
        let got = slot_counts(out.as_bytes(), "bn3").unwrap();
        assert_eq!(
            (got.tries, got.over, got.up, got.down, got.table),
            (7, 2, 3, 4, 12)
        );
        // and what `nft -j -f` with lists printed there: nothing
        assert!(slot_counts(b"", "bn3").is_none());
    }

    #[test]
    fn over_first_then_the_rest() {
        let table_gen = |table: u64, tries: u64, over: u64, up: u64| Counts {
            tries,
            over,
            up,
            table,
            ..Counts::default()
        };
        let c = |tries: u64, over: u64, up: u64| table_gen(1, tries, over, up);
        // 100 over-limit attempts between the two lists: over from the
        // first, so the sample says 100 more sent, never fewer
        let got = combine(c(100, 0, 5), c(200, 100, 5)).unwrap();
        assert_eq!((got.tries, got.over, got.up), (200, 0, 5));
        // the table made again between them: it has another handle, even
        // when every count went up, or a count went down. read again.
        // a reload in place between them is the same table, counting on
        assert!(combine(c(100, 0, 5), c(300, 50, 9)).is_some());
        assert!(combine(c(100, 0, 5), table_gen(2, 300, 50, 9)).is_none());
        assert!(combine(c(100, 0, 5), c(3, 0, 0)).is_none());

        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let p = |passed: u64| Seen {
            passed,
            gaps: 0,
            lost: 0,
        };
        // a reader that passed everything on: such a sample is owed for one
        // read, then the next read takes it back
        let mut w = Watch::new(t0, c(100, 0, 5), p(105));
        assert_eq!(w.tick(at(3), p(105), Some(got), p(105)), Health::Fine);
        assert_eq!(w.owed, 100);
        assert_eq!(
            w.tick(at(6), p(105), Some(c(200, 100, 5)), p(105)),
            Health::Fine
        );
        assert_eq!(w.owed, 0);
        assert!(
            (3..10)
                .all(|i| w.tick(at(3 * i), p(105), Some(c(200, 100, 5)), p(105)) == Health::Fine)
        );
        // the same with a reload before the read that would take it back:
        // it went in place, the counters ran on, so the next read takes it
        // back as if there'd been none
        let mut w = Watch::new(t0, c(100, 0, 5), p(105));
        w.tick(at(3), p(105), Some(got), p(105));
        assert_eq!(w.owed, 100);
        assert_eq!(
            w.tick(at(6), p(105), Some(c(200, 100, 5)), p(105)),
            Health::Fine
        );
        assert_eq!(w.owed, 0);
        assert!(
            (3..10)
                .all(|i| w.tick(at(3 * i), p(105), Some(c(200, 100, 5)), p(105)) == Health::Fine)
        );
        // the table made again there instead (net down and up, or an older
        // burner's table replaced): which part of what's owed that was
        // can't be told, so all of it stays owed and the VM is stopped.
        // fail closed
        let mut w = Watch::new(t0, c(100, 0, 5), p(105));
        w.tick(at(3), p(105), Some(got), p(105));
        w.tick(at(6), p(105), Some(table_gen(2, 0, 0, 0)), p(105));
        assert_eq!(w.owed, 100);
        assert_eq!(
            w.tick(at(9), p(105), Some(table_gen(2, 0, 0, 0)), p(105)),
            Health::Stalled
        );
        // debt owed by a stuck reader stays owed through a flood and the
        // table made again, and it's stopped
        let mut w = Watch::new(t0, c(0, 0, 0), p(0));
        w.tick(at(3), p(0), Some(c(10, 0, 0)), p(0));
        let flood = combine(c(10, 100, 0), c(110, 200, 0)).unwrap();
        w.tick(at(6), p(0), Some(flood), p(0));
        w.tick(at(7), p(0), Some(table_gen(2, 0, 0, 0)), p(0));
        assert_eq!(w.owed, 10);
        assert_eq!(
            w.tick(at(9), p(0), Some(table_gen(2, 0, 0, 0)), p(0)),
            Health::Stalled
        );
        // a table made again whose new counts passed the old ones, with the
        // same counter handles inside it: the table handle says it's new,
        // so what it says was all sent since. a reader that keeps up...
        // (passed on while the counters were read: off what's owed at the next)
        let mut w = Watch::new(t0, c(50, 40, 0), p(10));
        assert_eq!(
            w.tick(at(3), p(10), Some(table_gen(2, 200, 100, 0)), p(110)),
            Health::Fine
        );
        w.tick(at(6), p(110), Some(table_gen(2, 200, 100, 0)), p(110));
        assert_eq!(w.owed, 0);
        assert!((3..10).all(|i| w.tick(
            at(3 * i),
            p(110),
            Some(table_gen(2, 200, 100, 0)),
            p(110)
        ) == Health::Fine));
        // ...and one stuck through it is still caught
        let mut w = Watch::new(t0, c(50, 40, 0), p(10));
        assert_eq!(
            w.tick(at(3), p(10), Some(table_gen(2, 200, 100, 0)), p(10)),
            Health::Fine
        );
        assert_eq!(
            w.tick(at(6), p(10), Some(table_gen(2, 200, 100, 0)), p(10)),
            Health::Fine
        );
        assert_eq!(
            w.tick(at(9), p(10), Some(table_gen(2, 200, 100, 0)), p(10)),
            Health::Stalled
        );
        // a message passed on just before a reload and one sent just after
        // it are two messages, since the counters ran through the reload. a
        // reader stuck on the second is caught
        let mut w = Watch::new(t0, c(0, 0, 0), p(0));
        assert_eq!(w.tick(at(3), p(1), Some(c(1, 0, 0)), p(1)), Health::Fine);
        assert_eq!(w.tick(at(6), p(1), Some(c(2, 0, 0)), p(1)), Health::Fine);
        assert_eq!(w.tick(at(9), p(1), Some(c(2, 0, 0)), p(1)), Health::Fine);
        assert_eq!(
            w.tick(at(12), p(1), Some(c(2, 0, 0)), p(1)),
            Health::Stalled
        );
        // and a flood across a reload, with a reader that keeps up: the
        // counts run on, nothing is owed, it's never stopped
        let mut w = Watch::new(t0, c(0, 0, 0), p(0));
        assert!((1..20).all(|i| {
            let n = 300 * i;
            w.tick(at(3 * i), p(n - 100), Some(c(n, 0, 0)), p(n)) == Health::Fine
        }));
        assert_eq!(w.owed, 100);
        assert_eq!(
            w.tick(at(60), p(5700), Some(c(5700, 0, 0)), p(5700)),
            Health::Fine
        );
        assert_eq!(w.owed, 0);
    }

    #[test]
    fn stalls() {
        use Health::*;
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        // counters with `n` messages sent: attempts only, none over the limit
        let c = |n: u64| {
            Some(Counts {
                tries: n,
                ..Counts::default()
            })
        };
        // passed on, lost in numbering gaps, all said lost
        let s = |passed: u64, gaps: u64, lost: u64| Seen { passed, gaps, lost };
        let p = |passed: u64| s(passed, 0, 0);
        let new = |n: u64, passed: u64| {
            Watch::new(
                t0,
                Counts {
                    tries: n,
                    ..Counts::default()
                },
                p(passed),
            )
        };
        // a quiet VM: never
        let mut w = new(4, 4);
        assert!((1..20).all(|i| w.tick(at(3 * i), p(4), c(4), p(4)) == Fine));
        // a reader that keeps up, one message a read, each passed on just
        // after the counters were read
        let mut w = new(0, 0);
        assert!((1..20).all(|i| w.tick(at(3 * i), p(i - 1), c(i), p(i)) == Fine));
        // one attempt before the first read and nothing passed on: the
        // starting point came before the VM, so it's owed at 3, a stall at 9
        let mut w = new(0, 0);
        assert_eq!(w.tick(at(3), p(0), c(1), p(0)), Fine);
        assert_eq!(w.tick(at(6), p(0), c(1), p(0)), Fine);
        assert_eq!(w.tick(at(9), p(0), c(1), p(0)), Stalled);
        // two sent, one passed on, then it's stuck: owed from 6, stalled at 12
        let mut w = new(0, 0);
        assert_eq!(w.tick(at(3), p(0), c(2), p(1)), Fine);
        assert_eq!(w.tick(at(6), p(1), c(2), p(1)), Fine);
        assert_eq!(w.tick(at(9), p(1), c(2), p(1)), Fine);
        assert_eq!(w.tick(at(12), p(1), c(2), p(1)), Stalled);
        // one passed on a few ms after its read: owed for one read, not more
        let mut w = new(5, 5);
        assert_eq!(w.tick(at(3), p(5), c(6), p(5)), Fine);
        assert!((2..10).all(|i| w.tick(at(3 * i), p(6), c(6), p(6)) == Fine));
        // passed on between the counters' read and the end of it: before
        // didn't have it, after does, so nothing is owed after
        let mut w = new(5, 5);
        assert_eq!(w.tick(at(3), p(5), c(6), p(6)), Fine);
        assert!((2..10).all(|i| w.tick(at(3 * i), p(6), c(6), p(6)) == Fine));
        // lines that aren't messages don't count: passed_on stays put
        let mut w = new(0, 0);
        assert_eq!(w.tick(at(3), p(0), c(10), p(0)), Fine);
        assert_eq!(w.tick(at(6), p(0), c(20), p(0)), Fine);
        assert_eq!(w.tick(at(9), p(0), c(30), p(0)), Stalled);
        // nflog dropped 20, the numbering shows which: not owed
        let mut w = new(100, 100);
        assert_eq!(w.tick(at(3), p(100), c(140), s(120, 20, 21)), Fine);
        assert!((2..10).all(|i| w.tick(at(3 * i), s(120, 20, 21), c(140), s(120, 20, 21)) == Fine));
        // an overflow note and a gap for the same message, then stuck with
        // the last unread: the note doesn't come off, so the last is owed
        let mut w = new(0, 0);
        assert_eq!(w.tick(at(3), p(0), c(4), s(2, 1, 2)), Fine);
        assert_eq!(w.tick(at(6), s(2, 1, 2), c(4), s(2, 1, 2)), Fine);
        assert_eq!(w.tick(at(9), s(2, 1, 2), c(4), s(2, 1, 2)), Fine);
        assert_eq!(w.tick(at(12), s(2, 1, 2), c(4), s(2, 1, 2)), Stalled);
        // nflog dropped the last one, the reader said it overflowed, and
        // nothing came after to show the gap: a reader that fell that far
        // behind is stopped like a stuck one, on purpose
        let mut w = new(0, 0);
        assert_eq!(w.tick(at(3), p(0), c(2), s(1, 0, 1)), Fine);
        assert_eq!(w.tick(at(6), s(1, 0, 1), c(2), s(1, 0, 1)), Fine);
        assert_eq!(w.tick(at(9), s(1, 0, 1), c(2), s(1, 0, 1)), Fine);
        assert_eq!(w.tick(at(12), s(1, 0, 1), c(2), s(1, 0, 1)), Stalled);
        // a loss shown after the counters' read, of a message they didn't
        // have yet: it comes off at the next read, which has both
        let mut w = new(0, 0);
        assert_eq!(w.tick(at(3), p(0), c(0), s(1, 1, 1)), Fine);
        assert!((2..10).all(|i| w.tick(at(3 * i), s(1, 1, 1), c(2), s(1, 1, 1)) == Fine));
        // the table made again: the counters start over. the 3 since were
        // passed on
        let mut w = new(50, 50);
        assert_eq!(w.tick(at(3), p(50), c(3), p(53)), Fine);
        assert!((2..10).all(|i| w.tick(at(3 * i), p(53), c(3), p(53)) == Fine));
        // and when they weren't, that's owed like any other
        let mut w = new(50, 50);
        w.tick(at(3), p(50), c(3), p(50));
        w.tick(at(6), p(50), c(3), p(50));
        assert_eq!(w.tick(at(9), p(50), c(3), p(50)), Stalled);
        // a flood past the limit while the counters were read: over was read
        // first, so the sum came out high, with the reader busy. the next
        // read, with the flood over, takes it back
        let mut w = new(0, 0);
        let busy = Counts {
            tries: 1000,
            over: 400,
            ..Counts::default()
        };
        assert_eq!(w.tick(at(3), p(0), Some(busy), p(590)), Fine);
        let done = Counts {
            tries: 1000,
            over: 410,
            ..Counts::default()
        };
        assert!((2..10).all(|i| w.tick(at(3 * i), p(590), Some(done), p(590)) == Fine));
        // counters that can't be read: fine for a while, then nobody can tell
        let mut w = new(0, 0);
        assert!((1..10).all(|i| w.tick(at(3 * i), p(0), None, p(0)) == Fine));
        assert_eq!(w.tick(at(30), p(0), None, p(0)), Blind);
        // and a stall seen before they went unreadable still counts
        let mut w = new(0, 0);
        w.tick(at(3), p(0), c(1), p(0));
        assert_eq!(w.tick(at(6), p(0), None, p(0)), Fine);
        assert_eq!(w.tick(at(9), p(0), None, p(0)), Stalled);
    }

    #[test]
    fn passed_on_counts_messages_only() {
        let cfg = Config::default();
        let model = Model::new(&cfg, Mode::Web, Platform::Linux, Vec::new());
        let mut c = Collector::new(model, Ipv4Addr::new(172, 29, 217, 2), Instant::now());
        c.take("not a line", Instant::now());
        c.take("{\"k\":\"lost\",\"n\":3}", Instant::now());
        assert_eq!((passed_on(&c), c.lost, c.invalid), (0, 3, 1));
    }

    #[test]
    fn stopped_states() {
        let line = |name: &str, st: &str| format!("4242 ({name}) {st} 1 4242 4242 0 -1 4194560");
        assert!(stat_stopped(&line("burner", "T")));
        assert!(stat_stopped(&line("burner", "t")));
        assert!(!stat_stopped(&line("burner", "S")));
        assert!(!stat_stopped(&line("burner", "R")));
        // a name that looks like a stopped state doesn't fool it
        assert!(!stat_stopped(&line("x) T (y", "S")));
        assert!(!stat_stopped(""));
    }

    #[test]
    fn long_lines_are_skipped_whole() {
        let cfg = Config::default();
        let model = Model::new(&cfg, Mode::Web, Platform::Linux, Vec::new());
        let coll = Arc::new(Mutex::new(Some(Collector::new(
            model,
            Ipv4Addr::new(172, 29, 217, 2),
            Instant::now(),
        ))));
        // the ready line counts once, a second one is just an invalid line
        let mut input = format!("{READY}{READY}{}\n", "x".repeat(LINE_CAP * 3)).into_bytes();
        input.extend(b"{\"k\":\"lost\",\"n\":4}\n\xff\xfe\n{\"k\":\"lost\",\"n\":1}");
        let eof = Arc::new(AtomicBool::new(false));
        let e = eof.clone();
        let ready = Arc::new(AtomicBool::new(false));
        let said = Arc::new(AtomicU64::new(0));
        pump(
            &input[..],
            coll.clone(),
            said.clone(),
            Arc::new(Mutex::new(Instant::now())),
            ready.clone(),
            move || e.store(true, Ordering::SeqCst),
        );
        assert!(ready.load(Ordering::SeqCst));
        assert!(eof.load(Ordering::SeqCst));
        let c = coll.lock().unwrap().take().unwrap();
        // the long one and the bad utf-8; the last line had no newline but
        // the producer closed, so it's cut off too
        assert_eq!(c.invalid, 4);
        assert_eq!(c.lost, 4);
        // the producer's own word, kept apart from numbering gaps
        assert_eq!(said.load(Ordering::SeqCst), 4);
    }
    #[test]
    fn a_log_failure_marks_the_run_then_kills_and_only_then_drops_the_network() {
        use std::cell::RefCell;
        let order = RefCell::new(Vec::new());
        let step = |name: &'static str, ok: bool| {
            let order = &order;
            move || {
                order.borrow_mut().push(name);
                ok
            }
        };
        let cancel = {
            let o = &order;
            move || o.borrow_mut().push("cancel")
        };
        // the kill worked: the network is left to teardown
        assert_eq!(
            stop_with(cancel, step("kill", true), step("net", true)),
            Stopped::Killed
        );
        assert_eq!(*order.borrow(), ["cancel", "kill"]);
        order.borrow_mut().clear();
        // the kill could not be confirmed: the network goes
        let cancel = {
            let o = &order;
            move || o.borrow_mut().push("cancel")
        };
        assert_eq!(
            stop_with(cancel, step("kill", false), step("net", true)),
            Stopped::NetDropped
        );
        assert_eq!(*order.borrow(), ["cancel", "kill", "net"]);
        // and when that fails too, it is said so, not passed off as stopped
        assert_eq!(stop_with(|| {}, || false, || false), Stopped::Unconfirmed);
    }

    #[test]
    fn a_producer_that_ends_under_a_running_vm_stops_it_and_one_being_closed_does_not() {
        let (stopping, died) = (AtomicBool::new(false), AtomicBool::new(false));
        let mut stopped = false;
        producer_gone(&stopping, &died, || stopped = true);
        assert!(stopped && died.load(Ordering::SeqCst));
        let (stopping, died) = (AtomicBool::new(true), AtomicBool::new(false));
        let mut stopped = false;
        producer_gone(&stopping, &died, || stopped = true);
        assert!(!stopped && !died.load(Ordering::SeqCst));
    }

    /// a sink that refuses everything
    struct Broken;
    impl std::io::Write for Broken {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::from_raw_os_error(libc::EIO))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::Error::from_raw_os_error(libc::EIO))
        }
    }

    #[test]
    fn a_notice_sink_that_fails_does_not_panic_or_end_the_writer() {
        let (tx, rx) = sync_channel(NOTICE_QUEUE);
        tx.send("a").unwrap();
        tx.send("b").unwrap();
        drop(tx);
        // returns once the sender is gone, having tried both
        write_notices(rx, &mut Broken);
    }

    #[test]
    fn a_blocked_notice_sink_never_blocks_the_sender() {
        let (tx, rx) = sync_channel::<&'static str>(NOTICE_QUEUE);
        // nobody reads: the writer is stuck on its sink
        for _ in 0..NOTICE_QUEUE {
            tx.try_send("x").unwrap();
        }
        let t = Instant::now();
        assert!(tx.try_send("x").is_err());
        assert!(t.elapsed() < Duration::from_secs(1));
        drop(rx);
    }
}
