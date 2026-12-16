//! the VM network: every VM gets a tap and its own /30 out of net.subnet, and
//! one nft table lets those taps reach the internet through the uplink and
//! nothing else (not the LAN, not the host, not each other).
//! on macOS only the modes, slots and public address lookup are used here: the
//! filter itself is burner macnet, one process per VM (src/macnet)
#![cfg_attr(target_os = "macos", allow(dead_code))]

use std::net::Ipv4Addr;
use std::process::Command;
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result, bail};

use crate::cgroup;
use crate::config::{self, Config};
use crate::ledger::Ledger;
use crate::sys;

pub const TABLE: &str = "burner";
pub const NAT_TABLE: &str = "burner_nat";
const TAP_PREFIX: &str = "bn";
const HELPER_TIMEOUT: Duration = Duration::from_secs(30);
const IP_FORWARD: &str = "/proc/sys/net/ipv4/ip_forward";
const FORWARD_MARK: &str = "forwarding-turned-on";
const PUBLIC_IP: &str = "public-ip";
/// run --expose on linux: the SO_MARK burner run puts on its own sockets to
/// a VM's exposed port, which the filter copies into the connection's ct
/// mark. a reply gets back in only with it, and setting SO_MARK takes
/// CAP_NET_ADMIN, so another local process connecting straight to the
/// guest gets nothing. 0x2062 stays clear of what common tools test:
/// kubernetes' 0x4000 and 0x8000, cilium's 0x0f00, calico's and
/// tailscale's upper 16 bits, wg-quick's 0xca6c, istio's 0x539. burner
/// uses no other mark
pub const EXPOSE_MARK: u32 = 0x2062;
const PUBLIC_IP_EVERY: Duration = Duration::from_secs(600);
const PUBLIC_IP_URLS: [&str; 2] = ["https://ipv4.icanhazip.com", "https://api.ipify.org"];

fn helper(prog: &str, args: &[&str], input: Option<&[u8]>) -> Result<std::process::Output> {
    sys::run_timeout(Command::new(prog).args(args), input, HELPER_TIMEOUT)
        .with_context(|| format!("running {prog}"))
}

/// ordered from least to most reach, so a config ceiling can compare them.
/// fake (burner answers every name and every tcp connection itself, nothing
/// leaves) sits between none and web: it still gives the VM a tap and a host
/// process to talk to. fake=sni is fake without the run's CA, so below it
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Mode {
    None,
    FakeSni,
    Fake,
    Web,
    Open,
}

impl Mode {
    pub fn parse(s: &str) -> Option<Mode> {
        match s {
            "none" => Some(Mode::None),
            "fake" => Some(Mode::Fake),
            "fake=sni" => Some(Mode::FakeSni),
            "web" => Some(Mode::Web),
            "open" => Some(Mode::Open),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Mode::None => "none",
            Mode::FakeSni => "fake=sni",
            Mode::Fake => "fake",
            Mode::Web => "web",
            Mode::Open => "open",
        }
    }

    /// burner answers everything itself, with or without the CA
    pub fn fake(self) -> bool {
        matches!(self, Mode::Fake | Mode::FakeSni)
    }

    /// the nft set a tap in this mode goes in: both fakes share one
    fn set(self) -> &'static str {
        if self.fake() { "fake" } else { self.name() }
    }
}

pub struct Slot {
    pub tap: String,
    pub host: Ipv4Addr,
    pub guest: Ipv4Addr,
}

pub fn slot(cfg: &Config, i: u32) -> Result<Slot> {
    let (base, _) = cfg.subnet()?;
    if i >= cfg.net_slots()? {
        bail!("network slot {i} is outside net.subnet");
    }
    let b = u32::from(base) + 4 * i;
    Ok(Slot {
        tap: format!("{TAP_PREFIX}{i}"),
        host: (b + 1).into(),
        guest: (b + 2).into(),
    })
}

/// a range that's never reachable, on any network, and what it is
pub struct Special {
    pub net: Ipv4Addr,
    pub prefix: u8,
    pub label: &'static str,
}

const fn sp(a: u8, b: u8, prefix: u8, label: &'static str) -> Special {
    Special {
        net: Ipv4Addr::new(a, b, 0, 0),
        prefix,
        label,
    }
}

/// always blocked, on any network. the linux filter and macnet's policy both
/// read this one list
pub const SPECIAL: &[Special] = &[
    sp(0, 0, 8, "this network (0/8)"),
    sp(10, 0, 8, "private range"),
    sp(100, 64, 10, "cgnat and tailscale"),
    sp(127, 0, 8, "loopback"),
    Special {
        net: Ipv4Addr::new(168, 63, 129, 16),
        prefix: 32,
        label: "azure platform (wireserver)",
    },
    sp(169, 254, 16, "cloud metadata and link-local"),
    sp(172, 16, 12, "private range"),
    Special {
        net: Ipv4Addr::new(192, 0, 0, 0),
        prefix: 24,
        label: "ietf protocol assignments",
    },
    Special {
        net: Ipv4Addr::new(192, 0, 2, 0),
        prefix: 24,
        label: "documentation",
    },
    sp(192, 168, 16, "private range"),
    sp(198, 18, 15, "benchmarking"),
    Special {
        net: Ipv4Addr::new(198, 51, 100, 0),
        prefix: 24,
        label: "documentation",
    },
    Special {
        net: Ipv4Addr::new(203, 0, 113, 0),
        prefix: 24,
        label: "documentation",
    },
    sp(224, 0, 4, "multicast"),
    sp(240, 0, 4, "reserved and broadcast"),
];

/// the special range dst is in, if any
pub fn special(dst: Ipv4Addr) -> Option<&'static Special> {
    SPECIAL
        .iter()
        .find(|s| u32::from(dst) & config::mask(s.prefix) == u32::from(s.net))
}

/// why a range is in the blocked set, for explain and the connection log
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "why", rename_all = "snake_case")]
pub enum Why {
    /// one of the ranges that are never reachable on any network
    Special { label: &'static str },
    /// net.block
    Config,
    /// the VMs' own subnet
    Subnet,
    /// net.block_public_ip
    PublicIp,
    /// an address of this host, on dev
    HostAddr { dev: String },
    /// a network this host is attached to, on dev
    HostNet { dev: String },
    /// a route that isn't the default one
    Route {
        dev: String,
        via: Option<Ipv4Addr>,
        table: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Blocked {
    pub net: Ipv4Addr,
    pub prefix: u8,
    #[serde(flatten)]
    pub why: Why,
}

/// an address on one of the host's interfaces
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Addr {
    pub ip: Ipv4Addr,
    pub prefix: u8,
    pub dev: String,
}

/// a route from `ip route show table all`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    pub dst: Ipv4Addr,
    pub prefix: u8,
    pub dev: String,
    pub via: Option<Ipv4Addr>,
    /// main, local, or a number
    pub table: String,
}

/// everything a VM must never reach: the special ranges, every address and
/// attached network on the host, every route that isn't the default one (a LAN
/// on public addresses, a vpn, a docker network), the VM subnet and net.block.
/// what's left is the internet through the default route
pub fn blocked(cfg: &Config) -> Result<Vec<String>> {
    Ok(collapse(
        blocked_sources(cfg)?
            .iter()
            .map(|b| (u32::from(b.net) & config::mask(b.prefix), b.prefix))
            .collect(),
    ))
}

/// blocked(), with where each range comes from
pub fn blocked_sources(cfg: &Config) -> Result<Vec<Blocked>> {
    let public = public_ip(cfg).map(|(ip, _)| ip);
    sources_from(cfg, public, &local_addrs()?, &route_dsts(&cfg.uplink()?)?)
}

/// the pure half of blocked_sources, for tests on fixtures
pub fn sources_from(
    cfg: &Config,
    public: Option<Ipv4Addr>,
    addrs: &[Addr],
    routes: &[Route],
) -> Result<Vec<Blocked>> {
    let mut out = Vec::new();
    let mut add = |(net, prefix): (Ipv4Addr, u8), why: Why| {
        let net = Ipv4Addr::from(u32::from(net) & config::mask(prefix));
        out.push(Blocked { net, prefix, why });
    };
    for s in SPECIAL {
        add((s.net, s.prefix), Why::Special { label: s.label });
    }
    for s in &cfg.net.block {
        add(
            config::parse_cidr(s).with_context(|| format!("net.block {s:?}"))?,
            Why::Config,
        );
    }
    add(cfg.subnet()?, Why::Subnet);
    if let Some(ip) = public {
        add((ip, 32), Why::PublicIp);
    }
    for a in addrs {
        let dev = a.dev.clone();
        add((a.ip, 32), Why::HostAddr { dev: dev.clone() });
        add((a.ip, a.prefix), Why::HostNet { dev });
    }
    for r in routes.iter().filter(|r| r.prefix > 0) {
        add(
            (r.dst, r.prefix),
            Why::Route {
                dev: r.dev.clone(),
                via: r.via,
                table: r.table.clone(),
            },
        );
    }
    Ok(out)
}

/// drop entries covered by a wider one, so nft gets no overlapping intervals
fn collapse(mut nets: Vec<(u32, u8)>) -> Vec<String> {
    nets.sort_by_key(|&(n, p)| (p, n));
    nets.dedup();
    let mut out: Vec<(u32, u8)> = Vec::new();
    for (n, p) in nets {
        if !out
            .iter()
            .any(|&(on, op)| op <= p && n & config::mask(op) == on)
        {
            out.push((n, p));
        }
    }
    out.sort();
    out.iter()
        .map(|&(n, p)| format!("{}/{p}", Ipv4Addr::from(n)))
        .collect()
}

fn local_addrs() -> Result<Vec<Addr>> {
    let out = helper("ip", &["-j", "-4", "addr", "show"], None)?;
    if !out.status.success() {
        bail!("ip addr show failed");
    }
    parse_addrs(&out.stdout)
}

/// `ip -j -4 addr show`: every address with its prefix and interface
pub fn parse_addrs(json: &[u8]) -> Result<Vec<Addr>> {
    let v: serde_json::Value = serde_json::from_slice(json)?;
    let mut addrs = Vec::new();
    for link in v.as_array().into_iter().flatten() {
        let dev = link["ifname"].as_str().unwrap_or("?").to_string();
        for a in link["addr_info"].as_array().into_iter().flatten() {
            let ip = a["local"].as_str().and_then(|s| s.parse().ok());
            let prefix = a["prefixlen"].as_u64().map(|p| p.min(32) as u8);
            if let (Some(ip), Some(prefix)) = (ip, prefix) {
                addrs.push(Addr {
                    ip,
                    prefix,
                    dev: dev.clone(),
                });
            }
        }
    }
    Ok(addrs)
}

/// destinations of every route except the default ones, and except routes that
/// go out the uplink through the default gateway: those reach the same place
/// the default route does. dhcp clients add such routes for the dns servers
/// they hand out (systemd-networkd does by default), and blocking them would
/// block public resolvers like 1.1.1.1
fn route_dsts(uplink: &str) -> Result<Vec<Route>> {
    let out = helper("ip", &["-j", "-4", "route", "show", "table", "all"], None)?;
    if !out.status.success() {
        bail!("ip route show failed");
    }
    parse_routes(&out.stdout, uplink)
}

/// the pure half of route_dsts. a route list we can't read must not shrink
/// the blocked set, so that's an error
pub fn parse_routes(json: &[u8], uplink: &str) -> Result<Vec<Route>> {
    let v: serde_json::Value = serde_json::from_slice(json).context("reading ip route")?;
    let routes = v.as_array().cloned().unwrap_or_default();
    let gateways: Vec<&str> = routes
        .iter()
        .filter(|r| r["dst"] == "default" && r["dev"] == uplink)
        .filter_map(|r| r["gateway"].as_str())
        .collect();
    Ok(routes
        .iter()
        .filter(|r| {
            !(r["dev"] == uplink && r["gateway"].as_str().is_some_and(|g| gateways.contains(&g)))
        })
        .filter_map(|r| {
            let dst = r["dst"].as_str()?;
            let (ip, p) = match dst.split_once('/') {
                Some((ip, p)) => (ip.parse().ok()?, p.parse().ok().filter(|&p: &u8| p <= 32)?),
                None if dst == "default" => return None,
                None => (dst.parse().ok()?, 32),
            };
            Some(Route {
                dst: ip,
                prefix: p,
                dev: r["dev"].as_str().unwrap_or("?").to_string(),
                via: r["gateway"].as_str().and_then(|g| g.parse().ok()),
                table: match &r["table"] {
                    serde_json::Value::String(t) => t.clone(),
                    serde_json::Value::Number(n) => n.to_string(),
                    _ => "main".into(),
                },
            })
        })
        .collect())
}

#[derive(serde::Serialize)]
pub struct ShowResult {
    pub table: String,
    pub ruleset: String,
}

#[derive(serde::Serialize)]
pub struct UpResult {
    pub notes: Vec<String>,
}

#[derive(serde::Serialize)]
pub struct DownResult {
    pub stopped_vms: usize,
}

/// the full nft ruleset for this config, as a first load runs it
pub fn ruleset(cfg: &Config) -> Result<String> {
    Ok(ruleset_for(
        cfg,
        &cfg.uplink()?,
        &blocked(cfg)?,
        Load::Fresh,
    ))
}

/// how a ruleset goes in
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Load {
    /// burner's tables deleted and made again: none loaded yet, or one from
    /// another layout
    Fresh,
    /// over a table of this layout: its rules and the shared sets refilled,
    /// each slot's chains, counters, meters and elements left as they are,
    /// so a VM's log counts run straight through it
    InPlace,
}

/// where the gateway process takes a fake tap's redirected connections
pub const FAKE_PORT: u16 = 29217;

/// what the filter lets a VM send its gateway's dns, packets a second and
/// at once. only a flood cap: the gateway's resolver keeps its own bucket
/// (resolver::RATE, BURST) behind its cache, and that bucket is what limits
/// what goes upstream, as on a mac. a meter here at the bucket's rate would
/// count every cache hit and drop lookups the cache would have answered
pub const GW_DNS_PPS: u32 = 200;
pub const GW_DNS_BURST: u32 = 400;

/// --net fake's redirect, a transaction of its own after the ruleset, so a
/// kernel without nat redirect (nft_redir) loses fake mode only: every new
/// tcp connection from a fake tap, to any address and port but 53, lands
/// at the tap's own gateway (redirect takes the incoming interface's
/// address). over its rate limit it isn't redirected: forward logs it with
/// its real destination and drops it. a reload keeps fake_taps and the
/// rate limit's state, like the main table's
fn fake_nat_script() -> String {
    format!(
        r#"table ip {NAT_TABLE} {{
    set fake_taps {{ type ifname; }}
    set {TABLE}_fake {{ type ifname; size 65535; flags dynamic; }}
    chain prerouting {{
        type nat hook prerouting priority dstnat; policy accept;
    }}
}}
flush chain ip {NAT_TABLE} prerouting
table ip {NAT_TABLE} {{
    chain prerouting {{
        iifname @fake_taps tcp dport != 53 ct state new update @{TABLE}_fake {{ iifname limit rate 50/second burst 100 packets }} redirect to :{FAKE_PORT}
    }}
}}
"#
    )
}

/// the loaded nat table has fake mode's redirect
pub fn fake_ok() -> bool {
    run("nft", &["list", "set", "ip", NAT_TABLE, "fake_taps"]).is_ok()
}

/// the base chains whose rules a reload replaces, one flush each
const FILLED_CHAINS: [&str; 5] = ["ingress", "input", "output", "forward", "log_after"];
/// and the sets it refills. the per-slot ones (tap_ip, tap_gw, the mode
/// sets, the log maps) aren't here, a reload keeps them
const FILLED_SETS: [&str; 2] = ["blocked4", "resolvers"];

/// the per-tap rate limits, each a set named burner_<this>. a reload keeps
/// them, so it doesn't hand a VM a fresh burst either
const RATES: [&str; 10] = [
    "pps",
    "gwdns_fake",
    "gwdns_web",
    "gwdns_open",
    "dns_web",
    "dns_open",
    "ping_web",
    "ping_open",
    "web",
    "open",
];

/// the pure half of ruleset. everything in one nft transaction: the tables,
/// sets and base chains declared (which nft takes again when they're there
/// already), the chains and shared sets flushed, then every rule and element
fn ruleset_for(cfg: &Config, uplink: &str, blocked: &[String], load: Load) -> String {
    let blocked = blocked.join(", ");
    let resolvers = cfg
        .net
        .resolvers
        .iter()
        .map(|r| r.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let subnet = &cfg.net.subnet;
    let t = TAP_PREFIX;
    // burner's taps by name. the rules below say bn* for a tap, which is
    // only right of an interface that is one: anything else named bn..., a
    // bluetooth pan's bnep0 or a bridge someone called bnx, is the host's
    // own and not burner's to filter
    let taps = tap_set(cfg.net_slots().unwrap_or(1));
    let mark = EXPOSE_MARK;
    // each per-tap rate limit's state: declared sets the rules update, not
    // meters, which nft 1.0 won't add again over the set one left behind
    let rates: String = RATES
        .iter()
        .map(|r| format!("    set {TABLE}_{r} {{ type ifname; size 65535; flags dynamic; }}\n"))
        .collect();
    let mut o = String::new();
    if load == Load::Fresh {
        o += &format!(
            "table inet {TABLE}\ndelete table inet {TABLE}\ntable ip {NAT_TABLE}\ndelete table ip {NAT_TABLE}\n"
        );
    }
    o += &format!(
        r#"table inet {TABLE} {{
    set blocked4 {{ type ipv4_addr; flags interval; auto-merge; }}
    set resolvers {{ type ipv4_addr; }}
    set mode_web {{ type ifname; }}
    set mode_open {{ type ifname; }}
    set mode_fake {{ type ifname; }}
    set tap_ip {{ type ifname . ipv4_addr; }}
    # each tap's gateway address, its host side. also what says a loaded
    # table has this layout, so a reload can go in place
    set tap_gw {{ type ifname . ipv4_addr; }}
    # run --expose: a VM port the host connects to from that tap's gateway
    # address, whose replies come back in. never anything the VM starts
    set expose {{ type ifname . ipv4_addr . inet_service; }}

    # the connection log: per tap, a jump into chains that only log and
    # return. a tap with no element here just isn't logged
    map log_try {{ type ifname : verdict; }}
    map log_up {{ type ifname : verdict; }}
    map log_down {{ type ifname : verdict; }}

{rates}
    chain ingress {{
        type filter hook prerouting priority -450; policy accept;
    }}
    chain input {{
        type filter hook input priority filter - 10; policy accept;
    }}
    chain output {{
        type filter hook output priority filter - 10; policy accept;
    }}
    chain forward {{
        type filter hook forward priority filter - 10; policy accept;
    }}
    chain log_after {{
        type filter hook forward priority filter - 9; policy accept;
    }}
}}

table ip {NAT_TABLE} {{
    chain postrouting {{
        type nat hook postrouting priority srcnat; policy accept;
    }}
}}

"#
    );
    for c in FILLED_CHAINS {
        o += &format!("flush chain inet {TABLE} {c}\n");
    }
    o += &format!("flush chain ip {NAT_TABLE} postrouting\n");
    for (s, elems) in FILLED_SETS.iter().zip([&blocked, &resolvers]) {
        o += &format!("flush set inet {TABLE} {s}\n");
        if !elems.is_empty() {
            o += &format!("add element inet {TABLE} {s} {{ {elems} }}\n");
        }
    }
    o += &format!(
        r#"
table inet {TABLE} {{
    # before defrag and conntrack (-400): spoofed, fragmented or flooding guest
    # packets never reach shared state on the host
    chain ingress {{
        # the wildcard below also matches an interface that is no tap of
        # ours, a bluetooth pan's bnep0 among them
        iifname "{t}*" iifname != {taps} return
        iifname "{t}*" meta nfproto ipv6 drop
        iifname "{t}*" iifname . ip saddr != @tap_ip drop
        iifname "{t}*" ip frag-off & 0x3fff != 0 drop
        iifname "{t}*" update @{TABLE}_pps {{ iifname limit rate over 3000/second burst 6000 packets }} drop
    }}

    chain input {{
        iifname "{t}*" iifname != {taps} ip daddr {subnet} drop
        iifname "{t}*" iifname != {taps} return
        # burner's own dns, at a VM's own gateway address from its own tap
        # only, before the log's jump: the gateway process logs what it
        # serves, and what the filter decides keeps its message. every
        # accept to a gateway port wants the original direction: the VM's
        # own packets of a connection it started, never a reply to a local
        # process that bound the gateway address and that port and dialed in
        iifname "{t}*" iifname . ip daddr @tap_gw tcp dport {{ 53, {FAKE_PORT} }} ct direction original ct state established accept
        # --expose: replies to the connections burner run made itself to the
        # VM's exposed port, from it, to that tap's gateway. the reply
        # direction of a connection the host started with burner's mark,
        # nothing new from the VM and nothing another local process started
        iifname "{t}*" iifname . ip daddr . tcp sport @expose ct direction reply ct state established ct mark {mark:#x} accept
        iifname @mode_fake iifname . ip daddr @tap_gw meta l4proto {{ tcp, udp }} th dport 53 ct direction original update @{TABLE}_gwdns_fake {{ iifname limit rate {GW_DNS_PPS}/second burst {GW_DNS_BURST} packets }} accept
        # --net fake: every tcp connection from a fake tap was redirected
        # here. only a redirected one: past the redirect's rate limit, a
        # connection straight to this port is logged and dropped like the rest
        iifname @mode_fake iifname . ip daddr @tap_gw tcp dport {FAKE_PORT} ct direction original ct status dnat accept
        iifname @mode_web iifname . ip daddr @tap_gw meta l4proto {{ tcp, udp }} th dport 53 ct direction original update @{TABLE}_gwdns_web {{ iifname limit rate {GW_DNS_PPS}/second burst {GW_DNS_BURST} packets }} accept
        iifname @mode_open iifname . ip daddr @tap_gw meta l4proto {{ tcp, udp }} th dport 53 ct direction original update @{TABLE}_gwdns_open {{ iifname limit rate {GW_DNS_PPS}/second burst {GW_DNS_BURST} packets }} accept
        iifname "{t}*" ct state new iifname vmap @log_try
        iifname "{t}*" drop
        # a VM's gateway address answers on its own tap and nowhere else:
        # not to the host itself, the LAN or another VM
        ip daddr {subnet} drop
    }}

    # --expose: burner run's own sockets to an exposed port carry its
    # SO_MARK, which only a process with CAP_NET_ADMIN can set. the
    # connection keeps it in its ct mark for input to check the replies
    chain output {{
        oifname "{t}*" oifname . ip saddr . tcp dport @expose meta mark {mark:#x} ct mark set {mark:#x}
    }}

    chain forward {{
        iifname "{t}*" iifname != {taps} oifname "{t}*" oifname != {taps} return
        iifname "{t}*" iifname != {taps} oifname != "{t}*" return
        iifname != "{t}*" oifname "{t}*" oifname != {taps} return
        iifname "{t}*" ct state new iifname vmap @log_try
        # nothing from or to a fake tap is ever forwarded
        iifname @mode_fake drop
        oifname @mode_fake drop
        iifname "{t}*" meta nfproto ipv6 drop
        oifname "{t}*" meta nfproto ipv6 drop
        iifname "{t}*" iifname . ip saddr != @tap_ip drop
        iifname "{t}*" oifname != "{uplink}" drop
        iifname "{t}*" ip daddr @blocked4 drop
        iifname "{t}*" ct state established,related accept
        iifname @mode_web meta l4proto {{ tcp, udp }} th dport 53 ip daddr @resolvers update @{TABLE}_dns_web {{ iifname limit rate 20/second burst 50 packets }} accept
        iifname @mode_open meta l4proto {{ tcp, udp }} th dport 53 ip daddr @resolvers update @{TABLE}_dns_open {{ iifname limit rate 20/second burst 50 packets }} accept
        iifname "{t}*" meta l4proto {{ tcp, udp }} th dport 53 drop
        iifname @mode_web icmp type echo-request update @{TABLE}_ping_web {{ iifname limit rate 5/second burst 10 packets }} accept
        iifname @mode_open icmp type echo-request update @{TABLE}_ping_open {{ iifname limit rate 5/second burst 10 packets }} accept
        iifname @mode_web tcp dport {{ 80, 443 }} ct state new update @{TABLE}_web {{ iifname limit rate 20/second burst 40 packets }} accept
        iifname @mode_open tcp dport {{ 25, 465, 587 }} drop
        iifname @mode_open ct state new update @{TABLE}_open {{ iifname limit rate 50/second burst 100 packets }} accept
        iifname "{t}*" drop
        oifname "{t}*" ct state established,related accept
        oifname "{t}*" drop
    }}

    # after forward: an accept there doesn't stop this chain, a drop does, so
    # it only ever sees what burner let through. it logs and never decides:
    # its returns end it like its accept policy would
    chain log_after {{
        iifname "{t}*" udp dport 53 iifname vmap @log_up
        iifname "{t}*" udp dport 53 return
        iifname "{t}*" ct state new iifname vmap @log_up
        oifname "{t}*" udp sport 53 oifname vmap @log_down
        oifname "{t}*" udp sport 53 return
        oifname "{t}*" ct direction reply ct status & assured == 0 oifname vmap @log_down
    }}
}}

table ip {NAT_TABLE} {{
    chain postrouting {{
        ip saddr {subnet} oifname "{uplink}" masquerade
    }}
}}
"#
    );
    o
}

fn nft(script: &str, check: bool) -> Result<()> {
    let args: &[&str] = if check {
        &["-c", "-f", "-"]
    } else {
        &["-f", "-"]
    };
    let out = helper("nft", args, Some(script.as_bytes()))?;
    if !out.status.success() {
        bail!("nft: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(())
}

fn run(prog: &str, args: &[&str]) -> Result<()> {
    let out = helper(prog, args, None)?;
    if !out.status.success() {
        bail!(
            "{prog} {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

/// VM traffic gets its own routing table holding nothing but the uplink's
/// default route, picked by source address. routes added later (a VPN, a new
/// LAN, docker) land in the main table and never apply to a VM
const RT_TABLE: &str = "29217";
const RULE_PRIO: &str = "29217";
/// the host's own packets to a VM, ahead of RULE_PRIO: a local socket that
/// dials a VM address gets the gateway as its source, and the rule by
/// source would send it out the uplink, masqueraded, toward the LAN. iif lo
/// is only what this host sends, so the VMs' own packets still take 29217
const HOST_RULE_PRIO: &str = "29216";

/// burner's ip rules, each with its priority, as `ip rule add` takes them
/// after the priority and as `ip rule show` prints them back
fn rules(subnet: &str) -> [(&'static str, Vec<String>, String); 2] {
    let w = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    [
        (
            HOST_RULE_PRIO,
            w(&["to", subnet, "iif", "lo", "lookup", "main"]),
            format!("from all to {subnet} iif lo lookup main"),
        ),
        (
            RULE_PRIO,
            w(&["from", subnet, "lookup", RT_TABLE]),
            format!("from {subnet} lookup {RT_TABLE}"),
        ),
    ]
}

/// `ip -4 rule show` has each of burner's rules at its priority, alone there
fn rules_listed(show: &str, subnet: &str) -> bool {
    rules(subnet)
        .iter()
        .all(|(prio, _, want)| rules_listed_at(show, prio, want))
}

fn egress_route(uplink: &str) -> Result<Vec<String>> {
    let out = helper(
        "ip",
        &["-j", "-4", "route", "show", "default", "dev", uplink],
        None,
    )?;
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).context("reading ip route")?;
    let r = v
        .as_array()
        .and_then(|a| a.first())
        .with_context(|| format!("no default route on {uplink}, VMs would have no way out"))?;
    let mut route = vec!["default".to_string()];
    if let Some(gw) = r["gateway"].as_str() {
        gw.parse::<Ipv4Addr>().context("odd gateway in ip route")?;
        route.extend(["via".into(), gw.into()]);
    }
    route.extend(["dev".into(), uplink.into()]);
    Ok(route)
}

/// where the resolvers burner asks for VMs come from, in words
pub fn dns_source(cfg: &Config) -> &'static str {
    match cfg.net.dns {
        config::Dns::Host => "host",
        config::Dns::Resolvers => "resolvers",
    }
}

/// the resolvers burner's own dns asks for VMs, at most 3: this host's own
/// (the nameserver lines of /etc/resolv.conf: on linux a systemd-resolved
/// stub is fine and usual, so split and VPN dns follow the host; on a mac
/// configd writes the primary ones there), or net.resolvers
pub fn dns_upstreams(cfg: &Config) -> Result<Vec<std::net::IpAddr>> {
    match cfg.net.dns {
        config::Dns::Resolvers => Ok(cfg
            .net
            .resolvers
            .iter()
            .take(crate::resolver::UPSTREAMS)
            .map(|&r| r.into())
            .collect()),
        config::Dns::Host => host_upstreams(std::path::Path::new("/etc/resolv.conf")),
    }
}

/// net.dns = "host": the resolvers in this host's resolv.conf, at `path`
fn host_upstreams(path: &std::path::Path) -> Result<Vec<std::net::IpAddr>> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let found = resolv_conf(&text);
    if found.is_empty() {
        bail!(
            "net.dns = \"host\" but this host's {} names no resolver. set net.dns = \"resolvers\" in {}",
            path.display(),
            crate::config::default_path().display()
        );
    }
    Ok(found)
}

/// the nameserver lines of a resolv.conf, at most 3, in order. a scoped
/// ipv6 link-local address (fe80::1%eth0) can't be asked from a socket that
/// isn't on that link, so it's left out, as is anything that doesn't parse
pub fn resolv_conf(text: &str) -> Vec<std::net::IpAddr> {
    let mut v: Vec<std::net::IpAddr> = Vec::new();
    for l in text.lines() {
        let mut w = l.split_whitespace();
        if w.next() != Some("nameserver") {
            continue;
        }
        let Some(Ok(ip)) = w.next().map(str::parse::<std::net::IpAddr>) else {
            continue;
        };
        if ip.is_unspecified() || v.contains(&ip) {
            continue;
        }
        v.push(ip);
        if v.len() == crate::resolver::UPSTREAMS {
            break;
        }
    }
    v
}

/// the uplink's default gateway, if it has one
pub fn default_gateway(uplink: &str) -> Option<Ipv4Addr> {
    let r = egress_route(uplink).ok()?;
    let i = r.iter().position(|w| w == "via")?;
    r.get(i + 1)?.parse().ok()
}

/// point the VM table at the uplink's current default route. safe to repeat
fn routing_up(cfg: &Config) -> Result<()> {
    let route = egress_route(&cfg.uplink()?)?;
    let mut args: Vec<&str> = vec!["-4", "route", "replace"];
    args.extend(route.iter().map(String::as_str));
    args.extend(["table", RT_TABLE]);
    run("ip", &args)?;
    // the host's rule first, so the one by source is never there without it
    for (prio, rule, want) in rules(&cfg.net.subnet) {
        let have = helper("ip", &["-4", "rule", "show", "priority", prio], None)?;
        let have = String::from_utf8_lossy(&have.stdout);
        if rules_listed_at(&have, prio, &want) {
            continue;
        }
        while run("ip", &["-4", "rule", "del", "priority", prio]).is_ok() {}
        let mut add = vec!["-4", "rule", "add"];
        add.extend(rule.iter().map(String::as_str));
        add.extend(["priority", prio]);
        run("ip", &add)?;
    }
    Ok(())
}

/// one rule at `prio` in an `ip rule show` listing, and it's `want`
fn rules_listed_at(show: &str, prio: &str, want: &str) -> bool {
    let at: Vec<&str> = show
        .lines()
        .filter_map(|l| l.strip_prefix(prio)?.strip_prefix(':'))
        .collect();
    at.len() == 1 && at[0].contains(want)
}

fn routing_down() {
    for prio in [RULE_PRIO, HOST_RULE_PRIO] {
        while run("ip", &["-4", "rule", "del", "priority", prio]).is_ok() {}
    }
    let _ = run("ip", &["-4", "route", "flush", "table", RT_TABLE]);
}

/// both of burner's ip rules are in place
pub fn routing_ok(cfg: &Config) -> bool {
    helper("ip", &["-4", "rule", "show"], None)
        .is_ok_and(|o| rules_listed(&String::from_utf8_lossy(&o.stdout), &cfg.net.subnet))
}

/// stop new VM connections when the filter can't be kept current
/// empties the sets that let a tap's traffic through. tap_ip too: without it the
/// ingress chain drops every packet from a VM, so connections that were already
/// open stop as well, not only new ones
fn fail_closed_script() -> String {
    [
        "tap_ip",
        "tap_gw",
        "mode_web",
        "mode_open",
        "mode_fake",
        "expose",
    ]
    .iter()
    .map(|s| format!("flush set inet {TABLE} {s}\n"))
    .collect()
}

/// the filter couldn't be refreshed: VMs lose their network until it can. the
/// next good pass puts their entries back (readd_running). if nft itself is what
/// fails, the sets can't be emptied, so the VMs with a network are stopped
fn fail_closed(cfg: &Config, why: &str) {
    sys::syslog(&format!(
        "burner net: {why}, VMs lose their network until it works again"
    ));
    if nft(&fail_closed_script(), false).is_ok() {
        return;
    }
    let Ok(led) = Ledger::open(&cfg.paths.state) else {
        sys::syslog("burner net: can't read the ledger either, stopping every VM");
        if let Err(e) = cgroup::kill_all() {
            sys::syslog(&format!("burner net: couldn't stop every VM: {e}"));
        }
        return;
    };
    // one budget for every VM: the loop runs under the network lock
    let deadline = std::time::Instant::now() + cgroup::BUDGET;
    for v in led.all().into_iter().filter(|v| v.net_slot.is_some()) {
        let _ = led.update(&v.id, |x| x.cancel = true);
        match cgroup::kill_by(&v.id, deadline) {
            Ok(()) => sys::syslog(&format!(
                "burner net: couldn't empty the filter sets, stopped {}",
                v.id
            )),
            Err(e) => sys::syslog(&format!(
                "burner net: couldn't empty the filter sets, and {} may still be running: {e}",
                v.id
            )),
        }
    }
}

fn net_lock(cfg: &Config) -> Result<sys::Lock> {
    sys::private_dir(&cfg.paths.state)?;
    Ok(sys::Lock::exclusive(&cfg.paths.state.join("net.lock"))?)
}

pub fn table_exists() -> bool {
    run("nft", &["list", "table", "inet", TABLE]).is_ok()
}

/// the table has the connection log's maps: one loaded by an older burner
/// doesn't, and a tap can't come up in it
fn log_maps_ok() -> bool {
    run("nft", &["list", "map", "inet", TABLE, "log_try"]).is_ok()
}

/// the loaded table has this burner's layout, so a reload can go in place.
/// one an older burner loaded lacks the tap_gw set
fn layout_ok() -> bool {
    run("nft", &["list", "set", "inet", TABLE, "tap_gw"]).is_ok()
}

/// load the ruleset and turn on forwarding. safe to run again: the reload is
/// one nft transaction. over a table of this layout it goes in place, so
/// running VMs keep their entries, log chains and counters through it; over
/// anything else the tables are made again and running VMs get their tap
/// entries back right after
pub fn up(cfg: &Config) -> Result<Vec<String>> {
    let _lock = net_lock(cfg)?;
    up_locked(cfg)
}

fn up_locked(cfg: &Config) -> Result<Vec<String>> {
    let load = if table_exists() && layout_ok() {
        Load::InPlace
    } else {
        Load::Fresh
    };
    let rules = ruleset_for(cfg, &cfg.uplink()?, &blocked(cfg)?, load);
    // routing first: without the nft table no tap can come up, so a failure
    // here leaves VMs with no network instead of the host's routes
    routing_up(cfg).context("setting up the VM routing table")?;
    nft(&rules, true)?;
    nft(&rules, false)?;
    let mut notes = Vec::new();
    if let Err(e) = nft(&fake_nat_script(), false) {
        notes.push(format!(
            "this kernel can't redirect connections (nft_redir), so --net fake won't run here: {e:#}"
        ));
    }
    readd_running(cfg)?;
    if std::fs::read_to_string(IP_FORWARD).is_ok_and(|v| v.trim() != "1") {
        std::fs::write(IP_FORWARD, "1")?;
        // remembered, so net down only turns it off again if burner turned it on
        std::fs::write(cfg.paths.state.join(FORWARD_MARK), b"")?;
        notes.push("turned on ipv4 forwarding".into());
    }
    if let Some(cmd) = ufw_rule_missing(cfg)? {
        notes.push(format!(
            "ufw drops forwarded traffic and has no rule for burner. add it with:\n  {cmd}"
        ));
    }
    Ok(notes)
}

/// the nflog group a slot's log goes to: one each, since a group has one reader
pub fn log_group(i: u32) -> u32 {
    LOG_GROUP_BASE + i
}

pub const LOG_GROUP_BASE: u32 = 29217;
/// new attempts a VM gets itemized before the rest are only counted
const LOG_TRY_LIMIT: &str = "100/second burst 500 packets";
const LOG_DOWN_LIMIT: &str = "200/second burst 400 packets";

/// a tap's log chains and the elements that let its traffic through, as one
/// nft transaction: the log is never missing while the tap passes traffic.
/// safe to repeat, the chains are flushed before their rules go in. the
/// chains only log, count and return
fn slot_script(s: &Slot, i: u32, mode: Mode) -> String {
    let tap = &s.tap;
    let g = log_group(i);
    let mut o = String::new();
    for c in COUNTERS {
        o += &format!("add counter inet {TABLE} {c}_{tap}\n");
    }
    for (c, rules) in [
        (
            "lt",
            vec![
                format!("counter name n_{tap}"),
                format!("limit rate over {LOG_TRY_LIMIT} counter name over_{tap} return"),
                format!("udp dport 53 log prefix \"t\" group {g} snaplen 320 return"),
                format!("log prefix \"t\" group {g} snaplen 80"),
            ],
        ),
        (
            "lu",
            vec![
                // every packet here gets one message: the count of them says
                // whether any went missing, the last one included
                format!("counter name up_{tap}"),
                format!("udp dport 53 log prefix \"q\" group {g} snaplen 320 return"),
                format!("log prefix \"o\" group {g} snaplen 80"),
            ],
        ),
        (
            "ld",
            vec![
                format!("limit rate over {LOG_DOWN_LIMIT} return"),
                format!("counter name down_{tap}"),
                format!("udp sport 53 log prefix \"r\" group {g} snaplen 600 return"),
                format!("log prefix \"a\" group {g} snaplen 80"),
            ],
        ),
    ] {
        o += &format!("add chain inet {TABLE} {c}_{tap}\nflush chain inet {TABLE} {c}_{tap}\n");
        for r in rules {
            o += &format!("add rule inet {TABLE} {c}_{tap} {r}\n");
        }
    }
    o + &slot_elements(s, mode)
}

/// the elements that point a tap at its log chains and let its traffic
/// through. adding one that's there already changes nothing
fn slot_elements(s: &Slot, mode: Mode) -> String {
    let tap = &s.tap;
    let mut o = String::new();
    for (map, c) in [("log_try", "lt"), ("log_up", "lu"), ("log_down", "ld")] {
        o += &format!("add element inet {TABLE} {map} {{ \"{tap}\" : jump {c}_{tap} }}\n");
    }
    o += &format!(
        "add element inet {TABLE} tap_ip {{ {tap} . {} }}\nadd element inet {TABLE} tap_gw {{ {tap} . {} }}\nadd element inet {TABLE} mode_{} {{ {tap} }}\n",
        s.guest,
        s.host,
        mode.set()
    );
    if mode.fake() {
        o += &format!("add element ip {NAT_TABLE} fake_taps {{ {tap} }}\n");
    }
    o
}

/// what removes a slot's log pieces: the elements pointing at the chains
/// first, then the chains, then the counters their rules name
fn slot_teardown(tap: &str) -> Vec<String> {
    let mut o = Vec::new();
    for map in ["log_try", "log_up", "log_down"] {
        o.push(format!("delete element inet {TABLE} {map} {{ \"{tap}\" }}"));
    }
    for c in ["lt", "lu", "ld"] {
        o.push(format!("delete chain inet {TABLE} {c}_{tap}"));
    }
    for c in COUNTERS {
        o.push(format!("delete counter inet {TABLE} {c}_{tap}"));
    }
    o
}

/// a slot's log counters: every new attempt, those past the itemization
/// limit, what was let out and the replies logged. None if any can't be read
pub fn log_counts(tap: &str) -> Option<crate::netlog::NetCounts> {
    let get = |c: &str| -> Option<u64> {
        let name = format!("{c}_{tap}");
        let out = helper(
            "nft",
            &["-j", "list", "counter", "inet", TABLE, &name],
            None,
        )
        .ok()?;
        if !out.status.success() {
            return None;
        }
        parse_counter(&out.stdout)
    };
    Some(crate::netlog::NetCounts {
        tries: get("n")?,
        over: get("over")?,
        up: get("up")?,
        down: get("down")?,
    })
}

/// the log's named counters per slot, as prefixes of their names
const COUNTERS: [&str; 4] = ["n", "over", "up", "down"];

fn parse_counter(json: &[u8]) -> Option<u64> {
    let v: serde_json::Value = serde_json::from_slice(json).ok()?;
    v["nftables"]
        .as_array()?
        .iter()
        .find_map(|o| o.get("counter"))?["packets"]
        .as_u64()
}

/// a tap's three log chains and four counters are all in `nft list table`'s
/// text
fn slot_loaded(table: &str, tap: &str) -> bool {
    ["lt", "lu", "ld"]
        .iter()
        .all(|c| table.contains(&format!("chain {c}_{tap} {{")))
        && COUNTERS
            .iter()
            .all(|c| table.contains(&format!("counter {c}_{tap} {{")))
}

/// put running VMs' taps back in the sets, after a reload or a fail-closed
/// flush. a slot whose log chains are still there (an in-place reload, a
/// flush) gets its elements only: its chains and counters stay as they are,
/// so its log counts run on. one made again gets the whole slot
fn readd_running(cfg: &Config) -> Result<()> {
    let mut readd = String::new();
    let mut loaded: Option<String> = None;
    // read the list first: the ledger lock must not be held while nft runs
    let vms = Ledger::open(&cfg.paths.state)?.all();
    for v in vms {
        let (Some(i), Some(mode)) = (v.net_slot, Mode::parse(&v.net)) else {
            continue;
        };
        let s = slot(cfg, i)?;
        if mode != Mode::None && std::path::Path::new("/sys/class/net").join(&s.tap).exists() {
            let table = loaded.get_or_insert_with(|| {
                helper("nft", &["list", "table", "inet", TABLE], None)
                    .ok()
                    .filter(|o| o.status.success())
                    .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
                    .unwrap_or_default()
            });
            readd += &if slot_loaded(table, &s.tap) {
                slot_elements(&s, mode)
            } else {
                slot_script(&s, i, mode)
            };
            if let Some(x) = &v.expose {
                readd += &format!(
                    "add element inet {TABLE} expose {}\n",
                    expose_element(&s, x.vm)
                );
            }
        }
    }
    if !readd.is_empty() {
        nft(&readd, false)?;
    }
    Ok(())
}

/// take the network away. VMs that have one are killed and their taps removed
/// first, so no tap is ever up without the filter in front of it
pub fn down(cfg: &Config) -> Result<usize> {
    let _lock = net_lock(cfg)?;
    let mut killed = 0;
    let led = Ledger::open(&cfg.paths.state)?;
    // one budget for every VM, not one each: the ledger and the network lock
    // are held for the whole loop
    let deadline = std::time::Instant::now() + cgroup::BUDGET;
    for v in led.all() {
        if v.net_slot.is_some() {
            // cancel too: a VM still setting up stops before it launches
            let _ = led.update(&v.id, |x| x.cancel = true);
            match cgroup::kill_by(&v.id, deadline) {
                Ok(()) => killed += 1,
                Err(e) => sys::syslog(&format!("burner net: {} may still be running: {e}", v.id)),
            }
        }
    }
    drop(led);
    for i in taps_present(cfg) {
        tap_down_locked(cfg, i);
    }
    if !taps_present(cfg).is_empty() {
        bail!("some taps couldn't be removed, leaving the filter in place");
    }
    let _ = run("nft", &["delete", "table", "inet", TABLE]);
    let _ = run("nft", &["delete", "table", "ip", NAT_TABLE]);
    routing_down();
    if std::fs::remove_file(cfg.paths.state.join(FORWARD_MARK)).is_ok() {
        let _ = std::fs::write(IP_FORWARD, "0");
    }
    Ok(killed)
}

/// the last public address found for net.block_public_ip and how old that
/// answer is. a stale one stays blocked: the old address is more likely still
/// the router's than not
pub fn public_ip(cfg: &Config) -> Option<(Ipv4Addr, Duration)> {
    if !cfg.net.block_public_ip {
        return None;
    }
    let path = cfg.paths.state.join(PUBLIC_IP);
    let text = std::fs::read_to_string(&path).ok()?;
    #[cfg(target_os = "macos")]
    let text = same_uplink(&text)?;
    let ip = text.trim().parse().ok()?;
    let age = std::fs::metadata(&path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| SystemTime::now().duration_since(t).ok())
        .unwrap_or_default();
    #[cfg(target_os = "macos")]
    if age > PUBLIC_IP_MAX_AGE {
        return None;
    }
    Some((ip, age))
}

/// a public address worth blocking. anything else an outside service says is ignored
pub fn plausible_public(ip: Ipv4Addr) -> bool {
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        || ip.octets()[0] == 100 && ip.octets()[1] & 0xc0 == 64)
}

/// on macOS, the network an address was looked up on: the default route's
/// gateway, its ethernet address, the mac's own address there and the
/// interface. a mac moves between networks, and the address found behind the
/// last router says nothing about the one it's behind now. most home routers
/// are 192.168.1.1, so that alone can't tell them apart. macOS shows the
/// router's ethernet address only to processes it lets onto the local network
/// (arp sees no entry otherwise), so the mac's own dhcp address is in the key
/// too. anything that changes only costs a lookup
#[cfg(target_os = "macos")]
fn uplink() -> Option<String> {
    use crate::macnet::route::{Gateway, lookup};
    let r = lookup(Ipv4Addr::UNSPECIFIED, true).ok()?;
    let me = own_addr(r.index).map_or_else(|| "-".into(), |a| a.to_string());
    Some(match r.gateway {
        Gateway::Inet(gw) => {
            let mac = router_mac(gw).unwrap_or_else(|| "-".into());
            format!("{gw} {mac} {me} {}", r.index)
        }
        Gateway::Link => format!("link {me} {}", r.index),
    })
}

/// the first ipv4 address on interface index
#[cfg(target_os = "macos")]
fn own_addr(index: u16) -> Option<Ipv4Addr> {
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills a list freed below; each entry is only read while
    // the list lives, and if_nametoindex reads a NUL-terminated name from it
    unsafe {
        if libc::getifaddrs(&mut head) != 0 {
            return None;
        }
        let mut found = None;
        let mut cur = head;
        while !cur.is_null() && found.is_none() {
            let ifa = &*cur;
            cur = ifa.ifa_next;
            let sa = ifa.ifa_addr;
            if sa.is_null()
                || i32::from((*sa).sa_family) != libc::AF_INET
                || libc::if_nametoindex(ifa.ifa_name) != u32::from(index)
            {
                continue;
            }
            let sin = &*(sa as *const libc::sockaddr_in);
            found = Some(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)));
        }
        libc::freeifaddrs(head);
        found
    }
}

/// the router's ethernet address, from arp(8): the routing socket and the
/// sysctl table only hand a process that isn't part of macOS a placeholder
#[cfg(target_os = "macos")]
fn router_mac(gw: Ipv4Addr) -> Option<String> {
    let out = sys::run_timeout(
        Command::new("/usr/sbin/arp").args(["-n", &gw.to_string()]),
        None,
        Duration::from_secs(5),
    )
    .ok()?;
    arp_mac(&String::from_utf8_lossy(&out.stdout))
}

/// "? (192.168.1.1) at 58:d6:1f:4c:f:e7 on en0 ifscope [ethernet]", with the
/// leading zeros arp leaves out put back
#[cfg(target_os = "macos")]
fn arp_mac(line: &str) -> Option<String> {
    let mac = line.split(" at ").nth(1)?.split_whitespace().next()?;
    let parts: Vec<u8> = mac
        .split(':')
        .map(|p| u8::from_str_radix(p, 16).ok())
        .collect::<Option<_>>()?;
    (parts.len() == 6 && parts != [2, 0, 0, 0, 0, 0]).then(|| {
        parts
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(":")
    })
}

/// on macOS a cached address older than this doesn't count: a failed lookup
/// there more likely means another network than the same router
#[cfg(target_os = "macos")]
const PUBLIC_IP_MAX_AGE: Duration = Duration::from_secs(3600);

/// the address line, if the file was written on the network the mac is on now
#[cfg(target_os = "macos")]
fn same_uplink(text: &str) -> Option<&str> {
    let mut lines = text.lines();
    let ip = lines.next()?;
    (lines.next().map(str::trim) == Some(uplink()?.as_str())).then_some(ip)
}

/// from the reaper, before check(): ask again when the last answer is 10 min
/// old. the worst a lying service can do is get one more address blocked
pub fn refresh_public_ip(cfg: &Config) {
    if !cfg.net.block_public_ip || public_ip(cfg).is_some_and(|(_, age)| age < PUBLIC_IP_EVERY) {
        return;
    }
    // no default route, no way out to ask
    #[cfg(target_os = "macos")]
    let Some(net) = uplink() else {
        return;
    };
    for url in PUBLIC_IP_URLS {
        let Ok(out) = sys::run_timeout(
            Command::new("curl").args(["-4", "-sSf", "-m", "5", "--max-filesize", "64", url]),
            None,
            Duration::from_secs(8),
        ) else {
            continue;
        };
        let Some(ip) = std::str::from_utf8(&out.stdout)
            .ok()
            .and_then(|s| s.trim().parse::<Ipv4Addr>().ok())
            .filter(|ip| out.status.success() && plausible_public(*ip))
        else {
            continue;
        };
        let path = cfg.paths.state.join(PUBLIC_IP);
        let tmp = path.with_extension("new");
        let text = format!("{ip}\n");
        #[cfg(target_os = "macos")]
        let text = format!("{text}{net}\n");
        if std::fs::write(&tmp, text).is_ok() && std::fs::rename(&tmp, &path).is_ok() {
            return;
        }
    }
    sys::syslog(
        "couldn't look up the public address for net.block_public_ip, keeping the last one",
    );
}

/// from the reaper: keep the blocked set current as routes and addresses change,
/// and if something wiped the table while taps are up, put it back or kill them
pub fn check(cfg: &Config) {
    let has_taps = !taps_present(cfg).is_empty();
    let exists = table_exists();
    if !exists || !log_maps_ok() {
        // a table an older burner loaded (the same filter, without the log),
        // or one something else flushed: the ip rules outlive a flush and
        // only net down takes them away, so a restart of nftables.service
        // leaves them behind. reload it, the same as net up. looked at again
        // under the lock, so a net down that finished meanwhile stays down
        if !has_taps {
            let Ok(_lock) = net_lock(cfg) else { return };
            if (table_exists() || routing_ok(cfg)) && up_locked(cfg).is_err() {
                sys::syslog("burner net: reloading the filter failed");
            }
            return;
        }
        sys::syslog("nft table missing with taps up, reloading");
        if up(cfg).is_err() {
            sys::syslog("reload failed, stopping VMs that have a network");
            let _ = down(cfg);
        }
        return;
    }
    // the default route moved to another interface since the table was
    // loaded (a vpn that took it): the forward and nat rules still name the
    // old one and drop every VM packet. reload, the same as net up now would
    if let Some((was, now)) = uplink_moved(cfg) {
        sys::syslog(&format!(
            "burner net: the uplink is {now} now, not {was}: reloading the filter"
        ));
        if let Err(e) = up(cfg) {
            fail_closed(cfg, &format!("reloading for uplink {now}: {e:#}"));
        }
        return;
    }
    let Ok(_lock) = net_lock(cfg) else {
        sys::syslog("burner net: net.lock stayed busy, filter refresh skipped this pass");
        return;
    };
    let res = routing_up(cfg).context("VM routing").and_then(|()| {
        let b = blocked(cfg)?;
        nft(
            &format!(
                "flush set inet {TABLE} blocked4\nadd element inet {TABLE} blocked4 {{ {} }}\n",
                b.join(", ")
            ),
            false,
        )?;
        readd_running(cfg)
    });
    if let Err(e) = res {
        fail_closed(cfg, &format!("{e:#}"));
    }
}

/// the uplink the loaded table sends VM traffic out of, and the one the
/// config gives now, when they differ
pub fn uplink_moved(cfg: &Config) -> Option<(String, String)> {
    let now = cfg.uplink().ok()?;
    let out = helper(
        "nft",
        &["list", "chain", "ip", NAT_TABLE, "postrouting"],
        None,
    )
    .ok()?;
    let was = nat_uplink(&String::from_utf8_lossy(&out.stdout))?;
    (was != now).then_some((was, now))
}

/// the interface in the nat table's masquerade rule
fn nat_uplink(chain: &str) -> Option<String> {
    chain.lines().find_map(|l| {
        let rest = l.trim().split("oifname \"").nth(1)?;
        let (dev, tail) = rest.split_once('"')?;
        tail.trim()
            .starts_with("masquerade")
            .then(|| dev.to_string())
    })
}

/// the ufw command still needed, if ufw is active and lacks it
pub fn ufw_rule_missing(cfg: &Config) -> Result<Option<String>> {
    let Ok(out) = helper("ufw", &["status"], None) else {
        return Ok(None);
    };
    let status = String::from_utf8_lossy(&out.stdout);
    if !status.contains("Status: active") {
        return Ok(None);
    }
    let uplink = cfg.uplink()?;
    let have = status
        .lines()
        .any(|l| l.contains(&cfg.net.subnet) && l.contains("ALLOW FWD") && l.contains(&uplink));
    Ok((!have).then(|| {
        format!(
            "ufw route allow out on {uplink} from {} comment 'burner VMs'",
            cfg.net.subnet
        )
    }))
}

/// a tap only the VM's own uid and gid (the same number) can open
pub fn tap_up(cfg: &Config, i: u32, mode: Mode, uid: u32) -> Result<Slot> {
    let _lock = net_lock_for(cfg, std::time::Duration::from_secs(60))?;
    if !table_exists() || !routing_ok(cfg) {
        bail!("the VM network isn't set up, run burner net up first (or use --net none)");
    }
    if !log_maps_ok() {
        bail!("the VM network was set up by an older burner, run burner net up again");
    }
    let s = slot(cfg, i)?;
    if mode.fake() && !fake_ok() {
        bail!("this kernel can't redirect connections (nft_redir), --net fake needs it");
    }
    if !sys::which("conntrack") {
        bail!(
            "conntrack not found (package conntrack). burner needs it to clear old connections when a network slot is reused"
        );
    }
    // teardown and the reaper remove a tap before its slot is free, so one that
    // still exists here belongs to something else
    if std::path::Path::new("/sys/class/net").join(&s.tap).exists() {
        bail!(
            "{} already exists, not touching it (burner reap cleans up its own)",
            s.tap
        );
    }
    clear_conntrack(s.guest)?;
    // a mode left from the slot's last VM must never carry over
    drop_elements(&s);
    run(
        "ip",
        &[
            "tuntap",
            "add",
            "dev",
            &s.tap,
            "mode",
            "tap",
            "user",
            &uid.to_string(),
            "group",
            &uid.to_string(),
        ],
    )?;
    // by default linux answers arp on any interface for every address it has,
    // which would let a VM map the host's LAN, vpn and docker addresses
    std::fs::write(format!("/proc/sys/net/ipv4/conf/{}/arp_ignore", s.tap), "1")
        .with_context(|| format!("setting arp_ignore on {}", s.tap))?;
    run(
        "ip",
        &["addr", "add", &format!("{}/30", s.host), "dev", &s.tap],
    )?;
    // the log chains and the pass-through elements in one go
    nft(&slot_script(&s, i, mode), false)?;
    run("ip", &["link", "set", &s.tap, "up"])?;
    Ok(s)
}

/// remove a VM's tap, its filter entries and any connections it left. false when
/// it couldn't be confirmed. takes the network lock, so the reaper can't put
/// the entries back halfway through
pub fn tap_down(cfg: &Config, i: u32) -> bool {
    let Ok(_lock) = net_lock_for(cfg, std::time::Duration::from_secs(60)) else {
        return false;
    };
    tap_down_locked(cfg, i)
}

/// tap_down for a VM's own teardown: its log counters are read first, before
/// they go with the tap, and kept in state/netcount/<id> for the run to read
pub fn tap_down_for(cfg: &Config, i: u32, id: &str) -> bool {
    let Ok(s) = slot(cfg, i) else { return false };
    // the link going is what cuts the VM off, and it needs no lock: a repair
    // stuck with net.lock held must not keep a VM online for the wait
    drop_link(cfg, &s);
    let Ok(_lock) = net_lock_for(cfg, std::time::Duration::from_secs(60)) else {
        return false;
    };
    if let Some(c) = log_counts(&s.tap) {
        let dir = cfg.paths.state.join("netcount");
        if sys::private_dir(&dir).is_ok() {
            let _ = std::fs::write(
                dir.join(id),
                serde_json::json!({"tries": c.tries, "over": c.over, "up": c.up, "down": c.down})
                    .to_string(),
            );
        }
    }
    tap_down_locked(cfg, i)
}

/// with the network lock held: drop burner's taps that no ledger entry owns.
/// the ledger is read under the lock, and taps only come up under it, so a VM
/// starting right now can't have its tap taken for an orphan
pub fn reap_orphan_taps(cfg: &Config) -> Vec<u32> {
    let Ok(_lock) = net_lock_for(cfg, std::time::Duration::from_secs(60)) else {
        return Vec::new();
    };
    let Ok(led) = Ledger::open(&cfg.paths.state) else {
        return Vec::new();
    };
    let used: Vec<u32> = led.all().iter().filter_map(|v| v.net_slot).collect();
    drop(led);
    let gone: Vec<u32> = taps_present(cfg)
        .into_iter()
        .filter(|i| !used.contains(i))
        .collect();
    for &i in &gone {
        tap_down_locked(cfg, i);
    }
    gone
}

fn net_lock_for(cfg: &Config, wait: std::time::Duration) -> Result<sys::Lock> {
    sys::private_dir(&cfg.paths.state)?;
    sys::Lock::exclusive_until(
        &cfg.paths.state.join("net.lock"),
        std::time::Instant::now() + wait,
    )
    .context("the network lock stayed busy")
}

/// the element run --expose adds for a slot's port
fn expose_element(s: &Slot, port: u16) -> String {
    format!("{{ {} . {} . {port} }}", s.tap, s.host)
}

/// run --expose: replies from the VM's `port` to its gateway get back in,
/// for the connections burner run makes to it. the table has to be this
/// burner's layout: an older one has no expose set
pub fn expose_add(cfg: &Config, s: &Slot, port: u16) -> Result<()> {
    let _lock = net_lock_for(cfg, std::time::Duration::from_secs(60))?;
    // the output chain came with the mark, and the gateway rules with the
    // original direction: a table without either lets replies to another
    // local process's connection in
    let input = helper("nft", &["list", "chain", "inet", TABLE, "input"], None)?;
    if run("nft", &["list", "chain", "inet", TABLE, "output"]).is_err()
        || !input.status.success()
        || !input_takes_expose(&String::from_utf8_lossy(&input.stdout))
    {
        bail!("the VM network was set up by a burner without --expose, run burner net up again");
    }
    run(
        "nft",
        &[
            "add",
            "element",
            "inet",
            TABLE,
            "expose",
            &expose_element(s, port),
        ],
    )
}

/// a loaded input chain whose gateway accepts all want the VM's own
/// direction, from nft list chain's text. an older one's took a reply to a
/// connection from the gateway's own port 53 or 29217 too
fn input_takes_expose(listing: &str) -> bool {
    let gw: Vec<&str> = listing
        .lines()
        .map(str::trim)
        .filter(|l| l.contains("@tap_gw") && l.ends_with(" accept"))
        .collect();
    !gw.is_empty() && gw.iter().all(|l| l.contains(" ct direction original "))
}

/// and that taken away again
pub fn expose_del(s: &Slot, port: u16) -> Result<()> {
    run(
        "nft",
        &[
            "delete",
            "element",
            "inet",
            TABLE,
            "expose",
            &expose_element(s, port),
        ],
    )
}

/// the ports the expose set holds for this tap and gateway, from nft list
/// set's text: `"bn3" . 172.29.217.13 . 3000` in its elements
fn exposed_on(listing: &str, tap: &str, host: Ipv4Addr) -> Vec<u16> {
    let Some(at) = listing.find("elements = {") else {
        return Vec::new();
    };
    let body = &listing[at + "elements = {".len()..];
    let body = &body[..body.find('}').unwrap_or(body.len())];
    body.split(',')
        .filter_map(|e| {
            let parts: Vec<&str> = e.split('.').map(str::trim).collect();
            // ifname, then the address's four parts, then the port
            let [name, a, b, c, d, port] = parts[..] else {
                return None;
            };
            let ip: Ipv4Addr = format!("{a}.{b}.{c}.{d}").parse().ok()?;
            (name.trim_matches('"') == tap && ip == host)
                .then(|| port.parse().ok())
                .flatten()
        })
        .collect()
}

fn drop_elements(s: &Slot) {
    // one at a time: a piece that's already gone mustn't keep the others
    for cmd in slot_teardown(&s.tap) {
        let args: Vec<&str> = cmd.split(' ').collect();
        let _ = run("nft", &args);
    }
    // what --expose let back in on this tap, whatever port it was
    if let Ok(o) = helper("nft", &["list", "set", "inet", TABLE, "expose"], None)
        && o.status.success()
    {
        for port in exposed_on(&String::from_utf8_lossy(&o.stdout), &s.tap, s.host) {
            let _ = expose_del(s, port);
        }
    }
    for (set, ip) in [("tap_ip", s.guest), ("tap_gw", s.host)] {
        let _ = run(
            "nft",
            &[
                "delete",
                "element",
                "inet",
                TABLE,
                set,
                &format!("{{ {} . {ip} }}", s.tap),
            ],
        );
    }
    let _ = run(
        "nft",
        &[
            "delete",
            "element",
            "ip",
            NAT_TABLE,
            "fake_taps",
            &format!("{{ {} }}", s.tap),
        ],
    );
    for m in ["web", "open", "fake"] {
        let _ = run(
            "nft",
            &[
                "delete",
                "element",
                "inet",
                TABLE,
                &format!("mode_{m}"),
                &format!("{{ {} }}", s.tap),
            ],
        );
    }
}

fn tap_down_locked(cfg: &Config, i: u32) -> bool {
    let Ok(s) = slot(cfg, i) else { return false };
    drop_elements(&s);
    drop_link(cfg, &s);
    let cleared = clear_conntrack(s.guest).is_ok();
    !std::path::Path::new("/sys/class/net").join(&s.tap).exists() && cleared
}

fn drop_link(cfg: &Config, s: &Slot) {
    let dev = std::path::Path::new("/sys/class/net").join(&s.tap);
    if dev.exists() && ours(cfg, &s.tap) {
        let _ = run("ip", &["link", "delete", &s.tap]);
    }
}

/// drop every tracked connection from a VM address, and every one the host
/// made to it (run --expose's), so whoever gets the slot next can't receive
/// replies meant for the last VM
fn clear_conntrack(ip: Ipv4Addr) -> Result<()> {
    for args in conntrack_clears(ip) {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let out = helper("conntrack", &args, None)?;
        // exit 1 with "0 flow entries" just means there was nothing to delete
        let err = String::from_utf8_lossy(&out.stderr);
        if !out.status.success() && !err.contains(" 0 flow entries") {
            bail!("conntrack {}: {}", args.join(" "), err.trim());
        }
    }
    Ok(())
}

/// conntrack's deletes for a VM address: with it as the original source,
/// then as the original destination
fn conntrack_clears(ip: Ipv4Addr) -> [[String; 3]; 2] {
    ["-s", "-d"].map(|by| ["-D".into(), by.into(), ip.to_string()])
}

/// before each VM had its own uid, every tap belonged to this user
const OLD_USER: &str = "burner";

/// a bnN burner made: a tap owned by a VM uid, or by the old shared user so
/// taps from VMs started before an upgrade still get cleaned up. an unrelated
/// interface that happens to have the same name is left alone
fn ours(cfg: &Config, tap: &str) -> bool {
    let dir = std::path::Path::new("/sys/class/net").join(tap);
    let old = sys::user_ids(OLD_USER).map(|(u, _)| u);
    dir.join("tun_flags").exists()
        && std::fs::read_to_string(dir.join("owner"))
            .ok()
            .and_then(|o| o.trim().parse::<u32>().ok())
            .is_some_and(|o| owned_by_vm(cfg, o, old))
}

fn owned_by_vm(cfg: &Config, owner: u32, old: Option<u32>) -> bool {
    cfg.vm_uids().contains(&owner) || old == Some(owner)
}

/// `{ "bn0", "bn1", ... }`, the name of every tap a subnet of `slots`
/// slots can have: burner's taps, not whatever else starts with bn
pub fn tap_set(slots: u32) -> String {
    let names: Vec<String> = (0..slots.max(1))
        .map(|i| format!("\"{TAP_PREFIX}{i}\""))
        .collect();
    format!("{{ {} }}", names.join(", "))
}

pub fn is_tap(dev: &str) -> bool {
    dev.strip_prefix(TAP_PREFIX)
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// indexes of burner's own taps that exist on the host right now
pub fn taps_present(cfg: &Config) -> Vec<u32> {
    std::fs::read_dir("/sys/class/net")
        .into_iter()
        .flatten()
        .filter_map(|e| {
            let name = e.ok()?.file_name().into_string().ok()?;
            let i: u32 = name.strip_prefix(TAP_PREFIX)?.parse().ok()?;
            (name == format!("{TAP_PREFIX}{i}") && ours(cfg, &name)).then_some(i)
        })
        .collect()
}

/// a vpn's interface, by its name: tun and wireguard on linux, utun on a
/// mac, tailscale, ppp and ipsec ones. burner's own taps never are
pub fn is_vpn_dev(dev: &str) -> bool {
    ["tun", "utun", "wg", "tailscale", "ppp", "ipsec", "gpd"]
        .iter()
        .any(|p| dev.starts_with(p))
}

/// one route as the tunnel check reads it: destination, prefix, interface
/// and table (main on a mac)
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteLine {
    pub dst: Ipv4Addr,
    pub prefix: u8,
    pub dev: String,
    pub table: String,
}

/// a full-tunnel vpn, as the routes show it
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Tunnel {
    /// 0.0.0.0/1 and 128.0.0.0/1 on dev: every address is behind a route
    /// that isn't the default one, and those are blocked
    Halves { dev: String },
    /// the main table's default route is on dev
    Default { dev: String },
    /// linux: a default route on dev in a table of its own (wg-quick,
    /// a tailscale exit node), picked by policy rules
    Policy { dev: String, table: String },
}

/// the full-tunnel vpns these routes have, each interface once
pub fn tunnels(routes: &[RouteLine]) -> Vec<Tunnel> {
    let mut out = Vec::new();
    let has = |dev: &str, net: [u8; 4], prefix: u8| {
        routes
            .iter()
            .any(|r| r.dev == dev && r.prefix == prefix && r.dst == Ipv4Addr::from(net))
    };
    for r in routes.iter().filter(|r| is_vpn_dev(&r.dev)) {
        let t = if r.prefix == 0 && r.table == "main" {
            Tunnel::Default { dev: r.dev.clone() }
        } else if r.prefix == 0 && r.table != "local" && r.table != RT_TABLE {
            // burner's own VM table is the uplink's default route, a vpn's
            // too once the uplink moved there
            Tunnel::Policy {
                dev: r.dev.clone(),
                table: r.table.clone(),
            }
        } else if r.prefix == 1 && r.dst == Ipv4Addr::UNSPECIFIED && has(&r.dev, [128, 0, 0, 0], 1)
        {
            Tunnel::Halves { dev: r.dev.clone() }
        } else {
            continue;
        };
        if !out.contains(&t) {
            out.push(t);
        }
    }
    out
}

/// what a full-tunnel vpn means for VMs, one line each, the same words in
/// doctor and explain. uplink is the interface VM traffic leaves by
pub fn tunnel_words(t: &Tunnel, uplink: Option<&str>) -> String {
    match t {
        Tunnel::Halves { dev } => format!(
            "a full-tunnel vpn is up on {dev} (0.0.0.0/1 and 128.0.0.0/1): VMs can't reach anything while it's up, \
             burner keeps VM traffic out of vpns"
        ),
        Tunnel::Default { dev } => format!(
            "the default route is on {dev}, a vpn: VM traffic goes out through it, into whatever network it leads to"
        ),
        Tunnel::Policy { dev, table } => format!(
            "{dev} has a default route in table {table}, a full-tunnel vpn when a policy rule picks that table: \
             VM packets use burner's own table, so VM traffic leaves outside the vpn, through {} from this host's own address, \
             unless a rule of the vpn's with an earlier priority than burner's catches it first, and then VMs get no network",
            uplink.unwrap_or("the uplink")
        ),
    }
}

/// `ip -j -4 route show table all`, for the tunnel check: the default
/// routes are in it too, as 0.0.0.0/0
pub fn route_lines(json: &[u8]) -> Vec<RouteLine> {
    let v: serde_json::Value = serde_json::from_slice(json).unwrap_or_default();
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(|r| {
            let dst = r["dst"].as_str()?;
            let (dst, prefix) = match dst.split_once('/') {
                _ if dst == "default" => (Ipv4Addr::UNSPECIFIED, 0),
                Some((ip, p)) => (ip.parse().ok()?, p.parse().ok().filter(|&p: &u8| p <= 32)?),
                None => (dst.parse().ok()?, 32),
            };
            Some(RouteLine {
                dst,
                prefix,
                dev: r["dev"].as_str().unwrap_or("?").to_string(),
                table: match &r["table"] {
                    serde_json::Value::String(t) => t.clone(),
                    serde_json::Value::Number(n) => n.to_string(),
                    _ => "main".into(),
                },
            })
        })
        .collect()
}

/// the full-tunnel vpns on this host now. nothing when the routes can't be read
#[cfg(target_os = "linux")]
pub fn tunnels_here() -> Vec<Tunnel> {
    helper("ip", &["-j", "-4", "route", "show", "table", "all"], None)
        .ok()
        .filter(|o| o.status.success())
        .map(|o| tunnels(&route_lines(&o.stdout)))
        .unwrap_or_default()
}

/// net.resolvers that sit in a blocked range, with the range in words. VMs
/// can never reach those. a full tunnel's two halves are left out: they
/// block everything, and the vpn's own line says so. one half alone isn't a
/// tunnel tunnels() reports, so it counts like any route
pub fn blocked_resolvers(
    cfg: &Config,
    blocked: &[Blocked],
    platform: crate::netmodel::Platform,
) -> Vec<(Ipv4Addr, String)> {
    fn half(b: &Blocked, net: Ipv4Addr) -> Option<&str> {
        match &b.why {
            Why::Route { dev, .. } if b.prefix == 1 && b.net == net => Some(dev.as_str()),
            _ => None,
        }
    }
    let tunnel_devs: Vec<&str> = blocked
        .iter()
        .filter_map(|b| half(b, Ipv4Addr::UNSPECIFIED))
        .filter(|dev| {
            is_vpn_dev(dev)
                && blocked
                    .iter()
                    .any(|o| half(o, Ipv4Addr::new(128, 0, 0, 0)) == Some(*dev))
        })
        .collect();
    let full: Vec<Blocked> = blocked
        .iter()
        .filter(|b| {
            let dev =
                half(b, Ipv4Addr::UNSPECIFIED).or_else(|| half(b, Ipv4Addr::new(128, 0, 0, 0)));
            !dev.is_some_and(|d| tunnel_devs.contains(&d))
        })
        .cloned()
        .collect();
    let m = crate::netmodel::Model::new(cfg, Mode::Web, platform, full);
    cfg.net
        .resolvers
        .iter()
        .filter_map(|ip| m.range(*ip).map(|b| (*ip, crate::netmodel::describe(b).1)))
        .collect()
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Severity {
    Ok,
    Warn,
    Fail,
}

/// doctor's dns lines: a resolver VMs can't reach is a FAIL, one that
/// doesn't answer from here a warning. blocked is None when the blocked set
/// couldn't be read
pub fn resolver_checks(
    cfg: &Config,
    blocked: Option<&[Blocked]>,
    platform: crate::netmodel::Platform,
) -> Vec<(Severity, String)> {
    checks_asking(cfg, blocked, platform, |ip| {
        ask_resolver(ip, Duration::from_secs(2))
    })
}

/// doctor's line for burner's own dns: the resolvers it asks for VMs, and
/// whether one answers from here. none at all fails, none answering warns
pub fn upstream_check(cfg: &Config) -> (Severity, String) {
    upstream_check_asking(
        cfg,
        dns_upstreams(cfg).map_err(|e| format!("{e:#}")),
        |ip| ask_resolver(ip, Duration::from_secs(2)),
    )
}

fn upstream_check_asking(
    cfg: &Config,
    ups: std::result::Result<Vec<std::net::IpAddr>, String>,
    ask: impl Fn(Ipv4Addr) -> std::result::Result<Duration, String>,
) -> (Severity, String) {
    let ups = match ups {
        Ok(u) => u,
        Err(e) => {
            return (
                Severity::Fail,
                format!("burner's dns has nobody to ask: {e}"),
            );
        }
    };
    let from = match cfg.net.dns {
        config::Dns::Host => "this host's, from /etc/resolv.conf",
        config::Dns::Resolvers => "net.resolvers",
    };
    let list: Vec<String> = ups.iter().map(|u| u.to_string()).collect();
    let mut tried = Vec::new();
    for u in &ups {
        let std::net::IpAddr::V4(v4) = u else {
            continue;
        };
        match ask(*v4) {
            Ok(t) => {
                return (
                    Severity::Ok,
                    format!(
                        "VMs ask burner, which asks {} ({from}): {v4} answered in {}ms",
                        list.join(", "),
                        t.as_millis()
                    ),
                );
            }
            Err(e) => tried.push(format!("{v4}: {e}")),
        }
    }
    (
        Severity::Warn,
        format!(
            "VMs ask burner, which asks {} ({from}), and none answered from here ({})",
            list.join(", "),
            tried.join("; ")
        ),
    )
}

/// resolver_checks with the question asked by `ask`, for tests
fn checks_asking(
    cfg: &Config,
    blocked: Option<&[Blocked]>,
    platform: crate::netmodel::Platform,
    ask_one: fn(Ipv4Addr) -> std::result::Result<Duration, String>,
) -> Vec<(Severity, String)> {
    let mut out = Vec::new();
    if cfg.net.resolvers.is_empty() {
        out.push((
            Severity::Warn,
            "net.resolvers is empty, so VMs with a network get no dns".to_string(),
        ));
        return out;
    }
    let bad = blocked.map_or_else(Vec::new, |b| blocked_resolvers(cfg, b, platform));
    if blocked.is_none() {
        out.push((
            Severity::Warn,
            "this host's addresses and routes couldn't be read, so whether VMs can reach \
             net.resolvers wasn't checked"
                .to_string(),
        ));
    }
    for (ip, why) in &bad {
        out.push((
            Severity::Fail,
            format!(
                "net.resolvers has {ip}, and VMs can't reach it: {why}. use resolvers outside the \
                 blocked ranges, like 9.9.9.9 and 1.1.1.1"
            ),
        ));
    }
    // behind a full tunnel's halves: blocked like every address while the
    // vpn is up. a warning, the way the vpn's own line is, since no other
    // resolver would do better
    let behind: Vec<String> = cfg
        .net
        .resolvers
        .iter()
        .filter(|ip| !bad.iter().any(|(b, _)| b == *ip))
        .filter(|ip| {
            blocked.is_some_and(|b| {
                b.iter().any(|x| {
                    matches!(&x.why, Why::Route { dev, .. } if x.prefix == 1 && is_vpn_dev(dev))
                        && u32::from(**ip) & config::mask(1) == u32::from(x.net)
                })
            })
        })
        .map(|ip| ip.to_string())
        .collect();
    if !behind.is_empty() {
        out.push((
            Severity::Warn,
            format!(
                "{} behind the full-tunnel vpn's routes, so VMs get no dns while it's up",
                if behind.len() == 1 {
                    format!("net.resolvers {} is", behind[0])
                } else {
                    format!("net.resolvers {} are", behind.join(" and "))
                }
            ),
        ));
    }
    // every one, blocked or not: what answers here is a fact of its own
    let ask: Vec<Ipv4Addr> = cfg.net.resolvers.clone();
    let answers: Vec<(Ipv4Addr, std::result::Result<Duration, String>)> = ask
        .iter()
        .map(|&ip| (ip, std::thread::spawn(move || ask_one(ip))))
        .collect::<Vec<_>>()
        .into_iter()
        .map(|(ip, h)| {
            (
                ip,
                h.join().unwrap_or_else(|_| Err("the check failed".into())),
            )
        })
        .collect();
    let good: Vec<String> = answers
        .iter()
        .filter_map(|(ip, a)| {
            a.as_ref()
                .ok()
                .map(|t| format!("{ip} ({} ms)", t.as_millis()))
        })
        .collect();
    let silent: Vec<String> = answers
        .iter()
        .filter_map(|(ip, a)| a.as_ref().err().map(|e| format!("{ip}: {e}")))
        .collect();
    if !good.is_empty() {
        out.push((
            Severity::Ok,
            format!("{} answer from here", good.join(", ")),
        ));
    }
    if !silent.is_empty() {
        let what = if good.is_empty() {
            "none of net.resolvers answer dns from here, so VMs with a network get no dns"
        } else {
            "VMs get no dns from these, they don't answer from here"
        };
        out.push((
            Severity::Warn,
            format!(
                "{what} ({}). a network that blocks outbound dns does this",
                silent.join(", ")
            ),
        ));
    }
    out
}

/// one dns query from here: the root's NS records, which any resolver has.
/// the time it took, or why there was no good answer
pub fn ask_resolver(ip: Ipv4Addr, limit: Duration) -> std::result::Result<Duration, String> {
    use std::net::UdpSocket;
    let t0 = std::time::Instant::now();
    let id: u16 = sys::random_hex(2)
        .ok()
        .and_then(|h| u16::from_str_radix(&h, 16).ok())
        .unwrap_or(0x6275);
    let mut q = Vec::with_capacity(17);
    q.extend_from_slice(&id.to_be_bytes());
    // recursion desired, one question: ". NS IN"
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    q.extend_from_slice(&[0, 0, 2, 0, 1]);
    let s = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).map_err(|e| e.to_string())?;
    s.connect((ip, 53)).map_err(|e| e.to_string())?;
    s.send(&q).map_err(|e| e.to_string())?;
    let mut buf = [0u8; 1500];
    loop {
        let left = limit.saturating_sub(t0.elapsed());
        if left.is_zero() {
            return Err(format!("no answer in {}s", limit.as_secs()));
        }
        s.set_read_timeout(Some(left)).map_err(|e| e.to_string())?;
        let n = match s.recv(&mut buf) {
            Ok(n) => n,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Err(format!("no answer in {}s", limit.as_secs()));
            }
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                return Err("refused (nothing listens on 53 there)".into());
            }
            Err(e) => return Err(e.to_string()),
        };
        match answer_rcode(&buf[..n], id) {
            Some(0) => return Ok(t0.elapsed()),
            Some(rc) => return Err(format!("answered {}", crate::dns::rcode_name(rc))),
            // someone else's datagram, or not a reply: keep waiting
            None => continue,
        }
    }
}

/// a reply's rcode, if b is a dns reply to id
/// a reply's rcode, if b is a dns reply to id that echoes the one question
/// asked (". NS IN")
fn answer_rcode(b: &[u8], id: u16) -> Option<u8> {
    if b.len() < 17
        || u16::from_be_bytes([b[0], b[1]]) != id
        || b[2] & 0x80 == 0
        || b[4..6] != [0, 1]
        || b[12..17] != [0, 0, 2, 0, 1]
    {
        return None;
    }
    Some(b[3] & 0x0f)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// what `ip -4 rule show` prints with net up's rules in place, the
    /// box's own around them
    const RULES_UP: &str = "0:\tfrom all lookup local\n29216:\tfrom all to 172.29.217.0/24 iif lo lookup main\n29217:\tfrom 172.29.217.0/24 lookup 29217\n32766:\tfrom all lookup main\n32767:\tfrom all lookup default\n";

    #[test]
    fn the_hosts_own_packets_to_a_vm_stay_off_the_vm_table() {
        let r = rules("172.29.217.0/24");
        // ahead of the rule by source, and only for what this host sends:
        // a VM's packets come in on its tap, never lo
        let host = r
            .iter()
            .find(|(_, a, _)| a.iter().any(|w| w == "to"))
            .expect("a rule for packets to the VMs");
        assert!(host.0.parse::<u32>().unwrap() < RULE_PRIO.parse::<u32>().unwrap());
        assert_eq!(
            host.1,
            ["to", "172.29.217.0/24", "iif", "lo", "lookup", "main"]
        );
        let vm = r.iter().find(|(p, _, _)| *p == RULE_PRIO).unwrap();
        assert_eq!(vm.1, ["from", "172.29.217.0/24", "lookup", RT_TABLE]);
        // made first, so the rule by source is never up without it
        assert_eq!(r[0].0, host.0);
    }

    #[test]
    fn routing_is_up_only_with_both_rules() {
        let sub = "172.29.217.0/24";
        assert!(rules_listed(RULES_UP, sub));
        // what every burner before this one set up: the host's dials leak
        let old: String = RULES_UP
            .lines()
            .filter(|l| !l.starts_with("29216:"))
            .map(|l| format!("{l}\n"))
            .collect();
        assert!(!rules_listed(&old, sub));
        // one for all of lo's packets to the VMs isn't the one, nor two
        let loose = RULES_UP.replace(" iif lo lookup main", " lookup main");
        assert!(!rules_listed(&loose, sub));
        let twice = RULES_UP.replace(
            "29217:",
            "29216:\tfrom all to 172.29.217.0/24 iif lo lookup main\n29217:",
        );
        assert!(!rules_listed(&twice, sub));
        assert!(!rules_listed(RULES_UP, "10.9.0.0/24"));
    }

    #[test]
    fn fail_closed_empties_every_pass_set() {
        let s = fail_closed_script();
        for set in ["tap_ip", "tap_gw", "mode_web", "mode_open", "expose"] {
            assert!(
                s.contains(&format!("flush set inet {TABLE} {set}\n")),
                "{set}"
            );
        }
        assert!(!s.contains("blocked4"), "the blocked set stays as it was");
    }

    #[test]
    fn log_chains_never_decide() {
        let cfg = Config::default();
        let s = slot(&cfg, 3).unwrap();
        let script = slot_script(&s, 3, Mode::Web);
        for line in script.lines().filter(|l| l.starts_with("add rule")) {
            for verdict in [
                " accept",
                " drop",
                " reject",
                " queue",
                " jump",
                " goto",
                " continue",
            ] {
                assert!(!line.contains(verdict), "{verdict} in {line}");
            }
        }
        // chains exist before the elements that point at them, and the
        // elements that let traffic through come last, with them
        let chain = script.find("add chain inet burner lt_bn3").unwrap();
        let elem = script.find("add element inet burner log_try").unwrap();
        let pass = script.find("add element inet burner tap_ip").unwrap();
        assert!(chain < elem && elem < pass);
        assert!(script.contains("group 29220 "));
        assert!(script.contains("add element inet burner mode_web { bn3 }"));
        assert!(
            script.contains("flush chain inet burner lt_bn3"),
            "safe to repeat"
        );
        // removal: elements, then chains, then counters
        let down = slot_teardown("bn3").join("\n");
        let e = down.find("delete element inet burner log_try").unwrap();
        let c = down.find("delete chain inet burner lt_bn3").unwrap();
        let n = down.find("delete counter inet burner n_bn3").unwrap();
        for c in ["n_bn3", "over_bn3", "up_bn3", "down_bn3"] {
            assert!(
                script.contains(&format!("add counter inet burner {c}\n")),
                "{c}"
            );
            assert!(
                down.contains(&format!("delete counter inet burner {c}")),
                "{c}"
            );
        }
        // up counts every packet the up chain sees, before its log rules
        let up = script
            .find("add rule inet burner lu_bn3 counter name up_bn3")
            .unwrap();
        assert!(up < script.find("prefix \"o\"").unwrap());
        assert!(e < c && c < n);
        assert_eq!(log_group(1023), 30240);
    }

    #[test]
    fn expose_wants_a_current_input_chain() {
        let cfg = Config::default();
        let r = ruleset_for(&cfg, "eth0", &[], Load::Fresh);
        let input = format!(
            "table inet burner {{\n\tchain input {{\n\t\t{}\n\t}}\n}}\n",
            chain(&r, "input").join("\n\t\t")
        );
        assert!(input_takes_expose(&input));
        // an older table: the gateway's tcp accept took either direction
        let old = input.replacen(
            "tcp dport { 53, 29217 } ct direction original ct state established",
            "tcp dport { 53, 29217 } ct state established",
            1,
        );
        assert_ne!(old, input);
        assert!(!input_takes_expose(&old));
        assert!(!input_takes_expose(""));
    }

    /// the rules of one chain in a ruleset, trimmed: its last block, after
    /// the declaration with its hook
    fn chain<'a>(rules: &'a str, name: &str) -> Vec<&'a str> {
        let start = rules.rfind(&format!("chain {name} {{")).unwrap();
        rules[start..]
            .lines()
            .skip(1)
            .take_while(|l| l.trim() != "}")
            .map(str::trim)
            .collect()
    }

    #[test]
    fn a_reload_goes_in_place() {
        let cfg = Config::default();
        let b = ["10.0.0.0/8".to_string()];
        let fresh = ruleset_for(&cfg, "eth0", &b, Load::Fresh);
        let again = ruleset_for(&cfg, "eth0", &b, Load::InPlace);
        // a fresh load deletes both tables first, a reload deletes nothing
        assert!(fresh.starts_with(
            "table inet burner\ndelete table inet burner\ntable ip burner_nat\ndelete table ip burner_nat\n"
        ));
        assert!(!again.contains("delete"), "{again}");
        assert_eq!(
            fresh.lines().skip(4).collect::<Vec<_>>(),
            again.lines().collect::<Vec<_>>()
        );
        // what it flushes is the base chains and the two shared sets, never
        // a slot's chains, counters, maps or pass-through sets
        let flushed: Vec<&str> = again.lines().filter(|l| l.starts_with("flush")).collect();
        assert_eq!(
            flushed,
            [
                "flush chain inet burner ingress",
                "flush chain inet burner input",
                "flush chain inet burner output",
                "flush chain inet burner forward",
                "flush chain inet burner log_after",
                "flush chain ip burner_nat postrouting",
                "flush set inet burner blocked4",
                "flush set inet burner resolvers",
            ]
        );
        for kept in [
            "tap_ip",
            "tap_gw",
            "expose",
            "mode_web",
            "mode_open",
            "log_try",
            "log_up",
            "log_down",
            "_bn",
        ] {
            assert!(!flushed.iter().any(|l| l.contains(kept)), "{kept}");
        }
        // the flushes come after the declarations, the rules after them
        let decl = again
            .find("type filter hook forward priority filter - 10")
            .unwrap();
        let flush = again.find("flush chain inet burner forward").unwrap();
        let rule = again
            .find("iifname \"bn*\" ip daddr @blocked4 drop")
            .unwrap();
        assert!(decl < flush && flush < rule);
        // declarations hold no rules and no elements: the base chains are
        // only their hook line
        let head = &again[..again.find("flush").unwrap()];
        for c in FILLED_CHAINS.iter().chain(&["postrouting"]) {
            let at = head.find(&format!("chain {c} {{\n")).unwrap();
            let lines: Vec<&str> = head[at..].lines().take(3).map(str::trim).collect();
            assert!(
                lines[1].starts_with("type ") && lines[2] == "}",
                "{c}: {lines:?}"
            );
        }
        assert!(!head.contains("elements"));
        // every rate limit is a set declared up there, none a meter
        assert!(!again.contains("meter"));
        let used: Vec<&str> = again
            .split("update @")
            .skip(1)
            .map(|r| r.split(' ').next().unwrap())
            .collect();
        assert_eq!(used.len(), RATES.len());
        for u in used {
            assert!(
                head.contains(&format!(
                    "set {u} {{ type ifname; size 65535; flags dynamic; }}"
                )),
                "{u}"
            );
        }
        assert!(again.contains("add element inet burner blocked4 { 10.0.0.0/8 }\n"));
        assert!(again.contains("add element inet burner resolvers { 9.9.9.9, 1.1.1.1 }\n"));
        // an empty set is flushed and left empty, nft takes no empty element list
        let none = ruleset_for(&cfg, "eth0", &[], Load::InPlace);
        assert!(none.contains("flush set inet burner blocked4\nflush set inet burner resolvers\n"));
    }

    #[test]
    fn a_readd_keeps_what_a_slot_has() {
        let cfg = Config::default();
        let s = slot(&cfg, 3).unwrap();
        let e = slot_elements(&s, Mode::Open);
        // the elements only: no counter, chain or rule made again
        assert!(e.lines().all(|l| l.starts_with("add element ")), "{e}");
        assert!(e.contains("add element inet burner tap_ip { bn3 . 172.29.217.14 }"));
        assert!(e.contains("add element inet burner tap_gw { bn3 . 172.29.217.13 }"));
        assert!(e.contains("add element inet burner mode_open { bn3 }"));
        assert!(slot_script(&s, 3, Mode::Open).ends_with(&e));
        // what nft list table prints for a slot, on 1.0.9 and 1.1
        let listed = "table inet burner {\n\tcounter n_bn3 {\n\t\tpackets 4 bytes 240\n\t}\n\tcounter over_bn3 {\n\t\tpackets 0 bytes 0\n\t}\n\tcounter up_bn3 {\n\t\tpackets 1 bytes 60\n\t}\n\tcounter down_bn3 {\n\t\tpackets 1 bytes 60\n\t}\n\tchain lt_bn3 {\n\t}\n\tchain lu_bn3 {\n\t}\n\tchain ld_bn3 {\n\t}\n}\n";
        assert!(slot_loaded(listed, "bn3"));
        assert!(!slot_loaded(listed, "bn1"));
        assert!(!slot_loaded(&listed.replace("counter up_bn3 {", ""), "bn3"));
        assert!(!slot_loaded(&listed.replace("chain ld_bn3 {", ""), "bn3"));
        // bn3 isn't bn30's prefix here
        assert!(!slot_loaded(&listed.replace("bn3 ", "bn30 "), "bn3"));
        assert!(!slot_loaded("", "bn3"));
    }

    /// the gateway's dns: the filter only caps a flood, well above the
    /// resolver's own bucket, which sits behind the cache and is the real
    /// limit on what goes upstream. at the bucket's own rate the filter
    /// counted cache hits too and dropped what the cache would answer. dns
    /// straight to net.resolvers has no cache and no bucket behind it, so
    /// its meter stays at the bucket's numbers
    #[test]
    fn gateway_dns_is_capped_above_the_resolvers_bucket() {
        use crate::resolver::{BURST, RATE};
        let cfg = Config::default();
        let r = ruleset_for(&cfg, "eth0", &[], Load::Fresh);
        let meter = |l: &str| -> (f64, f64) {
            let w: Vec<&str> = l.split_whitespace().collect();
            let i = w.iter().position(|x| *x == "rate").unwrap();
            let pps = w[i + 1].trim_end_matches("/second").parse().unwrap();
            (pps, w[i + 3].parse().unwrap())
        };
        let gw: Vec<&str> = chain(&r, "input")
            .into_iter()
            .filter(|l| l.contains("th dport 53") && l.contains("_gwdns_"))
            .collect();
        assert_eq!(gw.len(), 3);
        for l in gw {
            let (pps, burst) = meter(l);
            assert!(pps >= 5.0 * RATE && burst >= 5.0 * BURST, "{l}");
        }
        let direct: Vec<&str> = chain(&r, "forward")
            .into_iter()
            .filter(|l| l.contains("@resolvers update"))
            .collect();
        assert_eq!(direct.len(), 2);
        for l in direct {
            assert_eq!(meter(l), (RATE, BURST), "{l}");
        }
    }

    #[test]
    fn the_net_unit_follows_nftables() {
        let unit = include_str!("../../dist/burner-net.service");
        assert!(
            unit.lines()
                .any(|x| x == "ReloadPropagatedFrom=nftables.service")
        );
        // a stop or restart of nftables.service would run net down, which
        // stops every VM that has a network
        assert!(!unit.contains("PartOf="));
        let after = unit.lines().find(|l| l.starts_with("After=")).unwrap();
        assert!(after.split(' ').any(|w| w == "nftables.service"), "{after}");
        let nix = include_str!("../../dist/nix/module.nix");
        assert!(!nix.contains("partOf"));
        assert!(nix.contains("ReloadPropagatedFrom = \"nftables.service\";"));
        // the nixos firewall accepts burner's taps by name, never by prefix:
        // a bluetooth pan (bnep0) or any other bn... link stays under it
        assert!(!nix.contains("-i bn+ -j nixos-fw-accept"));
        assert!(!nix.contains("bnep"));
        assert!(!nix.contains("iifname \"bn*\" accept"));
        assert!(nix.contains("\"iptables -w -A burner-fw -i ${n} -j nixos-fw-accept\""));
        assert!(nix.contains("tapNames = map (i: \"bn${toString i}\")"));
    }

    #[test]
    fn only_burners_taps_are_filtered_by_name() {
        let cfg = Config::default();
        let r = ruleset_for(&cfg, "eth0", &[], Load::Fresh);
        let taps = tap_set(cfg.net_slots().unwrap());
        assert!(taps.starts_with("{ \"bn0\", \"bn1\", ") && taps.ends_with(", \"bn63\" }"));
        assert!(!taps.contains("bn64") && !taps.contains("bnep"));
        let first = |name: &str| {
            chain(&r, name)
                .into_iter()
                .find(|l| !l.starts_with('#'))
                .unwrap_or_default()
                .to_string()
        };
        assert_eq!(
            first("ingress"),
            format!("iifname \"bn*\" iifname != {taps} return")
        );
        let fwd = chain(&r, "forward");
        // a link that starts with bn and is no tap: to itself, out, in
        assert!(
            fwd.contains(
                &format!(
                    "iifname \"bn*\" iifname != {taps} oifname \"bn*\" oifname != {taps} return"
                )
                .as_str()
            )
        );
        assert!(fwd.contains(
            &format!("iifname \"bn*\" iifname != {taps} oifname != \"bn*\" return").as_str()
        ));
        assert!(fwd.contains(
            &format!("iifname != \"bn*\" oifname \"bn*\" oifname != {taps} return").as_str()
        ));
        // every early return names what makes a side not a tap, so a real
        // tap on either side still meets every check
        for l in fwd.iter().filter(|l| l.ends_with("return")) {
            assert!(
                l.matches("!= { \"bn0\"").count() >= 1 && !l.contains("bnep"),
                "{l} exempts by prefix"
            );
        }
        let input = chain(&r, "input");
        let ret = input
            .iter()
            .position(|l| *l == format!("iifname \"bn*\" iifname != {taps} return"))
            .unwrap();
        assert_eq!(
            input[ret - 1],
            format!("iifname \"bn*\" iifname != {taps} ip daddr 172.29.217.0/24 drop"),
            "a pan has no business at a VM's gateway address"
        );
    }

    #[test]
    fn the_ingress_chain_runs_before_defrag_and_drops_what_it_says() {
        let r = ruleset_for(&Config::default(), "eth0", &[], Load::Fresh);
        let i = chain(&r, "ingress");
        assert!(i.contains(&"iifname \"bn*\" ip frag-off & 0x3fff != 0 drop"));
        assert!(i.contains(&"iifname \"bn*\" update @burner_pps { iifname limit rate over 3000/second burst 6000 packets } drop"));
        // priority -450: ahead of defrag (-400) and conntrack (-200)
        assert!(r.contains(
            "chain ingress {\n        type filter hook prerouting priority -450; policy accept;"
        ));
    }

    #[test]
    fn open_mode_drops_the_mail_ports_the_model_names() {
        let r = ruleset_for(&Config::default(), "eth0", &[], Load::Fresh);
        let ports = crate::netmodel::MAIL.map(|p| p.to_string()).join(", ");
        let want = format!("iifname @mode_open tcp dport {{ {ports} }} drop");
        assert!(chain(&r, "forward").contains(&want.as_str()), "{want}");
    }

    #[test]
    fn the_filter_itself_is_unchanged() {
        let cfg = Config::default();
        let r = ruleset_for(&cfg, "eth0", &["10.0.0.0/8".into()], Load::Fresh);
        // forward: the log's line at the top, the fake taps' drop, then
        // every rule as before
        let fwd: Vec<&str> = chain(&r, "forward")
            .into_iter()
            .filter(|l| !l.starts_with('#'))
            .collect();
        let taps = tap_set(cfg.net_slots().unwrap());
        assert_eq!(
            fwd[..3],
            [
                format!(
                    "iifname \"bn*\" iifname != {taps} oifname \"bn*\" oifname != {taps} return"
                ),
                format!("iifname \"bn*\" iifname != {taps} oifname != \"bn*\" return"),
                format!("iifname != \"bn*\" oifname \"bn*\" oifname != {taps} return")
            ]
        );
        let fwd = &fwd[3..];
        assert_eq!(fwd[0], "iifname \"bn*\" ct state new iifname vmap @log_try");
        assert_eq!(
            fwd[1..3],
            ["iifname @mode_fake drop", "oifname @mode_fake drop"]
        );
        let before = [
            "iifname \"bn*\" meta nfproto ipv6 drop",
            "oifname \"bn*\" meta nfproto ipv6 drop",
            "iifname \"bn*\" iifname . ip saddr != @tap_ip drop",
            "iifname \"bn*\" oifname != \"eth0\" drop",
            "iifname \"bn*\" ip daddr @blocked4 drop",
            "iifname \"bn*\" ct state established,related accept",
            "iifname @mode_web meta l4proto { tcp, udp } th dport 53 ip daddr @resolvers update @burner_dns_web { iifname limit rate 20/second burst 50 packets } accept",
            "iifname @mode_open meta l4proto { tcp, udp } th dport 53 ip daddr @resolvers update @burner_dns_open { iifname limit rate 20/second burst 50 packets } accept",
            "iifname \"bn*\" meta l4proto { tcp, udp } th dport 53 drop",
            "iifname @mode_web icmp type echo-request update @burner_ping_web { iifname limit rate 5/second burst 10 packets } accept",
            "iifname @mode_open icmp type echo-request update @burner_ping_open { iifname limit rate 5/second burst 10 packets } accept",
            "iifname @mode_web tcp dport { 80, 443 } ct state new update @burner_web { iifname limit rate 20/second burst 40 packets } accept",
            "iifname @mode_open tcp dport { 25, 465, 587 } drop",
            "iifname @mode_open ct state new update @burner_open { iifname limit rate 50/second burst 100 packets } accept",
            "iifname \"bn*\" drop",
            "oifname \"bn*\" ct state established,related accept",
            "oifname \"bn*\" drop",
        ];
        assert_eq!(&fwd[3..], &before[..]);
        // input: burner's own dns at the VM's own gateway first, then the
        // log and the drop as before, then nothing else to the VM subnet
        let input: Vec<&str> = chain(&r, "input")
            .into_iter()
            .filter(|l| !l.starts_with('#'))
            .collect();
        assert_eq!(
            input[..2],
            [
                format!("iifname \"bn*\" iifname != {taps} ip daddr 172.29.217.0/24 drop"),
                format!("iifname \"bn*\" iifname != {taps} return")
            ]
        );
        let input = &input[2..];
        assert_eq!(
            input,
            [
                "iifname \"bn*\" iifname . ip daddr @tap_gw tcp dport { 53, 29217 } ct direction original ct state established accept",
                "iifname \"bn*\" iifname . ip daddr . tcp sport @expose ct direction reply ct state established ct mark 0x2062 accept",
                "iifname @mode_fake iifname . ip daddr @tap_gw meta l4proto { tcp, udp } th dport 53 ct direction original update @burner_gwdns_fake { iifname limit rate 200/second burst 400 packets } accept",
                "iifname @mode_fake iifname . ip daddr @tap_gw tcp dport 29217 ct direction original ct status dnat accept",
                "iifname @mode_web iifname . ip daddr @tap_gw meta l4proto { tcp, udp } th dport 53 ct direction original update @burner_gwdns_web { iifname limit rate 200/second burst 400 packets } accept",
                "iifname @mode_open iifname . ip daddr @tap_gw meta l4proto { tcp, udp } th dport 53 ct direction original update @burner_gwdns_open { iifname limit rate 200/second burst 400 packets } accept",
                "iifname \"bn*\" ct state new iifname vmap @log_try",
                "iifname \"bn*\" drop",
                "ip daddr 172.29.217.0/24 drop",
            ]
        );
        // every accept in it names the VM's own gateway on its own tap: the
        // dns and fake ones by tap_gw and only for what the VM started (a
        // local process that binds the gateway and port 53 or 29217 and
        // dials the guest gets no reply in), --expose's by its own set,
        // whose elements are tap . gateway . port, and only for replies
        for l in input.iter().filter(|l| l.ends_with(" accept")) {
            let gw = l.contains("iifname . ip daddr @tap_gw")
                && (l.contains("dport 53") || l.contains("29217"))
                && l.contains(" ct direction original ")
                && !l.contains("ct direction reply");
            let expose = l.contains("iifname . ip daddr . tcp sport @expose")
                && l.contains("ct direction reply ct state established")
                && l.contains(&format!(" ct mark {EXPOSE_MARK:#x} "));
            assert!(gw ^ expose, "{l}");
        }
        assert!(r.contains("set expose { type ifname . ipv4_addr . inet_service; }"));
        // and the mark comes only from burner run's own sockets: output
        // copies it into the ct mark for its own connections to an exposed
        // port, decides nothing, and nothing else sets that ct mark
        assert!(r.contains("type filter hook output priority filter - 10; policy accept;"));
        assert_eq!(
            chain(&r, "output")
                .into_iter()
                .filter(|l| !l.starts_with('#'))
                .collect::<Vec<_>>(),
            [
                "oifname \"bn*\" oifname . ip saddr . tcp dport @expose meta mark 0x2062 ct mark set 0x2062"
            ]
        );
        assert_eq!(r.matches("ct mark set").count(), 1);
        assert_eq!(EXPOSE_MARK & 0xffff_cf00, 0);
        // the redirect, every tcp port but dns, to the gateway's fake port
        let nat = fake_nat_script();
        assert!(nat.contains("iifname @fake_taps tcp dport != 53 ct state new update @burner_fake { iifname limit rate 50/second burst 100 packets } redirect to :29217"));
        assert!(!nat.contains("delete") && nat.contains("flush chain ip burner_nat prerouting"));
        let s = slot(&cfg, 2).unwrap();
        let fake = slot_elements(&s, Mode::FakeSni);
        assert!(fake.contains("add element inet burner mode_fake { bn2 }"));
        assert!(fake.contains("add element ip burner_nat fake_taps { bn2 }"));
        assert!(!slot_elements(&s, Mode::Web).contains("fake_taps"));
        // the log chain after it decides nothing: vmap jumps into chains that
        // only return, and returns, which end it as its accept policy would
        let after = chain(&r, "log_after");
        assert!(r.contains("type filter hook forward priority filter - 9; policy accept;"));
        for l in &after {
            assert!(l.contains(" vmap @log_") || l.ends_with(" return"), "{l}");
            for v in [" accept", " drop", " reject", " queue", " goto"] {
                assert!(!l.contains(v), "{l}");
            }
        }
        assert_eq!(after.len(), 6);
    }

    #[test]
    fn a_slot_clears_both_ways_of_conntrack() {
        // the VM's own connections have it as the source, the host's to it
        // (run --expose's) as the destination: both go before reuse
        let ip = Ipv4Addr::new(172, 29, 217, 14);
        assert_eq!(
            conntrack_clears(ip).map(|a| a.join(" ")),
            ["-D -s 172.29.217.14", "-D -d 172.29.217.14"]
        );
    }

    #[test]
    fn exposed_ports_from_the_listing() {
        let host = Ipv4Addr::new(172, 29, 217, 13);
        let l = "table inet burner {\n\tset expose {\n\t\ttype ifname . ipv4_addr . inet_service\n\t\telements = { \"bn3\" . 172.29.217.13 . 3000, \"bn30\" . 172.29.217.121 . 80,\n\t\t\t     \"bn3\" . 172.29.217.13 . 8080 }\n\t}\n}\n";
        assert_eq!(exposed_on(l, "bn3", host), [3000, 8080]);
        assert!(exposed_on(l, "bn30", host).is_empty());
        assert!(exposed_on("table inet burner { set expose { } }", "bn3", host).is_empty());
        let s = slot(&Config::default(), 3).unwrap();
        assert_eq!(expose_element(&s, 3000), "{ bn3 . 172.29.217.13 . 3000 }");
    }

    #[test]
    fn counters() {
        let j = br#"{"nftables":[{"metainfo":{}},{"counter":{"family":"inet","name":"lt_bn3_n","table":"burner","handle":7,"packets":42,"bytes":2520}}]}"#;
        assert_eq!(parse_counter(j), Some(42));
        assert_eq!(parse_counter(b"{}"), None);
    }

    #[test]
    fn public_ip_answers() {
        for ok in ["8.8.8.8", "1.1.1.1"] {
            assert!(plausible_public(ok.parse().unwrap()), "{ok}");
        }
        for bad in [
            "10.1.0.1",
            "192.168.1.1",
            "172.16.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "0.0.0.0",
            "169.254.169.254",
            "255.255.255.255",
            "224.0.0.1",
            "192.0.2.1",
        ] {
            assert!(!plausible_public(bad.parse().unwrap()), "{bad}");
        }
    }

    /// a homelab box: lan on eth0, a wireguard tunnel, docker, tailscale's
    /// own table (52) and the VM table burner made
    pub(crate) const HOMELAB_ADDRS: &str = r#"[
 {"ifindex":1,"ifname":"lo","addr_info":[{"family":"inet","local":"127.0.0.1","prefixlen":8}]},
 {"ifindex":2,"ifname":"eth0","addr_info":[{"family":"inet","local":"192.168.1.20","prefixlen":24}]},
 {"ifindex":3,"ifname":"wg0","addr_info":[{"family":"inet","local":"10.1.0.5","prefixlen":16}]},
 {"ifindex":4,"ifname":"docker0","addr_info":[{"family":"inet","local":"172.17.0.1","prefixlen":16}]},
 {"ifindex":5,"ifname":"tailscale0","addr_info":[{"family":"inet","local":"100.101.102.103","prefixlen":32}]},
 {"ifindex":9,"ifname":"bn0","addr_info":[{"family":"inet","local":"172.29.217.1","prefixlen":30}]}]"#;
    pub(crate) const HOMELAB_ROUTES: &str = r#"[
 {"dst":"default","gateway":"192.168.1.1","dev":"eth0","table":"29217","flags":[]},
 {"dst":"default","gateway":"192.168.1.1","dev":"eth0","protocol":"dhcp","flags":[]},
 {"dst":"9.9.9.9","gateway":"192.168.1.1","dev":"eth0","protocol":"dhcp","flags":[]},
 {"dst":"10.1.0.0/16","dev":"wg0","protocol":"kernel","scope":"link","prefsrc":"10.1.0.5","flags":[]},
 {"dst":"172.16.98.0/30","gateway":"10.1.0.1","dev":"wg0","flags":[]},
 {"dst":"172.17.0.0/16","dev":"docker0","protocol":"kernel","scope":"link","prefsrc":"172.17.0.1","flags":["linkdown"]},
 {"dst":"172.29.217.0/30","dev":"bn0","protocol":"kernel","scope":"link","prefsrc":"172.29.217.1","flags":[]},
 {"dst":"192.168.1.0/24","dev":"eth0","protocol":"kernel","scope":"link","prefsrc":"192.168.1.20","flags":[]},
 {"dst":"100.100.100.100","dev":"tailscale0","table":"52","flags":[]},
 {"dst":"100.64.0.0/10","dev":"tailscale0","table":"52","flags":[]},
 {"dst":"203.0.114.0/24","dev":"tailscale0","table":"52","flags":[]},
 {"type":"local","dst":"192.168.1.20","dev":"eth0","table":"local","protocol":"kernel","scope":"host","prefsrc":"192.168.1.20","flags":[]},
 {"type":"broadcast","dst":"192.168.1.255","dev":"eth0","table":"local","protocol":"kernel","scope":"link","prefsrc":"192.168.1.20","flags":[]},
 {"type":"local","dst":"127.0.0.0/8","dev":"lo","table":"local","protocol":"kernel","scope":"host","prefsrc":"127.0.0.1","flags":[]}]"#;
    /// a vps: one public address, nothing else
    pub(crate) const VPS_ADDRS: &str = r#"[
 {"ifindex":1,"ifname":"lo","addr_info":[{"local":"127.0.0.1","prefixlen":8}]},
 {"ifindex":2,"ifname":"ens6","addr_info":[{"local":"74.208.113.109","prefixlen":32}]}]"#;
    pub(crate) const VPS_ROUTES: &str = r#"[
 {"dst":"default","gateway":"74.208.113.1","dev":"ens6","protocol":"dhcp","flags":[]},
 {"dst":"74.208.113.1","dev":"ens6","protocol":"dhcp","scope":"link","flags":[]},
 {"type":"local","dst":"74.208.113.109","dev":"ens6","table":"local","protocol":"kernel","scope":"host","flags":[]}]"#;

    /// blocked() before it knew why: the same adds, straight into collapse
    fn old_blocked(
        cfg: &Config,
        public: Option<Ipv4Addr>,
        addrs: &str,
        routes: &str,
        up: &str,
    ) -> Vec<String> {
        let mut nets: Vec<(u32, u8)> = Vec::new();
        let mut add = |c: (Ipv4Addr, u8)| nets.push((u32::from(c.0) & config::mask(c.1), c.1));
        // the list as it was before it had labels
        let old_special = [
            "0.0.0.0/8",
            "10.0.0.0/8",
            "100.64.0.0/10",
            "127.0.0.0/8",
            "168.63.129.16/32",
            "169.254.0.0/16",
            "172.16.0.0/12",
            "192.0.0.0/24",
            "192.0.2.0/24",
            "192.168.0.0/16",
            "198.18.0.0/15",
            "198.51.100.0/24",
            "203.0.113.0/24",
            "224.0.0.0/4",
            "240.0.0.0/4",
        ];
        for s in old_special
            .iter()
            .map(|s| s.to_string())
            .chain(cfg.net.block.iter().cloned())
        {
            add(config::parse_cidr(&s).unwrap());
        }
        add(cfg.subnet().unwrap());
        if let Some(ip) = public {
            add((ip, 32));
        }
        for a in parse_addrs(addrs.as_bytes()).unwrap() {
            add((a.ip, 32));
            add((a.ip, a.prefix));
        }
        for r in parse_routes(routes.as_bytes(), up).unwrap() {
            if r.prefix > 0 {
                add((r.dst, r.prefix));
            }
        }
        collapse(nets)
    }

    fn fixture(public: Option<Ipv4Addr>, addrs: &str, routes: &str, up: &str) -> Vec<Blocked> {
        let mut cfg = Config::default();
        cfg.net.block = vec!["140.82.121.0/24".into()];
        sources_from(
            &cfg,
            public,
            &parse_addrs(addrs.as_bytes()).unwrap(),
            &parse_routes(routes.as_bytes(), up).unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn sources_collapse_to_the_old_set() {
        let mut cfg = Config::default();
        cfg.net.block = vec!["140.82.121.0/24".into()];
        for (public, addrs, routes, up) in [
            (None, HOMELAB_ADDRS, HOMELAB_ROUTES, "eth0"),
            (
                Some(Ipv4Addr::new(81, 2, 3, 4)),
                HOMELAB_ADDRS,
                HOMELAB_ROUTES,
                "eth0",
            ),
            (None, VPS_ADDRS, VPS_ROUTES, "ens6"),
        ] {
            let new: Vec<(u32, u8)> = fixture(public, addrs, routes, up)
                .iter()
                .map(|b| (u32::from(b.net), b.prefix))
                .collect();
            assert_eq!(collapse(new), old_blocked(&cfg, public, addrs, routes, up));
        }
    }

    #[test]
    fn sources_say_why() {
        let b = fixture(
            Some(Ipv4Addr::new(81, 2, 3, 4)),
            HOMELAB_ADDRS,
            HOMELAB_ROUTES,
            "eth0",
        );
        let has = |net: &str, prefix: u8, why: Why| {
            let net: Ipv4Addr = net.parse().unwrap();
            assert!(
                b.iter()
                    .any(|x| x.net == net && x.prefix == prefix && x.why == why),
                "{net}/{prefix} {why:?} in {b:#?}"
            );
        };
        has("192.168.1.20", 32, Why::HostAddr { dev: "eth0".into() });
        has("192.168.1.0", 24, Why::HostNet { dev: "eth0".into() });
        has(
            "172.17.0.0",
            16,
            Why::HostNet {
                dev: "docker0".into(),
            },
        );
        has(
            "172.16.98.0",
            30,
            Why::Route {
                dev: "wg0".into(),
                via: Some(Ipv4Addr::new(10, 1, 0, 1)),
                table: "main".into(),
            },
        );
        has(
            "203.0.114.0",
            24,
            Why::Route {
                dev: "tailscale0".into(),
                via: None,
                table: "52".into(),
            },
        );
        has("81.2.3.4", 32, Why::PublicIp);
        has("140.82.121.0", 24, Why::Config);
        has("172.29.217.0", 24, Why::Subnet);
        has(
            "169.254.0.0",
            16,
            Why::Special {
                label: "cloud metadata and link-local",
            },
        );
        // the dhcp route to the resolver goes the default way, so it stays open
        assert!(!b.iter().any(|x| x.net == Ipv4Addr::new(9, 9, 9, 9)));
        // and the VM table's default route is no destination
        assert!(!b.iter().any(|x| x.prefix == 0));
    }

    #[test]
    fn special_ranges() {
        for s in SPECIAL {
            assert_eq!(u32::from(s.net) & !config::mask(s.prefix), 0, "{}", s.net);
        }
        let label = |ip: [u8; 4]| special(Ipv4Addr::from(ip)).map(|s| s.label);
        assert_eq!(
            label([169, 254, 169, 254]),
            Some("cloud metadata and link-local")
        );
        assert_eq!(label([100, 100, 100, 100]), Some("cgnat and tailscale"));
        assert_eq!(label([255, 255, 255, 255]), Some("reserved and broadcast"));
        assert_eq!(label([140, 82, 112, 3]), None);
        assert_eq!(
            label([168, 63, 129, 16]),
            Some("azure platform (wireserver)")
        );
        assert_eq!(label([168, 63, 129, 17]), None);
    }

    #[test]
    fn unreadable_routes_are_an_error() {
        assert!(parse_routes(b"not json", "eth0").is_err());
        assert!(parse_addrs(b"{").is_err());
        let odd = parse_routes(br#"[{"dst":"10.0.0.0/40","dev":"x"}]"#, "eth0").unwrap();
        assert!(odd.is_empty(), "a prefix over 32 is no route");
    }

    #[test]
    fn collapsing() {
        let v = collapse(vec![
            (0x0a000000, 8),
            (0x0a010000, 16),
            (0x0a010203, 32),
            (0xc0a80000, 16),
            (0x0a000000, 8),
        ]);
        assert_eq!(
            v,
            vec!["10.0.0.0/8".to_string(), "192.168.0.0/16".to_string()]
        );
    }

    #[test]
    fn slots() {
        let cfg = Config::default();
        let s = slot(&cfg, 0).unwrap();
        assert_eq!(
            (s.tap.as_str(), s.host, s.guest),
            (
                "bn0",
                Ipv4Addr::new(172, 29, 217, 1),
                Ipv4Addr::new(172, 29, 217, 2)
            )
        );
        let s = slot(&cfg, 63).unwrap();
        assert_eq!(s.guest, Ipv4Addr::new(172, 29, 217, 254));
        assert!(slot(&cfg, 64).is_err());
    }

    #[test]
    fn tap_owners() {
        let cfg = Config::default();
        let base = cfg.jail.uid_base;
        assert!(owned_by_vm(&cfg, base, None));
        assert!(owned_by_vm(&cfg, base + 1023, None));
        assert!(!owned_by_vm(&cfg, base + 1024, None));
        assert!(!owned_by_vm(&cfg, base - 1, None));
        assert!(!owned_by_vm(&cfg, 0, None));
        assert!(!owned_by_vm(&cfg, 1000, None));
        assert!(owned_by_vm(&cfg, 998, Some(998)));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn public_ip_is_per_network() {
        let Some(here) = uplink() else {
            return;
        };
        assert_eq!(
            same_uplink(&format!("203.0.113.9\n{here}\n")),
            Some("203.0.113.9")
        );
        assert_eq!(same_uplink("203.0.113.9\n192.0.2.1 99\n"), None);
        assert_eq!(same_uplink("203.0.113.9\n"), None, "written before");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn router_macs() {
        assert_eq!(
            arp_mac("? (10.1.0.1) at 58:d6:1f:4c:f:e7 on en0 ifscope [ethernet]").as_deref(),
            Some("58:d6:1f:4c:0f:e7")
        );
        assert_eq!(
            arp_mac("? (10.1.0.1) at (incomplete) on en0 ifscope [ethernet]"),
            None
        );
        assert_eq!(arp_mac("10.1.0.1 (10.1.0.1) -- no entry"), None);
        assert_eq!(arp_mac("? (10.1.0.1) at 2:0:0:0:0:0 on en0"), None);
    }

    /// openvpn with redirect-gateway def1 (or wg-quick with AllowedIPs
    /// 0.0.0.0/1, 128.0.0.0/1): the halves in the main table, the server
    /// through the lan
    const OPENVPN_DEF1: &str = r#"[
 {"dst":"0.0.0.0/1","gateway":"10.8.0.1","dev":"tun0","flags":[]},
 {"dst":"default","gateway":"192.168.1.1","dev":"eth0","protocol":"dhcp","metric":100,"flags":[]},
 {"dst":"10.8.0.0/24","dev":"tun0","protocol":"kernel","scope":"link","prefsrc":"10.8.0.6","flags":[]},
 {"dst":"128.0.0.0/1","gateway":"10.8.0.1","dev":"tun0","flags":[]},
 {"dst":"185.65.135.1","gateway":"192.168.1.1","dev":"eth0","flags":[]},
 {"dst":"192.168.1.0/24","dev":"eth0","protocol":"kernel","scope":"link","prefsrc":"192.168.1.20","flags":[]}]"#;
    /// wg-quick with AllowedIPs 0.0.0.0/0: its own table and fwmark rules,
    /// the main table untouched
    const WG_QUICK: &str = r#"[
 {"dst":"default","dev":"wg0","table":"51820","scope":"link","flags":[]},
 {"dst":"default","gateway":"192.168.1.1","dev":"eth0","protocol":"dhcp","flags":[]},
 {"dst":"192.168.1.0/24","dev":"eth0","protocol":"kernel","scope":"link","prefsrc":"192.168.1.20","flags":[]},
 {"type":"local","dst":"10.64.1.2","dev":"wg0","table":"local","protocol":"kernel","scope":"host","flags":[]}]"#;
    /// openvpn's redirect-gateway without def1: the default route replaced
    const OPENVPN_DEFAULT: &str = r#"[
 {"dst":"default","gateway":"10.8.0.1","dev":"tun0","flags":[]},
 {"dst":"10.8.0.0/24","dev":"tun0","protocol":"kernel","scope":"link","prefsrc":"10.8.0.6","flags":[]},
 {"dst":"185.65.135.1","gateway":"192.168.1.1","dev":"eth0","flags":[]},
 {"dst":"192.168.1.0/24","dev":"eth0","protocol":"kernel","scope":"link","prefsrc":"192.168.1.20","flags":[]}]"#;
    /// a tailscale exit node: a default route in table 52
    const TS_EXIT: &str = r#"[
 {"dst":"default","dev":"tailscale0","table":"52","flags":[]},
 {"dst":"100.100.100.100","dev":"tailscale0","table":"52","flags":[]},
 {"dst":"default","gateway":"192.168.1.1","dev":"eth0","protocol":"dhcp","flags":[]}]"#;

    #[test]
    fn full_tunnels_from_routes() {
        let t = |j: &str| tunnels(&route_lines(j.as_bytes()));
        assert_eq!(t(OPENVPN_DEF1), vec![Tunnel::Halves { dev: "tun0".into() }]);
        assert_eq!(
            t(WG_QUICK),
            vec![Tunnel::Policy {
                dev: "wg0".into(),
                table: "51820".into()
            }]
        );
        assert_eq!(
            t(OPENVPN_DEFAULT),
            vec![Tunnel::Default { dev: "tun0".into() }]
        );
        assert_eq!(
            t(TS_EXIT),
            vec![Tunnel::Policy {
                dev: "tailscale0".into(),
                table: "52".into()
            }]
        );
        // a wireguard tunnel to one network, tailscale without an exit node,
        // one half alone: not full tunnels
        assert!(t(HOMELAB_ROUTES).is_empty());
        assert!(t(r#"[{"dst":"0.0.0.0/1","dev":"tun0","flags":[]}]"#).is_empty());
        assert!(t("not json").is_empty());
        // once the uplink is the vpn, burner's own table names it: that's
        // the vpn's default route in main, not policy routing around it
        let mut moved: Vec<RouteLine> = route_lines(OPENVPN_DEFAULT.as_bytes());
        moved.push(RouteLine {
            dst: Ipv4Addr::UNSPECIFIED,
            prefix: 0,
            dev: "tun0".into(),
            table: RT_TABLE.into(),
        });
        assert_eq!(
            tunnels(&moved),
            vec![Tunnel::Default { dev: "tun0".into() }]
        );
        assert!(!is_vpn_dev("bn3") && !is_vpn_dev("eth0") && is_vpn_dev("utun4"));
        let w = tunnel_words(
            &Tunnel::Halves {
                dev: "utun3".into(),
            },
            None,
        );
        assert!(w.contains("VMs can't reach anything while it's up"), "{w}");
        let w = tunnel_words(
            &Tunnel::Policy {
                dev: "wg0".into(),
                table: "51820".into(),
            },
            Some("eth0"),
        );
        assert!(w.contains("leaves outside the vpn, through eth0"), "{w}");
        assert!(w.contains("earlier priority"), "{w}");
    }

    #[test]
    fn halves_block_everything_and_policy_routing_nothing() {
        use crate::netmodel::{Model, Platform, Proto, Verdict};
        let addrs = r#"[{"ifname":"eth0","addr_info":[{"local":"192.168.1.20","prefixlen":24}]},
            {"ifname":"tun0","addr_info":[{"local":"10.8.0.6","prefixlen":24}]}]"#;
        let cfg = Config::default();
        let model = |routes: &str| {
            let b = sources_from(
                &cfg,
                None,
                &parse_addrs(addrs.as_bytes()).unwrap(),
                &parse_routes(routes.as_bytes(), "eth0").unwrap(),
            )
            .unwrap();
            Model::new(&cfg, Mode::Web, Platform::Linux, b)
        };
        let one = Ipv4Addr::new(1, 1, 1, 1);
        let gh = Ipv4Addr::new(140, 82, 121, 4);
        let m = model(OPENVPN_DEF1);
        assert_ne!(m.expect(one, Proto::Tcp, 443).verdict, Verdict::Allowed);
        assert_ne!(m.expect(gh, Proto::Tcp, 443).verdict, Verdict::Allowed);
        let m = model(WG_QUICK);
        assert_eq!(m.expect(gh, Proto::Tcp, 443).verdict, Verdict::Allowed);
        // and the halves don't count as a resolver problem of their own
        let b = sources_from(
            &cfg,
            None,
            &parse_addrs(addrs.as_bytes()).unwrap(),
            &parse_routes(OPENVPN_DEF1.as_bytes(), "eth0").unwrap(),
        )
        .unwrap();
        assert!(blocked_resolvers(&cfg, &b, crate::netmodel::Platform::Linux).is_empty());
        // with no blocked ranges to check against, doctor says it didn't check
        let unread = checks_asking(&cfg, None, crate::netmodel::Platform::Linux, |_| {
            Err("not asked".into())
        });
        assert!(
            unread
                .iter()
                .any(|(s, m)| *s == Severity::Warn && m.contains("wasn't checked")),
            "{unread:?}"
        );
        // doctor says the resolvers are behind it, as a warning like the vpn's
        let c = |b: &[Blocked]| {
            checks_asking(&cfg, Some(b), crate::netmodel::Platform::Linux, |_| {
                Err("not asked".into())
            })
            .into_iter()
            .filter(|(_, m)| m.contains("behind the full-tunnel") || m.contains("can't reach it"))
            .collect::<Vec<_>>()
        };
        let got = c(&b);
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0].0, Severity::Warn);
        assert!(
            got[0]
                .1
                .starts_with("net.resolvers 9.9.9.9 and 1.1.1.1 are behind"),
            "{got:?}"
        );
        // one half alone isn't a tunnel: 9.9.9.9 and 1.1.1.1 behind it fail
        let one = r#"[{"dst":"0.0.0.0/1","gateway":"10.8.0.1","dev":"tun0","flags":[]},
            {"dst":"default","gateway":"192.168.1.1","dev":"eth0","flags":[]}]"#;
        let b = sources_from(
            &cfg,
            None,
            &parse_addrs(addrs.as_bytes()).unwrap(),
            &parse_routes(one.as_bytes(), "eth0").unwrap(),
        )
        .unwrap();
        let r = blocked_resolvers(&cfg, &b, crate::netmodel::Platform::Linux);
        assert_eq!(r.len(), 2, "{r:?}");
        assert!(r[0].1.contains("0.0.0.0/1 via 10.8.0.1 on tun0"), "{r:?}");
    }

    #[test]
    fn resolvers_in_blocked_ranges() {
        let mut cfg = Config::default();
        cfg.net.resolvers = vec![
            Ipv4Addr::new(192, 168, 1, 53),
            Ipv4Addr::new(9, 9, 9, 9),
            Ipv4Addr::new(10, 1, 0, 2),
        ];
        let b = fixture(None, HOMELAB_ADDRS, HOMELAB_ROUTES, "eth0");
        let r = blocked_resolvers(&cfg, &b, crate::netmodel::Platform::Linux);
        assert_eq!(r.len(), 2, "{r:?}");
        assert_eq!(r[0].0, Ipv4Addr::new(192, 168, 1, 53));
        assert!(r[0].1.contains("192.168.1.0/24 on eth0"), "{r:?}");
        assert!(r[1].1.contains("wg0"), "{r:?}");
    }

    #[test]
    fn dns_replies() {
        let mut r = vec![
            0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 2, 0, 1,
        ];
        assert_eq!(answer_rcode(&r, 0x1234), Some(0));
        assert_eq!(answer_rcode(&r, 0x1235), None);
        r[3] = 0x85;
        assert_eq!(answer_rcode(&r, 0x1234), Some(5));
        // a query, not a reply
        r[2] = 0x01;
        assert_eq!(answer_rcode(&r, 0x1234), None);
        assert_eq!(answer_rcode(&r[..11], 0x1234), None);
        r[2] = 0x81;
        // a header with no question, or another question
        assert_eq!(answer_rcode(&r[..12], 0x1234), None);
        r[14] = 1;
        assert_eq!(answer_rcode(&r, 0x1234), None);
        r[14] = 2;
        r[5] = 0;
        assert_eq!(answer_rcode(&r, 0x1234), None);
        // nothing on a loopback port that never answers
        let e = ask_resolver(Ipv4Addr::new(127, 0, 0, 1), Duration::from_millis(300));
        assert!(e.is_err(), "{e:?}");
    }

    #[test]
    fn doctors_dns_line() {
        let cfg = Config::default();
        let ups = || Ok(vec!["192.168.1.2".parse().unwrap(), "::1".parse().unwrap()]);
        let (sev, msg) = upstream_check_asking(&cfg, ups(), |_| Ok(Duration::from_millis(12)));
        assert_eq!(sev, Severity::Ok);
        assert!(msg.contains("asks 192.168.1.2, ::1 (this host's, from /etc/resolv.conf): 192.168.1.2 answered in 12ms"), "{msg}");
        let (sev, msg) = upstream_check_asking(&cfg, ups(), |_| Err("no answer in 2s".into()));
        assert_eq!(sev, Severity::Warn);
        assert!(
            msg.contains("none answered from here (192.168.1.2: no answer in 2s)"),
            "{msg}"
        );
        let (sev, _) = upstream_check_asking(&cfg, Err("no resolver".into()), |_| unreachable!());
        assert_eq!(sev, Severity::Fail);
    }

    #[test]
    fn resolvers_from_resolv_conf() {
        let text = "# generated\nnameserver 127.0.0.53\noptions edns0 trust-ad\nsearch lan\nnameserver fe80::1%eth0\nnameserver  192.168.1.2  # pi-hole\nnameserver 127.0.0.53\nnameserver 0.0.0.0\nnameserver ::1\nnameserver 9.9.9.9\n";
        let got: Vec<String> = resolv_conf(text).iter().map(|i| i.to_string()).collect();
        assert_eq!(got, ["127.0.0.53", "192.168.1.2", "::1"]);
        assert!(resolv_conf("search lan\n#nameserver 1.1.1.1\n").is_empty());
        let mut cfg = Config::default();
        cfg.net.dns = config::Dns::Resolvers;
        let up: Vec<String> = dns_upstreams(&cfg)
            .unwrap()
            .iter()
            .map(|i| i.to_string())
            .collect();
        assert_eq!(up, ["9.9.9.9", "1.1.1.1"]);
        assert_eq!(dns_source(&cfg), "resolvers");
        // one that can't be read says so, not that it names no resolver
        let e = format!(
            "{:#}",
            host_upstreams(std::path::Path::new("/")).unwrap_err()
        );
        assert!(e.starts_with("reading /: "), "{e}");
    }

    #[test]
    fn the_loaded_uplink() {
        let chain = "table ip burner_nat {\n\tchain postrouting {\n\t\ttype nat hook postrouting priority srcnat; policy accept;\n\t\tip saddr 172.29.217.0/24 oifname \"eth0\" masquerade\n\t}\n}\n";
        assert_eq!(nat_uplink(chain), Some("eth0".into()));
        // what ruleset_for writes reads back the same
        let r = ruleset_for(
            &Config::default(),
            "tun0",
            &["10.0.0.0/8".into()],
            Load::InPlace,
        );
        assert_eq!(nat_uplink(&r), Some("tun0".into()));
        assert_eq!(nat_uplink("table ip burner_nat {\n}\n"), None);
        assert_eq!(nat_uplink("oifname \"eth0\" accept\n"), None);
    }
}
