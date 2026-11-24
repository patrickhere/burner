//! what --report shows, and the guest's records behind it. the parser child
//! turns guest init's lines (the stand-in's calls now; exec events and the
//! file list as they come) into one json object on fd 6, and the parent
//! reads that back as hostile: strict types, every guest string checked to
//! be escaped, every word one burner writes, every list cut to its cap

use serde::{Deserialize, Serialize};

use super::record::Service;
use crate::guesttext;

/// result/services as guest init copies it
pub const SERVICES_CAP: u64 = 256 << 10;
/// the stand-in's calls kept as rows; past this they're counted
pub const SERVICE_ROWS: usize = 500;
/// a guest line past this is dropped and counted
const LINE_CAP: usize = 20 << 10;
/// arguments kept per call, and characters per argument after escaping
const ARGS: usize = 64;
const ARG_CHARS: usize = 256;
/// what the parent reads back of fd 6
pub const REPORT_CAP: u64 = 1 << 20;

/// fd 6's one line
#[derive(Serialize, Deserialize, Debug, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct GuestReport {
    /// the calls, the first SERVICE_ROWS of them
    pub services: Vec<Service>,
    /// every call the stand-in wrote down, rows or not
    pub services_calls: u64,
    /// guest init cut its copy at SERVICES_CAP
    pub services_cut: bool,
    /// lines that didn't parse, dropped
    pub services_bad: u64,
}

impl GuestReport {
    pub fn is_empty(&self) -> bool {
        self.services_calls == 0 && self.services_bad == 0 && !self.services_cut
    }
}

/// the bytes of a hex word, `=` for none
fn unhex(w: &str) -> Option<Vec<u8>> {
    if w == "=" {
        return Some(Vec::new());
    }
    if w.is_empty() || !w.len().is_multiple_of(2) {
        return None;
    }
    (0..w.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(w.get(i..i + 2)?, 16).ok())
        .collect()
}

/// guest text as the report keeps it: escaped, cut to `max` characters
fn text(b: &[u8], max: usize) -> String {
    let e = guesttext::escape(b);
    if e.chars().count() <= max {
        return e;
    }
    // cut on a char, never inside an escape
    let mut out = String::new();
    for c in e.chars() {
        if out.chars().count() >= max {
            break;
        }
        out.push(c);
    }
    while !guesttext::is_escaped(&out) {
        out.pop();
    }
    out
}

const TOOLS: &[&str] = &["systemctl", "service", "rc-service", "rc-update", "systemd"];
const SOURCES: &[&str] = &["stand-in", "systemd"];
const STATES: &[&str] = &["asked", "enabled", "running", "failed"];

/// `w` when it's one of `words`
fn word(words: &[&'static str], w: &str) -> Option<&'static str> {
    words.iter().copied().find(|x| *x == w)
}

/// one line of result/services: S UPTIME UID SOURCE STATES TOOL ARG...
fn service_line(l: &[u8], t0: Option<f64>) -> Option<Service> {
    if l.len() > LINE_CAP {
        return None;
    }
    let l = std::str::from_utf8(l).ok()?;
    let mut f = l.split(' ');
    if f.next()? != "S" {
        return None;
    }
    let up = f.next()?;
    let t = match up {
        "-" => None,
        u => {
            let u: f64 = u
                .parse()
                .ok()
                .filter(|u: &f64| u.is_finite() && *u >= 0.0)?;
            t0.map(|t0| ((u - t0).max(0.0) * 1000.0).round() / 1000.0)
        }
    };
    let uid = match f.next()? {
        "-" => None,
        u => Some(u.parse().ok()?),
    };
    let source = word(SOURCES, f.next()?)?;
    let states = match f.next()? {
        "-" => Vec::new(),
        s => s
            .split(',')
            .map(|w| STATES.iter().find(|x| **x == w).map(|x| x.to_string()))
            .collect::<Option<Vec<_>>>()?,
    };
    let tool = word(TOOLS, f.next()?)?;
    let mut argv = Vec::new();
    for w in f {
        let b = unhex(w)?;
        if argv.len() < ARGS {
            argv.push(text(&b, ARG_CHARS));
        }
    }
    Some(Service {
        t,
        tool: tool.to_string(),
        argv,
        uid,
        source: source.to_string(),
        states,
    })
}

/// guest init's start time for the job, result/t0: seconds since boot
pub fn t0_of(raw: &str) -> Option<f64> {
    raw.trim()
        .parse()
        .ok()
        .filter(|t: &f64| t.is_finite() && *t >= 0.0)
}

/// the child: result/services into rows
pub fn services(raw: &[u8], t0: Option<f64>, cut: bool) -> GuestReport {
    let mut r = GuestReport {
        services_cut: cut,
        ..GuestReport::default()
    };
    let raw = &raw[..raw.len().min(SERVICES_CAP as usize)];
    let mut lines: Vec<&[u8]> = raw.split(|&b| b == b'\n').collect();
    // a last line without its newline was cut, by the cap or the VM stopping
    if lines.last().is_some_and(|l| !l.is_empty()) && !raw.ends_with(b"\n") {
        lines.pop();
        r.services_bad += 1;
    }
    for l in lines.into_iter().filter(|l| !l.is_empty()) {
        match service_line(l, t0) {
            Some(s) => {
                r.services_calls += 1;
                if r.services.len() < SERVICE_ROWS {
                    r.services.push(s);
                }
            }
            None => r.services_bad += 1,
        }
    }
    r
}

/// the parent: fd 6 as the child left it. None when it isn't one this
/// burner wrote: the caller treats that as not seen, never as empty
pub fn reread(b: &[u8]) -> Option<GuestReport> {
    if b.is_empty() {
        return Some(GuestReport::default());
    }
    if b.len() as u64 > REPORT_CAP {
        return None;
    }
    let r: GuestReport = serde_json::from_slice(b).ok()?;
    let ok_service = |s: &Service| {
        TOOLS.contains(&s.tool.as_str())
            && SOURCES.contains(&s.source.as_str())
            && s.states.iter().all(|w| STATES.contains(&w.as_str()))
            && s.argv.len() <= ARGS
            && s.argv
                .iter()
                .all(|a| a.chars().count() <= ARG_CHARS && guesttext::is_escaped(a))
            && s.t.is_none_or(|t| t.is_finite() && t >= 0.0)
    };
    let fits = r.services.len() <= SERVICE_ROWS
        && r.services.len() as u64 <= r.services_calls
        && r.services.iter().all(ok_service);
    fits.then_some(r)
}

/// the end line a run whose stand-in got calls gets without --report, and
/// the json warning's words (burner's only: the calls are guest text)
pub fn stand_in_line(r: &GuestReport) -> Option<(String, String)> {
    let n = r.services_calls;
    if n == 0 {
        return None;
    }
    let calls = if n == 1 { "call" } else { "calls" };
    let warning = format!("the systemctl stand-in got {n} {calls} and started nothing");
    let shown: Vec<String> = r
        .services
        .iter()
        .take(2)
        .map(|s| {
            let a = s.argv.join(" ");
            let a = if a.chars().count() > 40 {
                a.chars().take(37).collect::<String>() + "..."
            } else {
                a
            };
            if s.tool == "systemctl" {
                a
            } else {
                format!("{} {a}", s.tool)
            }
        })
        .collect();
    let more = n.saturating_sub(shown.len() as u64);
    let mut line = format!("{warning}: {}", shown.join(", "));
    if more > 0 {
        line += &format!(", +{more} more");
    }
    line += " (--report lists them)";
    Some((line, warning))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> String {
        s.bytes().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn stand_in_calls() {
        let raw = format!(
            "S 12.500 0 stand-in asked systemctl {}\nS 13.000 1000 stand-in - systemctl {} {}\nS - - stand-in asked service {} {} =\n",
            hex("daemon-reload"),
            hex("is-active"),
            hex("foo"),
            hex("tailscaled"),
            hex("start"),
        );
        let r = services(raw.as_bytes(), Some(10.0), false);
        assert_eq!((r.services_calls, r.services_bad), (3, 0));
        assert_eq!(r.services[0].t, Some(2.5));
        assert_eq!(r.services[0].argv, ["daemon-reload"]);
        assert_eq!(r.services[1].uid, Some(1000));
        assert!(r.services[1].states.is_empty());
        assert_eq!(r.services[2].argv, ["tailscaled", "start", ""]);
        assert_eq!((r.services[2].t, r.services[2].uid), (None, None));
        assert_eq!(reread(&serde_json::to_vec(&r).unwrap()), Some(r));
        let (line, warn) = stand_in_line(&services(raw.as_bytes(), None, false)).unwrap();
        assert_eq!(
            line,
            "the systemctl stand-in got 3 calls and started nothing: daemon-reload, is-active foo, +1 more (--report lists them)"
        );
        assert_eq!(
            warn,
            "the systemctl stand-in got 3 calls and started nothing"
        );
    }

    #[test]
    fn hostile_lines() {
        let bad = [
            "X 1 0 stand-in - systemctl 61".to_string(),
            "S 1 0 shim - systemctl 61".into(),
            "S 1 0 stand-in started systemctl 61".into(),
            "S 1 0 stand-in - bash 61".into(),
            "S 1 0 stand-in - systemctl 6".into(),
            "S 1 0 stand-in - systemctl zz".into(),
            "S nan 0 stand-in - systemctl 61".into(),
            "S 1 -3 stand-in - systemctl 61".into(),
            format!("S 1 0 stand-in - systemctl {}", "61".repeat(LINE_CAP)),
        ];
        for l in &bad {
            let r = services(format!("{l}\n").as_bytes(), None, false);
            assert_eq!((r.services_calls, r.services_bad), (0, 1), "{l}");
        }
        // controls, bidi and backslashes come out escaped, long args cut
        let odd = format!(
            "S 1 0 stand-in asked systemctl {} {} {}\n",
            hex("a\u{1b}[31m\u{202e}b\\"),
            "ff00",
            hex(&"x".repeat(400))
        );
        let r = services(odd.as_bytes(), None, false);
        assert_eq!(r.services[0].argv[0], "a\\x1b[31m\\u{202e}b\\x5c");
        assert_eq!(r.services[0].argv[1], "\\xff\\x00");
        assert_eq!(r.services[0].argv[2].len(), ARG_CHARS);
        // a cut last line is dropped, rows stop at their cap
        let many = format!("S 1 0 stand-in - systemctl {}\n", hex("x")).repeat(SERVICE_ROWS + 5);
        let r = services(format!("{many}S 1 0 stand").as_bytes(), None, true);
        assert_eq!(
            (
                r.services.len(),
                r.services_calls,
                r.services_bad,
                r.services_cut
            ),
            (SERVICE_ROWS, SERVICE_ROWS as u64 + 5, 1, true)
        );
        // the parent refuses what the child would never write
        let mut forged = services(odd.as_bytes(), None, false);
        forged.services[0].argv[0] = "\u{1b}]0;x".into();
        assert_eq!(reread(&serde_json::to_vec(&forged).unwrap()), None);
        let mut forged = services(odd.as_bytes(), None, false);
        forged.services[0].tool = "bash".into();
        assert_eq!(reread(&serde_json::to_vec(&forged).unwrap()), None);
        assert_eq!(reread(br#"{"services":[],"services_calls":0,"services_cut":false,"services_bad":0,"x":1}"#), None);
        assert_eq!(reread(b""), Some(GuestReport::default()));
    }
}
