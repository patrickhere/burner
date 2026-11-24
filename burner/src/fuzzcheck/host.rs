//! the host side's fuzz checks: what burner run, the -H client and the
//! network log's producers parse

use super::Check;
use crate::result::accept_meta;

pub const TARGETS: &[(&str, Check)] = &[("meta_json", meta_json)];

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
