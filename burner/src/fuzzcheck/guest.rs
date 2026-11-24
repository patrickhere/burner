//! the guest side's fuzz checks: guest protocol 2's records, the report's
//! parsers and the text they keep

use super::Check;
use crate::guesttext;

pub const TARGETS: &[(&str, Check)] = &[("guest_text", guest_text)];

/// guest bytes as burner shows them: whatever comes in, what goes out passes
/// is_escaped, and is_escaped takes any string without panicking
pub fn guest_text(data: &[u8]) {
    let e = guesttext::escape(data);
    assert!(guesttext::is_escaped(&e), "{e:?}");
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = guesttext::is_escaped(s);
    }
}
