//! text a guest chose that burner shows or keeps: file names, link targets,
//! argv, http paths and headers. it stays the guest's words, but escaped so
//! it can't break a line, move the cursor or read as something else: bytes
//! that aren't utf-8, the C0 controls, DEL and `\` become `\xHH`, one per
//! byte. the C1 controls and the bidi and zero-width characters become
//! `\u{HHHH}`. everything else stays, so a utf-8 name reads normally. the
//! parser escapes once and the parent checks with is_escaped

/// a char that can't be shown as it is
fn hidden(c: char) -> bool {
    matches!(c,
        '\u{80}'..='\u{9f}'
        | '\u{200b}'..='\u{200f}'
        | '\u{202a}'..='\u{202e}'
        | '\u{2066}'..='\u{2069}'
        | '\u{feff}')
}

pub fn escape(b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len());
    for chunk in b.utf8_chunks() {
        for c in chunk.valid().chars() {
            match c {
                '\\' | '\0'..='\x1f' | '\x7f' => out.push_str(&format!("\\x{:02x}", c as u32)),
                c if hidden(c) => out.push_str(&format!("\\u{{{:04x}}}", c as u32)),
                c => out.push(c),
            }
        }
        for byte in chunk.invalid() {
            out.push_str(&format!("\\x{byte:02x}"));
        }
    }
    out
}

/// whether s could have come out of escape: nothing that needs escaping,
/// and every `\` starts an escape
pub fn is_escaped(s: &str) -> bool {
    let hex = |c: char| c.is_ascii_digit() || ('a'..='f').contains(&c);
    let mut it = s.chars();
    while let Some(c) = it.next() {
        match c {
            '\\' => match it.next() {
                Some('x') => {
                    if !(it.next().is_some_and(hex) && it.next().is_some_and(hex)) {
                        return false;
                    }
                }
                Some('u') => {
                    if it.next() != Some('{') {
                        return false;
                    }
                    let mut n = 0;
                    loop {
                        match it.next() {
                            Some('}') if (4..=6).contains(&n) => break,
                            Some(c) if hex(c) && n < 6 => n += 1,
                            _ => return false,
                        }
                    }
                }
                _ => return false,
            },
            '\0'..='\x1f' | '\x7f' => return false,
            c if hidden(c) => return false,
            _ => {}
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes() {
        for (raw, shown) in [
            (&b"/usr/bin/curl"[..], "/usr/bin/curl"),
            (b"a\nb\tc", "a\\x0ab\\x09c"),
            (b"back\\slash", "back\\x5cslash"),
            (b"\x1b]0;title\x07", "\\x1b]0;title\\x07"),
            (b"del\x7f", "del\\x7f"),
            (b"bad\xff\xfeutf8", "bad\\xff\\xfeutf8"),
            ("caf\u{e9} \u{1f600}".as_bytes(), "caf\u{e9} \u{1f600}"),
            ("nel\u{85}".as_bytes(), "nel\\u{0085}"),
            ("evil\u{202e}txt.exe".as_bytes(), "evil\\u{202e}txt.exe"),
            (
                "zero\u{200b}width\u{feff}".as_bytes(),
                "zero\\u{200b}width\\u{feff}",
            ),
            ("iso\u{2066}late".as_bytes(), "iso\\u{2066}late"),
            (b"", ""),
        ] {
            let e = escape(raw);
            assert_eq!(e, shown, "{raw:?}");
            assert!(is_escaped(&e), "{e}");
        }
        // a 3-byte char cut short is two bytes that aren't utf-8
        assert_eq!(escape(&"\u{20ac}".as_bytes()[..2]), "\\xe2\\x82");
    }

    #[test]
    fn checks() {
        for bad in [
            "a\nb",
            "\\",
            "tail\\",
            "\\n",
            "\\x0",
            "\\xZZ",
            "\\x0A",
            "\\u0085",
            "\\u{85}",
            "\\u{0085",
            "\\u{00g5}",
            "\u{85}",
            "a\u{202e}b",
            "\u{7f}",
        ] {
            assert!(!is_escaped(bad), "{bad:?}");
        }
        assert!(is_escaped("plain /path, \u{e9} and \\x00 and \\u{10ffff}"));
    }
}
