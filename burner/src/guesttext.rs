//! text a guest chose that burner shows or keeps: file names, link targets,
//! argv, http paths and headers. it stays the guest's words, but escaped so
//! it can't break a line, move the cursor or read as something else: bytes
//! that aren't utf-8, the C0 controls, DEL and `\` become `\xHH`, one per
//! byte. the C1 controls, the bidi, zero-width and line and paragraph
//! separator characters, the soft hyphen, the fillers and the unicode tags
//! (the default-ignorable characters except the variation selectors) become
//! `\u{HHHH}`. everything else stays, so a utf-8 name reads normally. the
//! parser escapes once and the parent checks with is_escaped

/// a char that can't be shown as it is
fn hidden(c: char) -> bool {
    matches!(c,
        '\u{80}'..='\u{9f}'
        | '\u{ad}'
        | '\u{34f}'
        | '\u{61c}'
        | '\u{115f}'..='\u{1160}'
        | '\u{17b4}'..='\u{17b5}'
        | '\u{180b}'..='\u{180f}'
        | '\u{200b}'..='\u{200f}'
        | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}'
        | '\u{3164}'
        | '\u{feff}'
        | '\u{ffa0}'
        | '\u{fff0}'..='\u{fffb}'
        | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d17a}'
        | '\u{e0000}'..='\u{e00ff}'
        | '\u{e01f0}'..='\u{e0fff}')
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

/// whether s is exactly what escape writes for some bytes: nothing that
/// needs escaping, every `\` starts an escape, and each escape is the one
/// escape would have used (no `\x2f` for `/`, no `\u{001b}` for ESC)
pub fn is_escaped(s: &str) -> bool {
    unescape(s).is_some_and(|b| escape(&b) == s)
}

/// a string an older burner wrote, with a character it didn't escape yet
/// (a soft hyphen, a tag) left as it was, in the form this one writes. None
/// when s has no such character or isn't escaped text at all
pub fn upgrade(s: &str) -> Option<String> {
    if !s.chars().any(hidden) {
        return None;
    }
    unescape(s).map(|b| escape(&b))
}

/// the bytes behind an escaped string, None when an escape is malformed
fn unescape(s: &str) -> Option<Vec<u8>> {
    let hex = |c: char| c.to_digit(16).filter(|_| !c.is_ascii_uppercase());
    let mut out = Vec::with_capacity(s.len());
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c != '\\' {
            let mut buf = [0; 4];
            out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            continue;
        }
        match it.next()? {
            'x' => {
                let hi = hex(it.next()?)?;
                let lo = hex(it.next()?)?;
                out.push((hi * 16 + lo) as u8);
            }
            'u' => {
                if it.next()? != '{' {
                    return None;
                }
                let mut n = 0u32;
                let mut digits = 0;
                loop {
                    match it.next()? {
                        '}' if (4..=6).contains(&digits) => break,
                        c if digits < 6 => {
                            n = n * 16 + hex(c)?;
                            digits += 1;
                        }
                        _ => return None,
                    }
                }
                let mut buf = [0; 4];
                out.extend_from_slice(char::from_u32(n)?.encode_utf8(&mut buf).as_bytes());
            }
            _ => return None,
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_and_format_controls_are_escaped() {
        for c in [
            '\u{061c}', '\u{2028}', '\u{2029}', '\u{2060}', '\u{2064}', '\u{2065}', '\u{206a}',
            '\u{206f}', '\u{fff9}', '\u{fffb}',
        ] {
            let want = format!("\\u{{{:04x}}}", c as u32);
            assert_eq!(escape(c.to_string().as_bytes()), want, "{c:?}");
        }
    }

    #[test]
    fn an_older_burner_s_text_is_upgraded() {
        // written before the soft hyphen and the tags were escaped
        let old = "a\u{ad}b\\x0a\u{e0041}";
        assert!(!is_escaped(old));
        let new = upgrade(old).unwrap();
        assert_eq!(new, "a\\u{00ad}b\\x0a\\u{e0041}");
        assert!(is_escaped(&new));
        // nothing to upgrade, or not escaped text to begin with
        assert_eq!(upgrade("plain"), None);
        assert_eq!(upgrade("\\x2f"), None);
        assert_eq!(upgrade("bad\u{ad}\\q"), None);
    }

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
            ("arabic\u{61c}mark".as_bytes(), "arabic\\u{061c}mark"),
            (
                "join\u{2060}er\u{2064}\u{180e}".as_bytes(),
                "join\\u{2060}er\\u{2064}\\u{180e}",
            ),
            (
                "soft\u{ad}hy\u{2028}ph\u{2029}en".as_bytes(),
                "soft\\u{00ad}hy\\u{2028}ph\\u{2029}en",
            ),
            (
                "tag\u{e0001}s\u{e0041}\u{e007f}".as_bytes(),
                "tag\\u{e0001}s\\u{e0041}\\u{e007f}",
            ),
            (
                "fill\u{34f}\u{115f}\u{3164}\u{ffa0}\u{17b4}".as_bytes(),
                "fill\\u{034f}\\u{115f}\\u{3164}\\u{ffa0}\\u{17b4}",
            ),
            (
                "ctl\u{2065}\u{206a}\u{206f}\u{180b}\u{1d173}".as_bytes(),
                "ctl\\u{2065}\\u{206a}\\u{206f}\\u{180b}\\u{1d173}",
            ),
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
            "\u{ad}",
            "a\u{2028}b",
            "\u{e0041}",
            "\u{2065}",
            "\u{7f}",
        ] {
            assert!(!is_escaped(bad), "{bad:?}");
        }
        assert!(is_escaped(
            "plain /path, \u{e9} and \\x00 and \\u{202e} and \\xff"
        ));
        // only the form escape itself writes
        for other in [
            "\\x2f",
            "\\u{001b}",
            "\\u{002f}",
            "\\u{ffffff}",
            "\\u{d800}",
            "\\u{10ffff}",
            "\\xc3\\xa9",
            "\\u{00e9}",
        ] {
            assert!(!is_escaped(other), "{other}");
        }
    }
}
