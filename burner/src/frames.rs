//! stderr's frames in the console's stdout bytes, as guest init's head
//! writes them (burner-guest's frame.rs): BURNER-token-FD2:LEN:LINE\n for a
//! line, FD2N: for one no newline follows, LINE without its newline and
//! never with one, and BURNER-token-SYNC\n after a frame the console cut
//! short. it stands alone: burner-guest's tests read this file to check
//! head's console against what burner makes of it
//!
//! a frame is held until it's whole: LEN bytes and then its newline. a
//! newline before LEN bytes, or anything else after them, is a frame the
//! console cut, and it's dropped, stderr never gets a byte of it, and with
//! it the rest of its line (the SYNC that follows a cut). so is a marker
//! start cut short with a SYNC right behind it. anything else that
//! isn't a whole marker is stdout. a frame with another key is stdout (the
//! token in these markers is the key guest init makes for the run and says
//! before the job starts, not the one on the kernel command line), so a job
//! that doesn't get the key can only move or drop its own bytes in the live
//! view; what's kept is init's capture on the result disk

/// a frame's LEN at most: the hold is bounded
pub const FRAME_CAP: usize = 64 << 10;

/// what's held of a frame once its marker is whole
struct Frame {
    /// FD2N: no newline goes after the line
    open: bool,
    /// LEN's digits, until its colon
    digits: Vec<u8>,
    len: Option<usize>,
    body: Vec<u8>,
}

enum Prefix {
    No,
    Partial,
    Frame(bool),
    Sync,
}

pub struct Fd2 {
    /// BURNER-token-FD2:, BURNER-token-FD2N: and BURNER-token-SYNC\n
    plain: Vec<u8>,
    open: Vec<u8>,
    sync: Vec<u8>,
    /// what may be the start of a marker, held until it's one or isn't
    held: Vec<u8>,
    /// a marker start that broke off, held while what follows it may still
    /// be a SYNC, which says it was a frame the console cut
    orphan: Vec<u8>,
    /// where in `orphan` the marker start that last broke off begins: what
    /// is before it is the job's own
    orphan_from: usize,
    frame: Option<Frame>,
    /// a frame was cut by something other than a newline: what's left of
    /// the line it's on, a SYNC in the guest's own case, isn't the job's
    skip: bool,
    /// stderr bytes let out
    shown: u64,
    /// frames dropped as cut
    cut: u64,
}

impl Fd2 {
    pub fn new(token: &str) -> Fd2 {
        Fd2 {
            plain: format!("BURNER-{token}-FD2:").into_bytes(),
            open: format!("BURNER-{token}-FD2N:").into_bytes(),
            sync: format!("BURNER-{token}-SYNC\n").into_bytes(),
            held: Vec::new(),
            orphan: Vec::new(),
            orphan_from: 0,
            frame: None,
            skip: false,
            shown: 0,
            cut: 0,
        }
    }

    /// stderr bytes let out so far
    pub fn shown(&self) -> u64 {
        self.shown
    }

    /// frames dropped because the console cut them
    pub fn cut(&self) -> u64 {
        self.cut
    }

    /// something is held: a marker start or a frame that isn't whole yet
    pub fn holding(&self) -> bool {
        !self.held.is_empty() || self.frame.is_some() || self.skip
    }

    fn prefix(&self) -> Prefix {
        let h = &self.held;
        if *h == self.plain {
            Prefix::Frame(false)
        } else if *h == self.open {
            Prefix::Frame(true)
        } else if *h == self.sync {
            Prefix::Sync
        } else if self.plain.starts_with(h) || self.open.starts_with(h) || self.sync.starts_with(h)
        {
            Prefix::Partial
        } else {
            Prefix::No
        }
    }

    fn drop_frame(&mut self) {
        self.frame = None;
        self.cut += 1;
    }

    /// console bytes in: stdout bytes onto `out`, frames to `err`. `start`
    /// runs when a whole frame goes out, so the stdout before it can go
    /// out first
    pub fn demux(
        &mut self,
        data: &[u8],
        out: &mut Vec<u8>,
        start: &mut impl FnMut(&mut Vec<u8>),
        err: &mut impl FnMut(&[u8]),
    ) {
        let mut i = 0;
        while i < data.len() {
            if self.skip {
                match data[i..].iter().position(|&c| c == b'\n') {
                    Some(p) => {
                        self.skip = false;
                        i += p + 1;
                    }
                    None => i = data.len(),
                }
                continue;
            }
            if let Some(f) = &mut self.frame {
                let b = data[i];
                match f.len {
                    None => {
                        let n = f.digits.len();
                        if b.is_ascii_digit() && n < 6 && !(n == 1 && f.digits[0] == b'0') {
                            f.digits.push(b);
                            i += 1;
                            continue;
                        }
                        let len = std::str::from_utf8(&f.digits)
                            .ok()
                            .and_then(|d| d.parse::<usize>().ok())
                            .filter(|&l| l <= FRAME_CAP);
                        match len {
                            Some(l) if b == b':' => {
                                f.len = Some(l);
                                i += 1;
                            }
                            // cut in the marker: a newline ends it, anything
                            // else goes with the rest of its line
                            _ => {
                                self.drop_frame();
                                if b == b'\n' {
                                    i += 1;
                                } else {
                                    self.skip = true;
                                }
                            }
                        }
                    }
                    Some(len) if f.body.len() < len => {
                        let want = (len - f.body.len()).min(data.len() - i);
                        let part = &data[i..i + want];
                        match part.iter().position(|&c| c == b'\n') {
                            Some(p) => {
                                self.drop_frame();
                                i += p + 1;
                            }
                            None => {
                                f.body.extend_from_slice(part);
                                i += want;
                            }
                        }
                    }
                    Some(_) if b == b'\n' => {
                        let f = self.frame.take().expect("a frame");
                        start(out);
                        err(&f.body);
                        self.shown += f.body.len() as u64;
                        if !f.open {
                            err(b"\n");
                            self.shown += 1;
                        }
                        i += 1;
                    }
                    Some(_) => {
                        self.drop_frame();
                        self.skip = true;
                    }
                }
                continue;
            }
            // the common case: no marker start in sight
            if self.held.is_empty() && data[i] != b'B' {
                let next = data[i..]
                    .iter()
                    .position(|&b| b == b'B')
                    .map_or(data.len(), |p| i + p);
                out.extend_from_slice(&data[i..next]);
                i = next;
                continue;
            }
            self.held.push(data[i]);
            i += 1;
            let mark = self.orphan.len();
            loop {
                match self.prefix() {
                    Prefix::Partial => break,
                    Prefix::Frame(open) => {
                        self.held.clear();
                        out.append(&mut self.orphan);
                        self.orphan_from = 0;
                        self.frame = Some(Frame {
                            open,
                            digits: Vec::new(),
                            len: None,
                            body: Vec::new(),
                        });
                        break;
                    }
                    Prefix::Sync => {
                        self.held.clear();
                        // a marker start right before it was a cut frame's:
                        // what came before that is the job's
                        let from = self.orphan_from.min(self.orphan.len());
                        if self.orphan.len() > from {
                            self.cut += 1;
                        }
                        self.orphan.truncate(from);
                        out.append(&mut self.orphan);
                        self.orphan_from = 0;
                        break;
                    }
                    Prefix::No => {
                        self.orphan_from = mark;
                        self.orphan.push(self.held.remove(0));
                        if self.held.is_empty() {
                            out.append(&mut self.orphan);
                            self.orphan_from = 0;
                            break;
                        }
                    }
                }
            }
        }
    }

    /// the console ended or went over its cap: a marker start goes back to
    /// stdout, a frame that never got whole is a cut one
    pub fn release(&mut self, out: &mut Vec<u8>) {
        out.append(&mut self.orphan);
        self.orphan_from = 0;
        out.append(&mut self.held);
        if self.frame.is_some() {
            self.drop_frame();
        }
        self.skip = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// the console in pieces of `step`: (stdout, stderr, cut frames)
    fn split(con: &[u8], step: usize) -> (Vec<u8>, Vec<u8>, u64) {
        let mut f = Fd2::new("t0k");
        let (mut out, mut err) = (Vec::new(), Vec::new());
        for c in con.chunks(step.max(1)) {
            f.demux(c, &mut out, &mut |_| {}, &mut |b| err.extend_from_slice(b));
        }
        f.release(&mut out);
        assert_eq!(f.shown(), err.len() as u64);
        (out, err, f.cut())
    }

    #[test]
    fn whole_frames_are_stderr() {
        for step in [1, 3, 1000] {
            let (o, e, c) = split(
                b"a\nBURNER-t0k-FD2:3:e\0r\nb BURNER-t0k-FD2N:2:pr\nc\nBURNER-t0k-FD2:0:\n",
                step,
            );
            assert_eq!(
                (o.as_slice(), e.as_slice(), c),
                (&b"a\nb c\n"[..], &b"e\0r\npr\n"[..], 0)
            );
            // another token, a broken marker and a lone B are stdout
            let (o, e, _) = split(b"BURNER-x-FD2:1:e\nBUBURN BURNER-t0k-FD\n", step);
            assert_eq!(o, b"BURNER-x-FD2:1:e\nBUBURN BURNER-t0k-FD\n");
            assert!(e.is_empty());
        }
    }

    #[test]
    fn a_cut_marker_start_takes_none_of_the_jobs_bytes() {
        let marker = b"BURNER-t0k-FD2:";
        for lead in ["B", "BB", "BBB", "BURNER-", "BURNER-t0k-", "x\nB", "xBU"] {
            for cut in 1..marker.len() {
                for step in [1, 3, 1000] {
                    let mut con = lead.as_bytes().to_vec();
                    con.extend_from_slice(&marker[..cut]);
                    con.extend_from_slice(b"BURNER-t0k-SYNC\nafter\n");
                    let (o, e, c) = split(&con, step);
                    let want = format!("{lead}after\n");
                    assert_eq!(
                        String::from_utf8_lossy(&o),
                        want,
                        "lead {lead:?} cut {cut} step {step}"
                    );
                    assert!(e.is_empty() && c == 1, "lead {lead:?} cut {cut}");
                }
            }
        }
    }

    #[test]
    fn a_cut_frame_is_dropped_and_nothing_else_is() {
        let frame = b"BURNER-t0k-FD2:9:abcdefghi\n";
        // cut at every byte of it, then SYNC and stdout: stdout is all
        // there, stderr has none of the cut frame
        for cut in 0..frame.len() {
            for step in [1, 2, 7, 1000] {
                let mut con = b"x\nBURNER-t0k-FD2:2:ok\n".to_vec();
                con.extend_from_slice(&frame[..cut]);
                con.extend_from_slice(b"BURNER-t0k-SYNC\nafter\nBURNER-t0k-FD2:4:more\n");
                let (o, e, c) = split(&con, step);
                assert_eq!(o, b"x\nafter\n", "cut {cut} step {step}");
                assert_eq!(e, b"ok\nmore\n", "cut {cut} step {step}");
                assert_eq!(c, u64::from(cut > 0), "cut {cut} step {step}");
            }
        }
        // a newline before LEN bytes, a wrong byte after them (and the rest
        // of that line), bad digits
        for con in [
            &b"BURNER-t0k-FD2:5:ab\nnext\n"[..],
            b"BURNER-t0k-FD2:2:abXout\nnext\n",
            b"BURNER-t0k-FD2:07:abcdefg\nnext\n",
            b"BURNER-t0k-FD2:999999:\nnext\n",
            b"BURNER-t0k-FD2:x\nnext\n",
        ] {
            let (o, e, c) = split(con, 1000);
            assert!(e.is_empty() && c == 1, "{:?}", String::from_utf8_lossy(con));
            assert_eq!(o, b"next\n", "{:?}", String::from_utf8_lossy(con));
        }
        // the console ends inside one
        let (o, e, c) = split(b"o\nBURNER-t0k-FD2:4:ab", 1000);
        assert_eq!((o.as_slice(), e.as_slice(), c), (&b"o\n"[..], &b""[..], 1));
        // a marker start the console ended on is stdout, it could be the job's
        let (o, _, c) = split(b"o\nBURNER-t", 1000);
        assert_eq!((o.as_slice(), c), (&b"o\nBURNER-t"[..], 0));
        // a frame past the cap is a cut one
        let mut big = format!("BURNER-t0k-FD2:{}:", FRAME_CAP + 1).into_bytes();
        big.extend(vec![b'x'; 10]);
        big.extend_from_slice(b"\nend\n");
        let (o, e, c) = split(&big, 4096);
        assert_eq!(
            (e.as_slice(), c, o.as_slice()),
            (&b""[..], 1, &b"end\n"[..])
        );
    }
}
