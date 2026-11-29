//! a stream's live view as guest init's head leaves it in result/live.out
//! and result/live.err (burner-guest's frame.rs says when each state is
//! written), and where burner's print of the kept copy starts after it, so
//! the user gets each byte once. it stands alone: burner-guest's tests read
//! this file to check head's states against what burner does with them

/// the live view's length at most, per stream
pub const LIVE: u64 = 65536;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum View {
    /// head started and nothing more is known: it was killed in the head.
    /// its file has no byte the console didn't get
    Open,
    /// the head is out on the console and in its file
    Complete,
    /// the console stopped after the stream's first N bytes
    Failed(u64),
    /// the head's file couldn't be written
    Lost,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct State {
    pub view: View,
    /// head read the stream to its end and wrote the total
    pub ended: bool,
}

/// the state file's line. anything it doesn't read as is open and not
/// ended, so a garbled state never passes for a complete one
pub fn parse(s: &str) -> State {
    let open = State {
        view: View::Open,
        ended: false,
    };
    let Some(line) = s.strip_suffix('\n') else {
        return open;
    };
    let (line, ended) = match line.strip_suffix(" end") {
        Some(l) => (l, true),
        None => (line, false),
    };
    let view = match line {
        "open" => View::Open,
        "complete" => View::Complete,
        "lost" => View::Lost,
        l => match l
            .strip_prefix("failed ")
            .and_then(|n| n.parse::<u64>().ok().filter(|v| v.to_string() == n))
            .filter(|&n| n <= LIVE)
        {
            Some(n) => View::Failed(n),
            None => return open,
        },
    };
    State { view, ended }
}

/// what of a stream burner can't give once, said with it
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gap {
    /// head was killed before the stream ended: what came after the last
    /// byte kept isn't there
    Cut,
    /// the guest couldn't keep the head, so the kept copy past it can't be
    /// put in its place and none of it is printed
    Lost,
}

impl Gap {
    pub fn say(self, what: &str) -> String {
        match self {
            Gap::Cut => format!(
                "{what}'s capture in the VM was stopped before the output ended, so what came after the last byte shown may be missing"
            ),
            Gap::Lost => format!(
                "the VM couldn't keep {what}'s first 64K, so the rest of {what} can't be put after the live view and isn't shown"
            ),
        }
    }
}

/// what else is said about where the print starts
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Note {
    /// the VM says its console stopped taking the stream after N bytes
    Stopped(u64),
    /// what burner showed live and what the VM says it showed don't agree:
    /// the print goes on from `from`
    Differs { shown: u64, said: u64, from: u64 },
}

impl Note {
    pub fn say(self, what: &str) -> String {
        match self {
            Note::Stopped(n) => format!(
                "the VM says its console stopped taking {what} after the first {n} bytes, the rest is from the copy it kept"
            ),
            Note::Differs { shown, said, from } => format!(
                "burner showed {shown} bytes of {what} live and the VM says {said}, so it goes on from byte {from}: by burner's count up to {} bytes there may be repeated or missing",
                shown.abs_diff(said)
            ),
        }
    }
}

/// where the print of the kept copy starts, as a byte of the stream (None:
/// print none of it), and what to say
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rest {
    pub from: Option<u64>,
    pub gap: Option<Gap>,
    pub notes: Vec<Note>,
}

/// what burner knows of a stream itself: the bytes of it the console
/// showed live, whether the console hit its cap first, and the stream's
/// length as the guest kept it (its kept copy and what was skipped)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Seen {
    pub shown: u64,
    pub capped: bool,
    pub total: u64,
}

/// stdout's. burner's count of it is never under what the console really
/// showed, but can be over it (the kernel's and systemd's lines share the
/// console), so it goes by the guest's state, and never past its own
/// count. with no state and no helper, the old capture: 64K live
pub fn out_rest(state: Option<State>, helper: bool, seen: Seen) -> Rest {
    match (state, helper) {
        (None, false) => Rest {
            from: Some(LIVE),
            gap: None,
            notes: Vec::new(),
        },
        (s, _) => rest(s, seen, false),
    }
}

/// stderr's. burner counts its frames exactly (a cut one isn't shown), so
/// it goes on from its own count, and the guest's state says only what's
/// missing and what doesn't agree. with no state and no helper there was
/// no live view: all of it
pub fn err_rest(state: Option<State>, helper: bool, seen: Seen) -> Rest {
    match (state, helper) {
        (None, false) => Rest {
            from: Some(0),
            gap: None,
            notes: Vec::new(),
        },
        (s, _) => rest(s, seen, true),
    }
}

/// on debian-systemd a root job can rewrite the state, so it's the
/// guest's word: whatever it says, the print never starts past 64K or past
/// what burner showed, and any state but a whole view that agrees with
/// burner's count is said
fn rest(state: Option<State>, seen: Seen, exact: bool) -> Rest {
    let s = state.unwrap_or(State {
        view: View::Open,
        ended: false,
    });
    let (guest, said) = match s.view {
        View::Complete => (LIVE, Some(LIVE.min(seen.total))),
        View::Failed(n) => (n, Some(n)),
        // the file has only what the console got, or less
        View::Open => (LIVE, None),
        View::Lost => {
            return Rest {
                from: None,
                gap: Some(Gap::Lost),
                notes: Vec::new(),
            };
        }
    };
    let from = if exact {
        seen.shown
    } else {
        guest.min(seen.shown)
    }
    .min(LIVE);
    let mut notes = Vec::new();
    if let View::Failed(n) = s.view {
        notes.push(Note::Stopped(n));
    }
    if let Some(said) = said
        && !seen.capped
        && (said > seen.shown || (exact && said != seen.shown))
    {
        notes.push(Note::Differs {
            shown: seen.shown,
            said,
            from,
        });
    }
    Rest {
        from: Some(from),
        gap: (!s.ended).then_some(Gap::Cut),
        notes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn states_read_strictly() {
        let st = |v, ended| State { view: v, ended };
        assert_eq!(parse("open\n"), st(View::Open, false));
        assert_eq!(parse("complete end\n"), st(View::Complete, true));
        assert_eq!(parse("failed 300\n"), st(View::Failed(300), false));
        assert_eq!(parse("failed 0 end\n"), st(View::Failed(0), true));
        assert_eq!(parse("lost end\n"), st(View::Lost, true));
        for bad in [
            "complete",
            "complete end end\n",
            "failed\n",
            "failed 65537\n",
            "failed +3\n",
            "failed 03\n",
            "Complete\n",
            "",
        ] {
            assert_eq!(parse(bad), st(View::Open, false), "{bad:?}");
        }
    }

    #[test]
    fn where_the_print_starts() {
        let st = |v, ended| Some(State { view: v, ended });
        let r = |from, gap| Rest {
            from,
            gap,
            notes: Vec::new(),
        };
        let seen = |shown, total| Seen {
            shown,
            capped: false,
            total,
        };
        let big = 200_000;
        // the old capture, no state
        assert_eq!(out_rest(None, false, seen(5, big)), r(Some(LIVE), None));
        assert_eq!(err_rest(None, false, seen(5, big)), r(Some(0), None));
        // a helper and no state: killed before head's first write
        assert_eq!(
            out_rest(None, true, seen(0, big)),
            r(Some(0), Some(Gap::Cut))
        );
        assert_eq!(
            err_rest(None, true, seen(0, big)),
            r(Some(0), Some(Gap::Cut))
        );
        // killed with the view open: past what the console got
        assert_eq!(
            err_rest(st(View::Open, false), true, seen(900, big)),
            r(Some(900), Some(Gap::Cut))
        );
        assert_eq!(
            out_rest(st(View::Open, false), true, seen(LIVE + 50, big)),
            r(Some(LIVE), Some(Gap::Cut))
        );
        // a whole view that agrees: from 64K, or nothing for a short stream
        assert_eq!(
            out_rest(st(View::Complete, true), true, seen(LIVE + 300, big)),
            r(Some(LIVE), None)
        );
        assert_eq!(
            out_rest(st(View::Complete, true), true, seen(40, 40)),
            r(Some(40), None)
        );
        assert_eq!(
            err_rest(st(View::Complete, true), true, seen(40, 40)),
            r(Some(40), None)
        );
        // killed in the chunks after a good head: never from the start
        assert_eq!(
            err_rest(st(View::Complete, false), true, seen(LIVE, big)),
            r(Some(LIVE), Some(Gap::Cut))
        );
        // the console's cap: from what was shown, and nothing more to say
        let capped = Seen {
            shown: 100,
            capped: true,
            total: big,
        };
        assert_eq!(
            err_rest(st(View::Complete, true), true, capped),
            r(Some(100), None)
        );
        assert_eq!(
            out_rest(st(View::Complete, true), true, capped),
            r(Some(100), None)
        );
        // a failed console: from where it stopped, said
        let stopped = |from, gap| Rest {
            from,
            gap,
            notes: vec![Note::Stopped(70)],
        };
        assert_eq!(
            out_rest(st(View::Failed(70), true), true, seen(70, big)),
            stopped(Some(70), None)
        );
        assert_eq!(
            err_rest(st(View::Failed(70), false), true, seen(70, big)),
            stopped(Some(70), Some(Gap::Cut))
        );
        assert_eq!(
            out_rest(st(View::Lost, true), true, seen(9, big)),
            r(None, Some(Gap::Lost))
        );
    }

    #[test]
    fn the_guests_word_is_bounded_by_burners_count() {
        let st = |v| {
            Some(State {
                view: v,
                ended: true,
            })
        };
        let seen = |shown| Seen {
            shown,
            capped: false,
            total: 200_000,
        };
        // a state that says more was shown than burner showed (a root job
        // on debian-systemd can write one): never past burner's count, said
        let r = out_rest(st(View::Complete), true, seen(1000));
        assert_eq!(r.from, Some(1000));
        assert_eq!(
            r.notes,
            [Note::Differs {
                shown: 1000,
                said: LIVE,
                from: 1000
            }]
        );
        let r = err_rest(st(View::Complete), true, seen(1000));
        assert_eq!(r.from, Some(1000));
        assert_eq!(r.notes.len(), 1);
        // one that says less: stderr goes by its own exact count, said
        let r = err_rest(st(View::Failed(10)), true, seen(5000));
        assert_eq!(r.from, Some(5000));
        assert_eq!(
            r.notes,
            [
                Note::Stopped(10),
                Note::Differs {
                    shown: 5000,
                    said: 10,
                    from: 5000
                }
            ]
        );
        // stdout's count can be over (other console lines), so it can't
        // tell: from the state, and the stop is said
        let r = out_rest(st(View::Failed(10)), true, seen(5000));
        assert_eq!((r.from, r.notes), (Some(10), vec![Note::Stopped(10)]));
        // never past 64K, whatever both say
        let r = err_rest(st(View::Complete), true, seen(LIVE + 9));
        assert_eq!(r.from, Some(LIVE));
        assert!(
            Note::Differs {
                shown: 3,
                said: 10,
                from: 3
            }
            .say("stderr")
            .contains("up to 7 bytes")
        );
    }
}
