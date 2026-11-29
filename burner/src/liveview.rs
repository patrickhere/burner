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

/// where the print of the kept copy starts, as a byte of the stream (None:
/// print none of it), and what to say
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rest {
    pub from: Option<u64>,
    pub gap: Option<Gap>,
}

/// stdout's. burner can't count what the console showed of it, since the
/// kernel's and systemd's lines share the console, so it's the guest's
/// state alone. with no state and no helper, the old capture: 64K live
pub fn out_rest(state: Option<State>, helper: bool) -> Rest {
    match (state, helper) {
        (None, false) => Rest {
            from: Some(LIVE),
            gap: None,
        },
        (s, _) => rest(s, None, false),
    }
}

/// stderr's. `shown` is what burner showed of its frames, `capped` when
/// the console stopped at its cap first. with no state and no helper there
/// was no live view: all of it
pub fn err_rest(state: Option<State>, helper: bool, shown: u64, capped: bool) -> Rest {
    match (state, helper) {
        (None, false) => Rest {
            from: Some(0),
            gap: None,
        },
        (s, _) => rest(s, Some(shown), capped),
    }
}

fn rest(state: Option<State>, shown: Option<u64>, capped: bool) -> Rest {
    let s = state.unwrap_or(State {
        view: View::Open,
        ended: false,
    });
    let seen = |guest: u64| match shown {
        Some(n) if capped => guest.min(n),
        _ => guest,
    };
    let from = match s.view {
        View::Complete => seen(LIVE),
        View::Failed(n) => seen(n),
        // the file has only what the console got, or less: from what
        // burner showed when it can count it, or past all of the file
        View::Open => shown.unwrap_or(LIVE),
        View::Lost => {
            return Rest {
                from: None,
                gap: Some(Gap::Lost),
            };
        }
    };
    Rest {
        from: Some(from.min(LIVE)),
        gap: (!s.ended).then_some(Gap::Cut),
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
        let r = |from, gap| Rest { from, gap };
        // the old capture, no state
        assert_eq!(out_rest(None, false), r(Some(LIVE), None));
        assert_eq!(err_rest(None, false, 5, false), r(Some(0), None));
        // a helper and no state: killed before head's first write
        assert_eq!(out_rest(None, true), r(Some(LIVE), Some(Gap::Cut)));
        assert_eq!(err_rest(None, true, 0, false), r(Some(0), Some(Gap::Cut)));
        // killed with the view open: past what the console got
        assert_eq!(
            err_rest(st(View::Open, false), true, 900, false),
            r(Some(900), Some(Gap::Cut))
        );
        assert_eq!(
            out_rest(st(View::Complete, true), true),
            r(Some(LIVE), None)
        );
        // killed in the chunks after a good head: never from the start
        assert_eq!(
            err_rest(st(View::Complete, false), true, LIVE, false),
            r(Some(LIVE), Some(Gap::Cut))
        );
        assert_eq!(
            err_rest(st(View::Complete, true), true, 100, true),
            r(Some(100), None)
        );
        assert_eq!(
            out_rest(st(View::Failed(70), true), true),
            r(Some(70), None)
        );
        assert_eq!(
            err_rest(st(View::Failed(70), false), true, 70, false),
            r(Some(70), Some(Gap::Cut))
        );
        assert_eq!(
            err_rest(st(View::Failed(70), true), true, 50, true),
            r(Some(50), None)
        );
        assert_eq!(
            out_rest(st(View::Lost, true), true),
            r(None, Some(Gap::Lost))
        );
    }
}
