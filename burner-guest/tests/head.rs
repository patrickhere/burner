//! head as guest init's capture runs it: head takes the first N bytes, and
//! the next reader on the same pipe gets every byte after them

use std::io::Write;
use std::process::{Command, Stdio};
use std::time::Duration;

const N: usize = 65536;

fn bytes(n: usize, seed: u8) -> Vec<u8> {
    (0..n)
        .map(|i| match i % 61 {
            60 => b'\n',
            k => b'a' + (k as u8 + seed) % 26,
        })
        .collect()
}

/// writes each piece with a pause after it, and gives back what head
/// saved and what the reader after it got
fn capture(pieces: &[Vec<u8>]) -> (Vec<u8>, Vec<u8>) {
    let dir = std::env::temp_dir().join(format!("burner-head-cap-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (head, rest) = (dir.join("head"), dir.join("rest"));
    let mut sh = Command::new("sh")
        .args([
            "-c",
            r#""$0" head 65536 "$1" > /dev/null || exit 3; cat > "$2""#,
            env!("CARGO_BIN_EXE_burner-guest"),
        ])
        .arg(&head)
        .arg(&rest)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let mut w = sh.stdin.take().unwrap();
    for p in pieces {
        w.write_all(p).unwrap();
        w.flush().unwrap();
        // head catches up and waits in its next read
        std::thread::sleep(Duration::from_millis(300));
    }
    drop(w);
    assert!(sh.wait().unwrap().success());
    let got = (std::fs::read(&head).unwrap(), std::fs::read(&rest).unwrap());
    std::fs::remove_dir_all(&dir).unwrap();
    got
}

#[test]
fn nothing_past_the_count_is_lost_to_the_next_reader() {
    // a short write just before the boundary, then more than a read's worth
    // past it, and the same with the boundary inside a write
    for split in [N - 10, N - 1, N - 4097, N + 3000] {
        let all = [bytes(split, 0), bytes(20000, 7)].concat();
        let (head, rest) = capture(&[all[..split].to_vec(), all[split..].to_vec()]);
        assert_eq!(head.len(), N, "split {split}");
        assert!(
            head == all[..N],
            "split {split}: head isn't the first {N} bytes"
        );
        assert_eq!(head.len() + rest.len(), all.len(), "split {split}: total");
        assert!(rest == all[N..], "split {split}: a gap after the head");
    }
    // under the count: all of it in head, nothing after
    let all = bytes(N - 100, 3);
    let (head, rest) = capture(std::slice::from_ref(&all));
    assert_eq!((head, rest.len()), (all, 0));
}

/// what a run with --rest left: whether it exited 0, the head, the chunks
/// left by name, and the total line
type Rested = (bool, Vec<u8>, Vec<(String, Vec<u8>)>, String);

/// head with --rest, as capture runs it: the head, then the rest of the
/// pipe in chunks of 1000 with the newest 3 kept, and the total
fn with_rest(all: &[u8]) -> Rested {
    let dir = std::env::temp_dir().join(format!("burner-head-rest-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let chunks = dir.join("chunks");
    std::fs::create_dir_all(&chunks).unwrap();
    let (head, total) = (dir.join("head"), dir.join("total"));
    let mut sh = Command::new(env!("CARGO_BIN_EXE_burner-guest"))
        .arg("head")
        .arg("65536")
        .arg(&head)
        .arg("--rest")
        .arg(&chunks)
        .args(["1000", "3"])
        .arg(&total)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let mut w = sh.stdin.take().unwrap();
    // in pieces that don't line up with the head or a chunk
    for p in all.chunks(7777) {
        w.write_all(p).unwrap();
    }
    drop(w);
    let ok = sh.wait().unwrap().success();
    let mut kept: Vec<(String, Vec<u8>)> = std::fs::read_dir(&chunks)
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            (
                e.file_name().to_string_lossy().into_owned(),
                std::fs::read(e.path()).unwrap(),
            )
        })
        .collect();
    kept.sort_by_key(|(n, _)| n.parse::<u32>().unwrap());
    let got = (
        ok,
        std::fs::read(&head).unwrap(),
        kept,
        std::fs::read_to_string(&total).unwrap_or_default(),
    );
    std::fs::remove_dir_all(&dir).unwrap();
    got
}

#[test]
fn the_rest_goes_in_chunks_with_the_newest_kept() {
    let all = bytes(N + 5500, 1);
    let (ok, head, kept, total) = with_rest(&all);
    assert!(ok);
    assert!(head == all[..N]);
    let names: Vec<&str> = kept.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names, ["3", "4", "5"]);
    assert!(kept[0].1 == all[N + 3000..N + 4000]);
    assert!(kept[2].1 == all[N + 5000..]);
    assert_eq!(total, format!("{} 6\n", N + 5500));
    // a whole number of chunks: no empty one after
    let all = bytes(N + 2000, 2);
    let (ok, _, kept, total) = with_rest(&all);
    assert!(ok && kept.len() == 2 && kept[1].1 == all[N + 1000..]);
    assert_eq!(total, format!("{} 2\n", N + 2000));
    // nothing past the head, and under it
    let (ok, _, kept, total) = with_rest(&bytes(N, 3));
    assert!(ok && kept.is_empty());
    assert_eq!(total, format!("{N} 0\n"));
    let (ok, head, kept, total) = with_rest(&bytes(100, 4));
    assert!(ok && kept.is_empty() && head.len() == 100);
    assert_eq!(total, "100 0\n");
}

/// `n` bytes of 61-byte lines, each with its own number: a byte twice or
/// out of place never looks right
fn numbered(n: usize) -> Vec<u8> {
    let mut v = Vec::new();
    let mut i = 0;
    while v.len() < n {
        v.extend_from_slice(format!("{i:010} {}\n", "x".repeat(49)).as_bytes());
        i += 1;
    }
    v.truncate(n);
    v
}

// burner's side of the live view's state, the file itself
#[allow(dead_code)]
#[path = "../../burner/src/liveview.rs"]
mod liveview;

// and of the console, its frame reader
#[allow(dead_code)]
#[path = "../../burner/src/frames.rs"]
mod frames;

/// a console as burner reads it back: (stdout, stderr)
fn demux(raw: &[u8]) -> (Vec<u8>, Vec<u8>) {
    demux_key(raw, "t0k")
}

/// the same with the frames' key given
fn demux_key(raw: &[u8], key: &str) -> (Vec<u8>, Vec<u8>) {
    let mut f = frames::Fd2::new(key);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    f.demux(raw, &mut out, &mut |_| {}, &mut |b| {
        err.extend_from_slice(b)
    });
    f.release(&mut out);
    (out, err)
}

/// stderr's frames as burner reads them back into the stream's bytes
fn unframe(raw: &[u8]) -> Vec<u8> {
    demux(raw).1
}

/// what the user got of one stream when head was killed at `point` (None:
/// not killed), with the console gone after its first `breaks` bytes when
/// given: what the console showed, then what burner printed after it as
/// the state says, and what it said it couldn't give
fn killed_at(
    err: bool,
    point: Option<&str>,
    breaks: Option<usize>,
) -> (Vec<u8>, Option<liveview::Gap>) {
    let tag = format!(
        "{}-{}-{}",
        if err { "e" } else { "o" },
        point.unwrap_or("none"),
        breaks.is_some()
    );
    let dir = std::env::temp_dir().join(format!("burner-head-kp-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let chunks = dir.join("chunks");
    std::fs::create_dir_all(&chunks).unwrap();
    let (headf, total, state) = (dir.join("head"), dir.join("total"), dir.join("state"));
    let all = numbered(N + 20000);
    let (rd, wr) = std::io::pipe().unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_burner-guest"));
    cmd.arg("head").arg("65536").arg(&headf);
    if err {
        cmd.args(["--frames", "t0k"]);
    }
    cmd.arg("--rest")
        .arg(&chunks)
        .args(["4096", "100"])
        .arg(&total)
        .arg("--error")
        .arg(dir.join("error"))
        .arg("capture failed")
        .arg("--state")
        .arg(&state)
        .stdin(Stdio::piped())
        .stdout(wr);
    if let Some(p) = point {
        cmd.env("BURNER_HEAD_KILL_AT", p);
    }
    let mut head = cmd.spawn().unwrap();
    drop(cmd);
    // the console: read and decoded as it comes, and closed once it has
    // `breaks` bytes of the stream, so head's next write to it fails
    let (tx, rx) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        let mut rd = rd;
        let (mut raw, mut buf) = (Vec::new(), [0u8; 8192]);
        loop {
            let shown = if err { unframe(&raw) } else { raw.clone() };
            if breaks.is_some_and(|b| shown.len() >= b) {
                drop(rd);
                let _ = tx.send(());
                return shown;
            }
            match std::io::Read::read(&mut rd, &mut buf) {
                Ok(0) | Err(_) => return shown,
                Ok(k) => raw.extend_from_slice(&buf[..k]),
            }
        }
    });
    let mut w = head.stdin.take().unwrap();
    let cut = breaks.unwrap_or(0);
    let mut alive = w.write_all(&all[..cut]).is_ok();
    if breaks.is_some() {
        rx.recv_timeout(Duration::from_secs(10))
            .expect("the console never got its bytes");
    }
    for p in all[cut..].chunks(8192) {
        alive = alive && w.write_all(p).is_ok();
    }
    drop(w);
    let st = head.wait().unwrap();
    let shown = reader.join().unwrap();
    assert_eq!(
        point.is_some(),
        std::os::unix::process::ExitStatusExt::signal(&st) == Some(9),
        "{tag}: {st:?}"
    );
    // guest init's end_job: the head, then the chunks if the total says
    // how many (none dropped here)
    let mut kept = std::fs::read(&headf).unwrap_or_default();
    if let Ok(t) = std::fs::read_to_string(&total) {
        let n: u32 = t.split_whitespace().nth(1).unwrap().parse().unwrap();
        for i in 0..n {
            kept.extend(std::fs::read(chunks.join(i.to_string())).unwrap());
        }
    }
    let state = std::fs::read_to_string(&state)
        .ok()
        .map(|s| liveview::parse(&s));
    let seen = liveview::Seen {
        shown: shown.len() as u64,
        capped: false,
        total: kept.len() as u64,
    };
    let rest = if err {
        liveview::err_rest(state, true, seen)
    } else {
        liveview::out_rest(state, true, seen)
    };
    let kept_len = kept.len();
    let mut user = shown;
    if let Some(f) = rest.from {
        user.extend_from_slice(&kept[(f as usize).min(kept.len())..]);
    }
    std::fs::remove_dir_all(&dir).unwrap();
    let _ = alive;
    assert!(
        user == all[..user.len().min(all.len())],
        "{tag}: not the stream once, in order ({} bytes)",
        user.len()
    );
    // and every byte the guest kept is given, live or after
    assert!(
        user.len() >= kept_len,
        "{tag}: {} bytes given of {kept_len} kept",
        user.len()
    );
    (user, rest.gap)
}

#[test]
fn every_kill_point_leaves_burner_the_true_view() {
    let whole = N + 20000;
    let broken = Some(61 * 100);
    for err in [false, true] {
        let what = if err { "stderr" } else { "stdout" };
        // not killed: all of it once, and nothing to say
        for b in [None, broken] {
            let (user, gap) = killed_at(err, None, b);
            assert_eq!((user.len(), gap), (whole, None), "{what} {b:?}");
        }
        // killed: never a byte twice or out of place (killed_at checks
        // that), and short only where it says so
        for (point, b) in [
            ("start", None),
            ("console-failed", broken),
            ("head-out", None),
            ("head-out", broken),
            ("mid-chunk", None),
            ("mid-chunk", broken),
            ("chunk-done", None),
            ("chunk-done", broken),
            ("total", None),
            ("total", broken),
        ] {
            let (user, gap) = killed_at(err, Some(point), b);
            assert_eq!(gap, Some(liveview::Gap::Cut), "{what} {point} {b:?}");
            // what was in the head when it died is all there
            let least = match point {
                "start" => 0,
                "console-failed" => 61 * 100,
                "total" => whole,
                _ => N,
            };
            assert!(
                user.len() >= least,
                "{what} {point} {b:?}: {} bytes",
                user.len()
            );
        }
    }
}

/// one of head's two, on the console they share: stdout's, or stderr's
/// with frames
fn spawn_head(
    dir: &std::path::Path,
    err: bool,
    con: &std::io::PipeWriter,
    env: &[(&str, String)],
) -> std::process::Child {
    spawn_head_key(dir, err, con, env, "t0k")
}

/// the same with the frames' key given
fn spawn_head_key(
    dir: &std::path::Path,
    err: bool,
    con: &std::io::PipeWriter,
    env: &[(&str, String)],
    key: &str,
) -> std::process::Child {
    let t = if err { "e" } else { "o" };
    std::fs::create_dir_all(dir.join(format!("{t}chunks"))).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_burner-guest"));
    cmd.arg("head")
        .arg("65536")
        .arg(dir.join(format!("{t}head")));
    if err {
        cmd.args(["--frames", key]);
    }
    cmd.arg("--rest")
        .arg(dir.join(format!("{t}chunks")))
        .args(["4096", "100"])
        .arg(dir.join(format!("{t}total")))
        .arg("--state")
        .arg(dir.join(format!("{t}state")))
        .arg("--sync")
        .arg(dir.join("console"))
        .arg(key)
        .stdin(Stdio::piped())
        .stdout(con.try_clone().unwrap());
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.spawn().unwrap()
}

/// what guest init keeps of a stream: the head, then the chunks if the
/// total says how many
fn kept(dir: &std::path::Path, t: &str) -> Vec<u8> {
    let mut k = std::fs::read(dir.join(format!("{t}head"))).unwrap_or_default();
    if let Ok(tot) = std::fs::read_to_string(dir.join(format!("{t}total"))) {
        let n: u32 = tot.split_whitespace().nth(1).unwrap().parse().unwrap();
        for i in 0..n {
            k.extend(std::fs::read(dir.join(format!("{t}chunks/{i}"))).unwrap());
        }
    }
    k
}

#[test]
fn a_console_write_cut_short_leaves_both_streams_whole() {
    let stream = numbered(N + 20000);
    let tag =
        |s: &[u8], c: u8| -> Vec<u8> { s.iter().map(|&b| if b == b'x' { c } else { b }).collect() };
    let (sout, serr) = (tag(&stream, b'o'), tag(&stream, b'e'));
    // the console takes `room` bytes of one head's output and then fails
    // that head, which is killed right there or goes on without it. the
    // room lands in a marker, in a frame's body and at its newline
    for cut_err in [true, false] {
        for room in [3usize, 12, 18, 25, 61 * 30 + 40, 61 * 100 + 9] {
            for kill in [true, false] {
                let what = format!(
                    "cut {} at {room}, killed {kill}",
                    if cut_err { "stderr" } else { "stdout" }
                );
                let dir = std::env::temp_dir().join(format!(
                    "burner-head-two-{}-{cut_err}-{room}-{kill}",
                    std::process::id()
                ));
                let _ = std::fs::remove_dir_all(&dir);
                std::fs::create_dir_all(&dir).unwrap();
                let (rd, wr) = std::io::pipe().unwrap();
                let mut env = vec![("BURNER_HEAD_CONSOLE_TAKES", room.to_string())];
                if kill {
                    env.push(("BURNER_HEAD_KILL_AT", "console-failed".to_string()));
                }
                let (oenv, eenv) = if cut_err {
                    (vec![], env)
                } else {
                    (env, vec![])
                };
                let mut o = spawn_head(&dir, false, &wr, &oenv);
                let mut e = spawn_head(&dir, true, &wr, &eenv);
                drop(wr);
                let reader = std::thread::spawn(move || {
                    let mut rd = rd;
                    let mut raw = Vec::new();
                    std::io::Read::read_to_end(&mut rd, &mut raw).unwrap();
                    raw
                });
                let feed = |mut w: std::process::ChildStdin, s: Vec<u8>| {
                    std::thread::spawn(move || {
                        for p in s.chunks(8192) {
                            if w.write_all(p).is_err() {
                                return;
                            }
                        }
                    })
                };
                let fo = feed(o.stdin.take().unwrap(), sout.clone());
                let fe = feed(e.stdin.take().unwrap(), serr.clone());
                fo.join().unwrap();
                fe.join().unwrap();
                o.wait().unwrap();
                e.wait().unwrap();
                let mut raw = reader.join().unwrap();
                // guest init's end: a SYNC first when a frame may still be cut
                if std::fs::metadata(dir.join("console")).is_ok_and(|m| m.len() > 0) {
                    raw.extend_from_slice(b"BURNER-t0k-SYNC\n");
                }
                let (lo, le) = demux(&raw);
                for (err, live, all, t) in [(false, lo, &sout, "o"), (true, le, &serr, "e")] {
                    let k = kept(&dir, t);
                    let state = std::fs::read_to_string(dir.join(format!("{t}state")))
                        .ok()
                        .map(|s| liveview::parse(&s));
                    let seen = liveview::Seen {
                        shown: live.len() as u64,
                        capped: false,
                        total: k.len() as u64,
                    };
                    let rest = if err {
                        liveview::err_rest(state, true, seen)
                    } else {
                        liveview::out_rest(state, true, seen)
                    };
                    let mut user = live;
                    if let Some(f) = rest.from {
                        user.extend_from_slice(&k[(f as usize).min(k.len())..]);
                    }
                    let s = if err { "stderr" } else { "stdout" };
                    assert!(
                        user == all[..user.len().min(all.len())],
                        "{what}: {s} not once and in order ({} bytes)",
                        user.len()
                    );
                    assert!(
                        user.len() >= k.len(),
                        "{what}: {s} {} of {} kept",
                        user.len(),
                        k.len()
                    );
                    let this = err == cut_err;
                    if this && kill {
                        assert_eq!(rest.gap, Some(liveview::Gap::Cut), "{what}: {s}");
                    } else {
                        assert_eq!((user.len(), rest.gap), (all.len(), None), "{what}: {s}");
                    }
                    if this && !kill {
                        assert!(
                            matches!(rest.notes[..], [liveview::Note::Stopped(_)]),
                            "{what}: {s} {:?}",
                            rest.notes
                        );
                    } else if !this {
                        assert!(rest.notes.is_empty(), "{what}: {s} {:?}", rest.notes);
                    }
                }
                std::fs::remove_dir_all(&dir).unwrap();
            }
        }
    }
}

/// what the job can put in its own bytes, knowing the token (it's on
/// /proc/cmdline): frames with it, with no token and with a key of the
/// right shape it guessed, a SYNC, frames that never end and marker starts
/// a write boundary cuts. none of it may count as anything but the
/// stream's own bytes
fn forged(n: usize, t: char) -> Vec<u8> {
    let pieces: [&[u8]; 10] = [
        b"BURNER-t0k-FD2:5:fake!\n",
        b"BURNER-t0k-FD2N:3:abc",
        b"BURNER-t0k-SYNC\n",
        b"BURNER-t0k-FD2:999:eats what follows ",
        b"BURNER-FD2:1:x\n",
        b"BURNER-00000000000000000000000000000000-FD2:1:y\n",
        b"BURNER-00000000000000000000000000000000-SYNC\n",
        b"BURNER-t0k-KEY 00000000000000000000000000000000 own\n",
        b"BURNER-",
        b"BURNER-t0k-F",
    ];
    let mut s = Vec::new();
    let mut i = 0;
    while s.len() < n {
        s.extend_from_slice(format!("{t}{i:06} ").as_bytes());
        s.extend_from_slice(pieces[i % pieces.len()]);
        if i % 3 == 0 {
            s.push(b'\n');
        }
        i += 1;
    }
    s.truncate(n);
    s
}

/// both streams of a job that writes forged markers on each, in writes cut
/// at odd places so a marker starts in one and ends in the next, with the
/// heads on one console using `key`: what burner shows live, the kept
/// copies, and where it prints after
fn forged_run(key: &str) -> Vec<String> {
    let (sout, serr) = (forged(N + 20000, 'o'), forged(N + 20000, 'e'));
    let dir = std::env::temp_dir().join(format!("burner-head-forged-{}-{key}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (rd, wr) = std::io::pipe().unwrap();
    let mut o = spawn_head_key(&dir, false, &wr, &[], key);
    let mut e = spawn_head_key(&dir, true, &wr, &[], key);
    drop(wr);
    let reader = std::thread::spawn(move || {
        let mut rd = rd;
        let mut raw = Vec::new();
        std::io::Read::read_to_end(&mut rd, &mut raw).unwrap();
        raw
    });
    let feed = |mut w: std::process::ChildStdin, s: Vec<u8>, odd: usize| {
        std::thread::spawn(move || {
            let (mut at, mut k) = (0, 0);
            while at < s.len() {
                let n = [1, 5, 9, 13, 300, 4096][(k + odd) % 6].min(s.len() - at);
                if w.write_all(&s[at..at + n]).is_err() {
                    return;
                }
                at += n;
                k += 1;
            }
        })
    };
    let fo = feed(o.stdin.take().unwrap(), sout.clone(), 0);
    let fe = feed(e.stdin.take().unwrap(), serr.clone(), 3);
    fo.join().unwrap();
    fe.join().unwrap();
    o.wait().unwrap();
    e.wait().unwrap();
    let mut raw = reader.join().unwrap();
    if std::fs::metadata(dir.join("console")).is_ok_and(|m| m.len() > 0) {
        raw.extend_from_slice(format!("BURNER-{key}-SYNC\n").as_bytes());
    }
    let (lo, le) = demux_key(&raw, key);
    let mut bad = Vec::new();
    for (err, live, all, t) in [(false, lo, &sout, "o"), (true, le, &serr, "e")] {
        let s = if err { "stderr" } else { "stdout" };
        let k = kept(&dir, t);
        if k != *all {
            bad.push(format!("{s}: the kept copy isn't the stream"));
        }
        if live != all[..live.len().min(all.len())] {
            bad.push(format!(
                "{s}: the live view isn't the stream's first {} bytes",
                live.len()
            ));
        }
        let state = std::fs::read_to_string(dir.join(format!("{t}state")))
            .ok()
            .map(|s| liveview::parse(&s));
        let seen = liveview::Seen {
            shown: live.len() as u64,
            capped: false,
            total: k.len() as u64,
        };
        let rest = if err {
            liveview::err_rest(state, true, seen)
        } else {
            liveview::out_rest(state, true, seen)
        };
        if rest.from != Some(liveview::LIVE) || rest.gap.is_some() || !rest.notes.is_empty() {
            bad.push(format!(
                "{s}: live {} bytes, goes on from {:?}, {:?} {:?}",
                live.len(),
                rest.from,
                rest.gap,
                rest.notes
            ));
        }
        let mut user = live;
        if let Some(f) = rest.from {
            user.extend_from_slice(&k[(f as usize).min(k.len())..]);
        }
        if user != *all {
            bad.push(format!(
                "{s}: not the stream once and in order ({} of {} bytes)",
                user.len(),
                all.len()
            ));
        }
    }
    std::fs::remove_dir_all(&dir).unwrap();
    bad
}

#[test]
fn a_job_s_own_bytes_never_pass_for_a_frame() {
    // the key guest init makes, which the job doesn't have
    let bad = forged_run("5c0ffee0a1b2c3d4e5f60718293a4b5c");
    assert!(bad.is_empty(), "{bad:#?}");
}

#[test]
fn a_key_given_as_dash_comes_from_the_environment_and_never_the_argv() {
    // in unit mode a job of any user reads every process's argv on /proc,
    // an environment only as root. so guest init gives the heads the key
    // in BURNER_KEY and `-` in its place
    let key = "0123456789abcdef0123456789abcdef";
    let dir = std::env::temp_dir().join(format!("burner-head-env-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let head = |env: Option<&str>| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_burner-guest"));
        cmd.arg("head")
            .arg("65536")
            .arg(dir.join("head"))
            .args(["--frames", "-", "--sync"])
            .arg(dir.join("console"))
            .arg("-")
            .env_remove("BURNER_KEY")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        if let Some(k) = env {
            cmd.env("BURNER_KEY", k);
        }
        let mut c = cmd.spawn().unwrap();
        let wrote = c.stdin.take().unwrap().write_all(b"err line\n");
        let o = c.wait_with_output().unwrap();
        // a head refusing its key exits without reading stdin, so the write
        // can find the pipe closed; one that runs must take the line
        match wrote {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe && o.status.code() == Some(2) => {}
            Err(e) => panic!("{env:?}: {e} ({:?})", o.status),
        }
        o
    };
    let o = head(Some(key));
    assert!(o.status.success(), "{:?}", o.status);
    assert_eq!(
        demux_key(&o.stdout, key),
        (Vec::new(), b"err line\n".to_vec())
    );
    // nothing to read it from, or a key that isn't one: no frames at all
    for env in [None, Some(""), Some("not a key"), Some(&"a".repeat(65)[..])] {
        let o = head(env);
        assert_eq!(o.status.code(), Some(2), "{env:?}");
        assert!(o.stdout.is_empty(), "{env:?}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}
