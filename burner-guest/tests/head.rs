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

/// waits up to 5s for `p` to be there
fn appears(p: &std::path::Path) -> bool {
    for _ in 0..100 {
        if p.exists() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

#[test]
fn a_failed_live_view_is_said_before_a_shutdown_kills_head() {
    let dir = std::env::temp_dir().join(format!("burner-head-kill-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let chunks = dir.join("chunks");
    std::fs::create_dir_all(&chunks).unwrap();
    let (error, partial) = (dir.join("error"), dir.join("err_partial"));
    // the console: a pipe nobody reads, so head's first write to it fails
    let (rd, wr) = std::io::pipe().unwrap();
    drop(rd);
    let mut head = Command::new(env!("CARGO_BIN_EXE_burner-guest"))
        .arg("head")
        .arg("65536")
        .arg(dir.join("errhead"))
        .args(["--frames", "t0k", "--rest"])
        .arg(&chunks)
        .args(["1048576", "4"])
        .arg(dir.join("errtotal"))
        .arg("--error")
        .arg(&error)
        .arg("stderr capture failed")
        .arg("--partial")
        .arg(&partial)
        .stdin(Stdio::piped())
        .stdout(wr)
        .spawn()
        .unwrap();
    // past the head and into the first chunk, with the stream still open
    let mut w = head.stdin.take().unwrap();
    w.write_all(&bytes(N + 5000, 5)).unwrap();
    w.flush().unwrap();
    let (said, marked) = (appears(&error), appears(&partial));
    // systemd-shutdown's kill, mid-chunk: the first chunk started, the
    // stream not at its end
    let mid = appears(&chunks.join("0"));
    head.kill().unwrap();
    head.wait().unwrap();
    drop(w);
    let err = std::fs::read_to_string(&error).unwrap_or_default();
    let kept = std::fs::read(dir.join("errhead")).unwrap_or_default();
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(mid, "never got to the chunks");
    assert!(marked, "no err_partial while head still read");
    assert!(said && err == "stderr capture failed\n", "error: {err:?}");
    // the file still has the head, which the host prints from the start
    assert!(kept == bytes(N, 5));
}
