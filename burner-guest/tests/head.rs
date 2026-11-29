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
