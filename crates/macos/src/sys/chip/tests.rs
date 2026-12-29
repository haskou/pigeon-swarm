// SPDX-License-Identifier: AGPL-3.0-only
//! The security chip of a real Mac answers, with throwaway keys (`docs/dev.md`, "The security chip
//! on a Mac"). All are ignored: they need Apple silicon with macOS 26 or later.
//!
//! Every fact a run finds is one line `chip-row: <name> = <value>`. The tests over
//! `PIGEON_CHIP_TEST_DIR` share the key files of that folder, so one can run in another process and
//! in another build than the one that made them. The folder also holds the two results of those keys: they open
//! nothing, and the guide deletes the folder.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use super::*;

/// The longest any call may take (`OPERATION_DEADLINE` of the Keychain adapter).
const DEADLINE: Duration = Duration::from_secs(10);

/// Known answers of the kind; read when a test runs, because the file is in another crate.
const VECTOR_FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../crypto/tests/vectors/factor_hybrid_kat.txt"
);

/// The two results of one question, P-256 first.
type Results = ([u8; HALF_LEN], [u8; HALF_LEN]);

unsafe extern "C" {
    fn pigeon_chip_test_software_derive(
        scalar: *const [u8; 32],
        seed: *const [u8; 64],
        peer: *const [u8; PEER_POINT_LEN],
        ciphertext: *const [u8; CIPHERTEXT_LEN],
        ecdh: *mut [u8; HALF_LEN],
        ecdh_written: *mut usize,
        kem: *mut [u8; HALF_LEN],
        kem_written: *mut usize,
    ) -> i32;
}

fn record(name: &str, value: impl std::fmt::Display) {
    println!("chip-row: {name} = {value}");
}

/// Runs `call`, checks the deadline and keeps the longest time.
fn timed<T>(longest: &mut Duration, call: impl FnOnce() -> T) -> T {
    let started = Instant::now();
    let answer = call();
    *longest = started.elapsed().max(*longest);
    assert!(*longest < DEADLINE, "a call took {longest:?}");
    answer
}

/// The bytes of row `key` of the vector file, exactly once in it.
fn vector<const LENGTH: usize>(key: &str) -> [u8; LENGTH] {
    let file = std::fs::read_to_string(VECTOR_FILE).expect("the vector file is in the checkout");
    let prefix = format!("{key} = ");
    let mut rows = file.lines().filter_map(|line| line.strip_prefix(&prefix));
    let value = rows.next().unwrap_or_else(|| panic!("no row {key}"));
    assert!(rows.next().is_none(), "row {key} twice");
    assert_eq!(value.len(), 2 * LENGTH, "{key}");
    std::array::from_fn(|index| {
        u8::from_str_radix(&value[2 * index..2 * index + 2], 16).expect("hex")
    })
}

fn peer() -> [u8; PEER_POINT_LEN] {
    vector("macos-se-hybrid.peer_pub")
}

/// `bytes` with the lowest bit of the byte at `position` changed.
fn changed<const LENGTH: usize>(mut bytes: [u8; LENGTH], position: usize) -> [u8; LENGTH] {
    bytes[position] ^= 1;
    bytes
}

/// Both results of a call that must write 32 bytes for each, neither all zero nor equal.
fn results(
    call: impl FnOnce(&mut Halves<'_>) -> Result<Written, ChipError>,
) -> Result<Results, ChipError> {
    let (mut ecdh, mut kem) = ([0; HALF_LEN], [0; HALF_LEN]);
    let written = call(&mut Halves {
        ecdh: &mut ecdh,
        kem: &mut kem,
    })?;
    assert_eq!((written.ecdh, written.kem), (HALF_LEN, HALF_LEN));
    assert!(ecdh != [0; HALF_LEN] && kem != [0; HALF_LEN] && ecdh != kem);
    Ok((ecdh, kem))
}

fn ask(
    (ecdh_key_file, kem_key_file): (&[u8], &[u8]),
    ciphertext: &[u8; CIPHERTEXT_LEN],
) -> Result<Results, ChipError> {
    let question = Question {
        ecdh_key_file,
        kem_key_file,
        peer: &peer(),
        ciphertext,
    };
    results(|out| derive(&question, out))
}

fn test_folder() -> PathBuf {
    let folder = std::env::var_os("PIGEON_CHIP_TEST_DIR");
    PathBuf::from(folder.expect("PIGEON_CHIP_TEST_DIR names an empty folder"))
}

#[test]
#[ignore = "needs a Mac with macOS 26 or later"]
fn chip_part_gives_the_raw_rows_of_the_vectors_for_software_keys() {
    let mut seed = [0; 64];
    seed[..32].copy_from_slice(&vector::<32>("kem.d"));
    seed[32..].copy_from_slice(&vector::<32>("kem.z"));
    let scalar = vector::<32>("device_scalar");
    let peer = peer();
    let ciphertext = vector::<CIPHERTEXT_LEN>("kem.ciphertext");
    let software = |ciphertext: [u8; CIPHERTEXT_LEN]| {
        results(|out| {
            let mut written = Written::default();
            // SAFETY: the inputs are live arrays of the lengths the Swift function reads; the
            // outputs are live, writable, of the types it writes, and nothing overlaps them.
            let answer = unsafe {
                pigeon_chip_test_software_derive(
                    &raw const scalar,
                    &raw const seed,
                    &raw const peer,
                    &raw const ciphertext,
                    &raw mut *out.ecdh,
                    &raw mut written.ecdh,
                    &raw mut *out.kem,
                    &raw mut written.kem,
                )
            };
            read_answer(answer, written)
        })
        .expect("software keys answer")
    };
    let rows = [
        ("kem.secret", ciphertext),
        ("changed_0.kem_secret", changed(ciphertext, 0)),
        ("changed_1567.kem_secret", changed(ciphertext, 1567)),
    ];
    for (row, ciphertext) in rows {
        let (ecdh, kem) = software(ciphertext);
        assert!(ecdh == vector("macos-se-hybrid.ecdh"), "P-256 beside {row}");
        assert!(kem == vector(row), "{row}");
        record("raw row equal", row);
    }
    record("raw row equal", "macos-se-hybrid.ecdh");
    record("raw rows", format!("{} of 4", rows.len() + 1));
}

#[test]
#[ignore = "needs the security chip of a Mac"]
fn chip_answers_the_probe() {
    let mut longest = Duration::ZERO;
    for _ in 0..3 {
        timed(&mut longest, || results(probe)).expect("the probe succeeds");
    }
    record("longest probe", format!("{} ms", longest.as_millis()));
}

#[test]
#[ignore = "needs the security chip of a Mac"]
fn chip_never_gives_the_same_result_for_a_changed_ciphertext() {
    let keys = create().expect("two new keys");
    let files = (keys.ecdh_key_file.as_slice(), keys.kem_key_file.as_slice());
    let ciphertext = vector("kem.ciphertext");
    let right = ask(files, &ciphertext).expect("the keys answer");
    for position in [0, CIPHERTEXT_LEN - 1] {
        let outcome = match ask(files, &changed(ciphertext, position)) {
            Ok((ecdh, kem)) => {
                assert!(
                    ecdh == right.0,
                    "the P-256 half does not read the ciphertext"
                );
                assert!(kem != right.1, "byte {position}");
                "another result".to_owned()
            }
            Err(step) => format!("{step:?}"),
        };
        record(&format!("changed ciphertext byte {position}"), outcome);
    }
}

#[test]
#[ignore = "needs the security chip of a Mac; writes throwaway keys to PIGEON_CHIP_TEST_DIR"]
fn new_keys_answer_the_same_twice_and_are_written() {
    let (mut creating, mut deriving) = (Duration::ZERO, Duration::ZERO);
    let first = timed(&mut creating, create).expect("two new keys");
    let keys = timed(&mut creating, create).expect("two more keys");
    assert!(first != keys, "every call makes new keys");
    let files = (keys.ecdh_key_file.as_slice(), keys.kem_key_file.as_slice());
    let ciphertext = vector("kem.ciphertext");
    let once = timed(&mut deriving, || ask(files, &ciphertext)).expect("the keys answer");
    let twice = timed(&mut deriving, || ask(files, &ciphertext));
    assert!(twice == Ok(once), "two results of one key differ");
    let folder = test_folder();
    for (name, bytes) in [
        ("ecdh.key", files.0),
        ("kem.key", files.1),
        ("results", &[once.0, once.1].concat()),
    ] {
        std::fs::write(folder.join(name), bytes).expect("the folder takes the file");
    }
    record("P-256 key file", format!("{} bytes", files.0.len()));
    record("ML-KEM key file", format!("{} bytes", files.1.len()));
    record("longest create", format!("{} ms", creating.as_millis()));
    record("longest derive", format!("{} ms", deriving.as_millis()));
}

#[test]
#[ignore = "needs the security chip of a Mac and the files of PIGEON_CHIP_TEST_DIR"]
fn written_keys_answer_the_same_in_this_process_and_build() {
    let (ecdh, kem, right) = written_files();
    let mut deriving = Duration::ZERO;
    let answer = timed(&mut deriving, || {
        ask((&ecdh, &kem), &vector("kem.ciphertext"))
    });
    let (ecdh, kem) = answer.expect("the keys of the first process answer");
    assert!([ecdh, kem].concat() == right, "another result");
    record("same results in process", std::process::id());
    record("longest derive", format!("{} ms", deriving.as_millis()));
}

/// The three files of `PIGEON_CHIP_TEST_DIR`: both key files and the results.
fn written_files() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let read = |name| std::fs::read(test_folder().join(name)).expect("the file was written");
    (read("ecdh.key"), read("kem.key"), read("results"))
}

/// The exit code of a child whose program `CryptoKit` ended.
const ENDED: i32 = 86;
/// What a child prints before the outcome of its question.
const CHILD_ROW: &str = "child-row: ";
const SAME_RESULT: &str = "the same result";

/// Ends the child without the crash report that macOS writes for a trap.
extern "C" fn end_the_child(_signal: libc::c_int) {
    // SAFETY: `_exit` takes no pointer and may be called from a signal handler.
    unsafe { libc::_exit(ENDED) }
}

/// One question with the lowest bit of one byte changed in one key file or in
/// each. Only the test of the changed key files runs it, each time in a process
/// of its own, because `CryptoKit` can end the program at such a file.
#[test]
#[ignore = "runs only as a child of the test of the changed key files"]
fn child_asks_with_changed_bytes() {
    let handler: extern "C" fn(libc::c_int) = end_the_child;
    // SAFETY: the handler has the signature of a signal handler and calls only `_exit`.
    unsafe { libc::signal(libc::SIGTRAP, handler as libc::sighandler_t) };
    let changes = std::env::var("PIGEON_CHIP_TEST_CHANGES").expect("the parent names the changes");
    let (mut ecdh, mut kem, right) = written_files();
    let mut halves = Vec::new();
    for change in changes.split(", ") {
        let (file, position) = change.split_once(' ').expect("a file and a position");
        let position: usize = position.parse().expect("a position");
        let (bytes, half) = match file {
            "P-256" => (&mut ecdh, 0..HALF_LEN),
            "ML-KEM" => (&mut kem, HALF_LEN..2 * HALF_LEN),
            other => panic!("no key file {other}"),
        };
        bytes[position] ^= 1;
        halves.push(half);
    }
    let outcome = match ask((&ecdh, &kem), &vector("kem.ciphertext")) {
        Ok((ecdh, kem)) => {
            let found = [ecdh, kem].concat();
            let same = halves
                .into_iter()
                .any(|half| found[half.clone()] == right[half]);
            if same { SAME_RESULT } else { "another result" }.to_owned()
        }
        Err(step) => format!("{step:?}"),
    };
    println!("\n{CHILD_ROW}{outcome}");
}

/// The outcome of [`child_asks_with_changed_bytes`] for `changes`, each a key
/// file and the position of a byte.
fn outcome_of_a_child(changes: &str) -> String {
    let program = std::env::current_exe().expect("the path of this program");
    let output = std::process::Command::new(program)
        .args(["--ignored", "--exact", "--nocapture"])
        .arg("sys::chip::tests::child_asks_with_changed_bytes")
        .env("PIGEON_CHIP_TEST_CHANGES", changes)
        .output()
        .expect("the child starts");
    if output.status.code() == Some(ENDED) {
        return "ended the program".to_owned();
    }
    assert!(output.status.success(), "{changes}: {output:?}");
    let text = String::from_utf8(output.stdout).expect("text");
    let mut rows = text.lines().filter_map(|line| line.strip_prefix(CHILD_ROW));
    rows.next().expect("the child names an outcome").to_owned()
}

#[test]
#[ignore = "needs the security chip of a Mac and the files of PIGEON_CHIP_TEST_DIR"]
fn changed_key_files_never_give_the_same_result() {
    let (ecdh, kem, right) = written_files();
    let mut same = 0;
    for (file, length) in [("P-256", ecdh.len()), ("ML-KEM", kem.len())] {
        for step in 0..8 {
            let position = step * (length - 1) / 7;
            let outcome = outcome_of_a_child(&format!("{file} {position}"));
            same += usize::from(outcome == SAME_RESULT);
            record(&format!("changed {file} file, byte {position}"), outcome);
        }
    }
    assert_eq!(same, 0, "a changed key file gave the same result");
    // Alone, each of these P-256 files ended the program on macOS 27.3.1.
    for (ecdh, kem) in [(40, 523), (80, 1046)] {
        let outcome = outcome_of_a_child(&format!("P-256 {ecdh}, ML-KEM {kem}"));
        record(
            &format!("changed P-256 file, byte {ecdh}, and ML-KEM file, byte {kem}"),
            &outcome,
        );
        assert_eq!(outcome, "Decapsulation", "the P-256 file was loaded first");
    }
    let (ecdh, kem) = ask((&ecdh, &kem), &vector("kem.ciphertext")).expect("the keys answer");
    assert!(
        [ecdh, kem].concat() == right,
        "the sound files still answer"
    );
    record("changed key files", "18 of 18");
}
