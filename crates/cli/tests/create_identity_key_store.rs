// SPDX-License-Identifier: AGPL-3.0-only
//! PS-994 (mutation control n13 of card PS-959), with the real binary and a
//! real Secret Service: `create-identity` hands the profile the first-run choice
//! of its command line, which is the password-only choice only with
//! `--password-only`.
//!
//! The two runs differ only where the key store answers the check and then
//! refuses the T1 set-up (here a damaged attempt list beside the database, which
//! the check does not read): a store that is absent gives T2 whatever the flag,
//! and a store that cannot answer is refused by the check before the seed is
//! shown. So the tests need a store that answers, which is why they are
//! `#[ignore]`d and run under `just secret-service`: that stage gives each test
//! process its own session bus and keyring (`tools/dev/secret-service/session.sh`)
//! and, like the daemon tests of the other crates, they panic without it and
//! never skip.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111).
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod kdf_slots;
mod test_files;

use std::{
    io::{BufRead, BufReader, Read, Write as _},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use kdf_slots::exclusive_memory_lock;

const PASSWORD: &str = "PS994-PASSWORD-MARKER correct horse";
const NODE_ADDRESS: &str =
    "/ip4/127.0.0.1/tcp/1/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";
/// The retryable message of ADR 0008 section 2.3 rule 1, which the command
/// prints for a key store that cannot serve now.
const RETRY_TEXT: &str = "The key store is not available right now";
/// The T2 banner (ADR 0008 section 2.3, rule 6).
const T2_BANNER: &str = "No hardware or system key store";
/// The numbered groups of a seed (`create::write_groups`): sixteen of four
/// characters, a dash and the check letter, each with its number.
const SEED_WORDS: usize = 32;

fn in_the_stage() {
    assert!(
        std::env::var_os("PIGEON_SECRET_SERVICE_SESSION").is_some(),
        "no test daemons: run `DEV_WASM=1 ./dev just secret-service`; this test never skips"
    );
    let script =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/dev/secret-service/control.py");
    let output = Command::new("python3")
        .arg("-I")
        .arg(script)
        .arg("start-keyring")
        .output()
        .expect("python3 can be started");
    assert!(
        output.status.success(),
        "start-keyring: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// What a `create-identity` run left.
struct Run {
    succeeded: bool,
    stderr: String,
}

/// Runs `create-identity` on `profile` with `extra` arguments, over the keyring
/// of the stage: it types the password, reads the seed from standard output and
/// retypes the group the command asks for, as a user does.
fn create_identity(profile: &Path, extra: &[&str]) -> Run {
    let mut child = Command::new(env!("CARGO_BIN_EXE_pigeon-cli"))
        .env_remove("SSLKEYLOGFILE")
        .env("NO_COLOR", "1")
        .args(["create-identity", "--profile"])
        .arg(profile)
        .args(["--node", NODE_ADDRESS, "--network", "7075626c6963"])
        .arg("--allow-non-terminal-seed-output")
        .args(extra)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("cannot start pigeon-cli");
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(format!("{PASSWORD}\n").as_bytes()).unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut stderr = child.stderr.take().unwrap();

    let groups = read_the_seed(&mut stdout);
    let mut notes = Vec::new();
    let asked = read_the_question(&mut stderr, &mut notes);
    // A run refused before the seed shows ends its output early: no answer then.
    if let (Some(groups), Some(asked)) = (groups, asked) {
        stdin
            .write_all(format!("{}\n", groups[asked - 1]).as_bytes())
            .unwrap();
    }
    drop(stdin);
    stderr.read_to_end(&mut notes).unwrap();
    let succeeded = child.wait().unwrap().success();
    Run {
        succeeded,
        stderr: String::from_utf8_lossy(&notes).into_owned(),
    }
}

/// The sixteen groups of the seed on standard output, in order, or `None` when
/// the output ended before them.
fn read_the_seed(stdout: &mut impl BufRead) -> Option<Vec<String>> {
    let mut words = Vec::new();
    while words.len() < SEED_WORDS {
        let mut line = String::new();
        if stdout.read_line(&mut line).unwrap() == 0 {
            return None;
        }
        words.extend(line.split_whitespace().map(str::to_owned));
    }
    Some(words.chunks(2).map(|pair| pair[1].clone()).collect())
}

/// The number of the group the command asks for, read from its standard error up
/// to the end of the question; everything read goes to `notes`.
fn read_the_question(stderr: &mut impl Read, notes: &mut Vec<u8>) -> Option<usize> {
    const END: &str = "press Enter: ";
    let mut byte = [0_u8; 1];
    while !String::from_utf8_lossy(notes).ends_with(END) {
        if stderr.read(&mut byte).unwrap() == 0 {
            return None;
        }
        notes.push(byte[0]);
    }
    let text = String::from_utf8_lossy(notes).into_owned();
    let after = text.rsplit("Type group ").next()?;
    after.split_whitespace().next()?.parse().ok()
}

/// A profile path in a directory that holds a damaged attempt list: the store
/// answers, the check passes, and the record of the T1 attempt is refused.
fn profile_with_a_damaged_attempt_list(directory: &tempfile::TempDir) -> PathBuf {
    let profile = directory.path().join("profile.db");
    test_files::write(
        directory.path().join("profile.db.t1-attempts"),
        b"not a list",
    )
    .unwrap();
    profile
}

#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn create_identity_without_the_flag_refuses_a_t1_set_up_the_store_refuses_and_makes_no_t2_profile()
{
    let _lock = exclusive_memory_lock();
    in_the_stage();
    let directory = tempfile::tempdir().unwrap();
    let profile = profile_with_a_damaged_attempt_list(&directory);

    let run = create_identity(&profile, &[]);

    assert!(!run.succeeded, "{}", run.stderr);
    assert!(run.stderr.contains(RETRY_TEXT), "{}", run.stderr);
    assert!(!run.stderr.contains(T2_BANNER), "{}", run.stderr);
    assert!(!directory.path().join("profile.db.rootkey").exists());
    assert!(!profile.exists(), "no database");
    assert!(!run.stderr.contains("PS994-PASSWORD-MARKER"));
}

#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn create_identity_with_the_password_only_flag_lowers_that_refusal_to_a_t2_profile() {
    let _lock = exclusive_memory_lock();
    in_the_stage();
    let directory = tempfile::tempdir().unwrap();
    let profile = profile_with_a_damaged_attempt_list(&directory);

    let run = create_identity(&profile, &["--password-only"]);

    // The run ends at the node, which does not exist: the profile was made first.
    assert!(!run.succeeded, "{}", run.stderr);
    assert!(run.stderr.contains(T2_BANNER), "{}", run.stderr);
    assert!(!run.stderr.contains(RETRY_TEXT), "{}", run.stderr);
    assert!(directory.path().join("profile.db.rootkey").exists());
    assert!(!run.stderr.contains("PS994-PASSWORD-MARKER"));
}

/// The binary the tests spawn links the sdk without `cfg(test)`, so the key file it
/// writes carries the production tuple of ADR 0002 section 2.3 (`m` of at least
/// 256 MiB, `t` = 3, `p` = 4), never the test cost (amendment 2026-11-10): the test
/// cost has no runtime selector for a spawned process to reach.
#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn the_spawned_cli_writes_a_production_tuple_key_file() {
    // The key file version (1), the wrap preamble (4) and `alg`, `version` (2)
    // come first; then `m`, `t` and `p`, four bytes each, little endian.
    const MEMORY_OFFSET: usize = 7;
    let _lock = exclusive_memory_lock();
    in_the_stage();
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("profile.db");

    // The run ends at the node, which does not exist: the profile was made first.
    let run = create_identity(&profile, &["--password-only"]);

    assert!(!run.succeeded, "{}", run.stderr);
    let key_file = std::fs::read(directory.path().join("profile.db.rootkey")).unwrap();
    let field = |index: usize| {
        let start = MEMORY_OFFSET + 4 * index;
        u32::from_le_bytes(key_file[start..start + 4].try_into().unwrap())
    };
    assert!(field(0) >= 262_144, "m is at least 256 MiB");
    assert_eq!((field(1), field(2)), (3, 4), "t and p of the product tuple");
}
