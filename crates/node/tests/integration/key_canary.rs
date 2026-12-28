// SPDX-License-Identifier: AGPL-3.0-only
//! The key canary of ADR 0031 section 5.6 item 2 with the real binary: the
//! node runs with a known operator key at the most verbose log level, and its
//! seed, its node secret and the node hedge key `NHK` derived from it (ADR 0013
//! row 11) are read back from the files it sealed. No value may
//! appear, raw, in hexadecimal or in base64, in the logs of a start, a restart
//! or any refusal, in the status file, in any file of the data directory (the
//! sealed files hold no plaintext), or in a core file after a fatal signal.
//!
//! The logs are searched with `pigeon_crypto::log_forms` (every printed form
//! of the bytes) and for the base64 forms below; files are searched as bytes.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{fs, os::unix::process::ExitStatusExt as _, path::Path};

use pigeon_crypto::{
    canary_bytes,
    log_forms::{self, Watched},
    node_keys::{NodeHedgeKey, NodeInstance, open_node_secret},
};
use pigeon_node::status::STATUS_FILE;
use pigeon_node_charter::NodeCharter;
use pigeon_platform::data_dir::prepare_locked;

use crate::common::WAIT;
use crate::node_identity::fixture::{
    IDENTITY_FILE, NODE_SECRET_FILE, OPERATOR_KEY, OTHER_OPERATOR_KEY, Place, TAG_AT, bare,
    identity_seed_copy, log_until, node, operator_key, refuse, rewrite, serve, served_once,
    write_key_file,
};

/// The most verbose log level; the node's own caps on its dependencies
/// still apply.
const MOST_VERBOSE: &str = "trace";

const BASE64_STANDARD: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const BASE64_URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Base64 of `bytes` (a multiple of 3 long) in `alphabet`, without padding.
fn base64(bytes: &[u8], alphabet: &[u8; 64]) -> String {
    assert_eq!(bytes.len() % 3, 0);
    let mut text = String::new();
    for group in bytes.chunks(3) {
        let joined = (u32::from(group[0]) << 16) | (u32::from(group[1]) << 8) | u32::from(group[2]);
        for shift in [18, 12, 6, 0] {
            text.push(char::from(
                alphabet[usize::try_from((joined >> shift) & 0x3f).unwrap()],
            ));
        }
    }
    text
}

/// The base64 texts that any encoding of `value` contains, whatever bytes
/// stood before it: for each of the three alignments, the whole groups made
/// of its bytes only, in the standard and the URL alphabet.
fn base64_forms(value: &[u8]) -> Vec<String> {
    let mut forms = Vec::new();
    for start in 0..3 {
        let whole = (value.len() - start) / 3 * 3;
        for alphabet in [BASE64_STANDARD, BASE64_URL] {
            forms.push(base64(&value[start..start + whole], alphabet));
        }
    }
    forms
}

/// Every byte form searched for in a file: the value raw, its first and last
/// 16 bytes raw, the hexadecimal of each in both cases, and the base64 forms.
fn byte_forms(value: &[u8]) -> Vec<Vec<u8>> {
    let parts = [value, &value[..16], &value[value.len() - 16..]];
    let mut forms: Vec<Vec<u8>> = Vec::new();
    for part in parts {
        let hex = pigeon_crypto::hex::encode(part);
        forms.push(part.to_vec());
        forms.push(hex.to_ascii_uppercase().into_bytes());
        forms.push(hex.into_bytes());
    }
    forms.extend(base64_forms(value).into_iter().map(String::into_bytes));
    forms
}

/// The canaries of a place: its operator key, the seed its identity file
/// holds, the node secret its node secret file holds and the node hedge key
/// derived from it, and the second operator key that a refusal case starts with.
fn canaries(place: &Place) -> [(&'static str, Vec<u8>); 5] {
    let charter = NodeCharter::mint();
    let bytes = fs::read(place.file(NODE_SECRET_FILE)).unwrap();
    let node_secret = open_node_secret(
        &charter,
        &operator_key(&OPERATOR_KEY),
        &NodeInstance::Public,
        &bytes,
    )
    .expect("the node secret file opens in its slot");
    let hedge_key = NodeHedgeKey::derive(&charter, &node_secret);
    [
        ("operator key", OPERATOR_KEY.to_vec()),
        ("identity seed", identity_seed_copy(place).to_vec()),
        (
            "node secret",
            canary_bytes::node_secret(&node_secret).to_vec(),
        ),
        (
            "node hedge key",
            canary_bytes::node_hedge_key(&hedge_key).to_vec(),
        ),
        ("other operator key", OTHER_OPERATOR_KEY.to_vec()),
    ]
}

/// Fails when `log` prints a canary in any form.
pub fn assert_log_clean(log: &str, canaries: &[(&str, Vec<u8>)]) {
    let mut watched = Vec::new();
    for (label, value) in canaries {
        watched.push(Watched::bytes(label, value));
        let forms = base64_forms(value);
        let forms: Vec<&str> = forms.iter().map(String::as_str).collect();
        watched.push(Watched::given(&format!("{label} in base64"), &forms));
    }
    log_forms::assert_no_leaks(log, &watched);
}

/// Fails when the file at `path` holds a canary in any byte form.
fn assert_file_clean(path: &Path, canaries: &[(&str, Vec<u8>)]) {
    let bytes = fs::read(path).unwrap();
    for (label, value) in canaries {
        for form in byte_forms(value) {
            assert!(
                !bytes.windows(form.len()).any(|window| window == form),
                "{} holds the {label}",
                path.display()
            );
        }
    }
}

/// Every file below `directory`, links not followed.
fn files_below(directory: &Path) -> Vec<std::path::PathBuf> {
    let mut files = Vec::new();
    for entry in fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        let metadata = fs::symlink_metadata(&path).unwrap();
        if metadata.is_dir() {
            files.extend(files_below(&path));
        } else if metadata.is_file() {
            files.push(path);
        }
    }
    files
}

#[test]
fn a_start_and_a_restart_print_neither_the_operator_key_nor_the_seed() {
    let place = Place::new();
    let mut first = serve(node(&place, Some(&place.key_file), MOST_VERBOSE));
    let status = fs::read_to_string(place.file(STATUS_FILE)).unwrap_or_default();
    let first_log = first.stop();
    let canaries = canaries(&place);
    assert_log_clean(&first_log, &canaries);
    assert_log_clean(&status, &canaries);
    let mut second = serve(node(&place, Some(&place.key_file), MOST_VERBOSE));
    assert_log_clean(&second.stop(), &canaries);
}

#[test]
fn the_start_that_makes_the_keys_prints_neither_a_key_nor_the_seed_and_leaves_none_in_a_file() {
    let place = Place::empty();
    // The line comes after the node secret and the identity seed are sealed.
    let log = log_until(&place, MOST_VERBOSE, &[], "grinding the proof of work");
    let canaries = canaries(&place);
    assert_log_clean(&log, &canaries);
    let files = files_below(&place.data_dir);
    for name in [NODE_SECRET_FILE, IDENTITY_FILE] {
        assert!(files.contains(&place.file(name)), "{name} was not scanned");
    }
    for file in files {
        assert_file_clean(&file, &canaries);
    }
}

#[test]
fn the_status_file_of_a_serving_node_holds_no_key() {
    let place = Place::new();
    served_once(&place);
    let canaries = canaries(&place);
    let _node = serve(place.node());
    let status = place.file(STATUS_FILE);
    let deadline = std::time::Instant::now() + WAIT;
    while !status.exists() {
        assert!(std::time::Instant::now() < deadline, "no status file");
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert_file_clean(&status, &canaries);
}

#[test]
fn no_file_of_the_data_directory_holds_a_key_in_the_clear() {
    let place = Place::new();
    served_once(&place);
    served_once(&place);
    let canaries = canaries(&place);
    let files = files_below(&place.data_dir);
    for name in [NODE_SECRET_FILE, IDENTITY_FILE] {
        assert!(files.contains(&place.file(name)), "{name} was not scanned");
    }
    for file in files {
        assert_file_clean(&file, &canaries);
    }
}

/// A named change to a place that served once, after which the start refuses.
type Change = (&'static str, fn(&Place));

#[test]
fn no_refusal_prints_the_operator_key_or_the_seed() {
    // Each change makes the next start refuse; the log of each refusal is
    // read at the most verbose level.
    let changes: [Change; 7] = [
        ("33-byte operator key", |place| {
            write_key_file(&place.key_file, &[&OPERATOR_KEY[..], &[0x00]].concat());
        }),
        ("31-byte operator key", |place| {
            write_key_file(&place.key_file, &OPERATOR_KEY[..31]);
        }),
        ("another operator key", |place| {
            write_key_file(&place.key_file, &OTHER_OPERATOR_KEY);
        }),
        ("changed tag", |place| {
            rewrite(place, IDENTITY_FILE, |bytes| bytes[TAG_AT] ^= 0x01);
        }),
        ("identity in the node secret slot", |place| {
            fs::copy(place.file(IDENTITY_FILE), place.file(NODE_SECRET_FILE)).unwrap();
        }),
        ("node secret missing", |place| {
            fs::remove_file(place.file(NODE_SECRET_FILE)).unwrap();
        }),
        ("trailing byte", |place| {
            rewrite(place, IDENTITY_FILE, |bytes| bytes.push(0x00));
        }),
    ];
    for (label, change) in changes {
        let place = Place::new();
        served_once(&place);
        let canaries = canaries(&place);
        change(&place);
        let refusal = refuse(node(&place, Some(&place.key_file), MOST_VERBOSE));
        assert_log_clean(&format!("{}{}", refusal.stdout, refusal.stderr), &canaries);
        eprintln!("checked: {label}");
    }
}

#[test]
fn the_refusal_of_a_locked_data_directory_prints_no_key() {
    let place = Place::new();
    served_once(&place);
    let canaries = canaries(&place);
    let _lock = prepare_locked(&place.data_dir).unwrap();
    let refusal = refuse(node(&place, Some(&place.key_file), MOST_VERBOSE));
    assert_log_clean(&refusal.stderr, &canaries);
}

#[test]
fn a_fatal_signal_leaves_no_core_file_with_a_key() {
    let place = Place::new();
    served_once(&place);
    let canaries = canaries(&place);
    let mut node = serve(node(&place, Some(&place.key_file), MOST_VERBOSE));
    // SIGABRT: its default action ends the process with a core, like SIGSEGV,
    // and no handler stands in front of it (the Rust runtime catches a
    // SIGSEGV sent from outside once, for its stack-overflow report).
    let (status, output) = node.signal("ABRT");
    assert_eq!(status.signal(), Some(6), "the node did not die of SIGABRT");
    assert!(!status.core_dumped(), "the kernel wrote a core of the node");
    assert_log_clean(&output, &canaries);
    // A core written by name lands in the working directory (the private
    // root) or the data directory; each such file is searched too.
    let cores: Vec<_> = files_below(&place.root)
        .into_iter()
        .filter(|path| {
            path.file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with("core"))
        })
        .collect();
    for core in &cores {
        assert_file_clean(core, &canaries);
    }
    assert!(cores.is_empty(), "core files: {cores:?}");
}

/// `admission-token issue` derives the node hedge key from the node secret
/// inside `pigeon-crypto` and prints the token once (its one intended exit):
/// neither the node secret, the node hedge key nor the operator key appears in
/// its output at the most verbose log level.
#[test]
fn the_admission_token_command_prints_no_key() {
    let place = Place::new();
    served_once(&place);
    let canaries = canaries(&place);
    let output = bare(&place, MOST_VERBOSE)
        .arg("--operator-key-file")
        .arg(&place.key_file)
        .args(["--mailbox-admission", "token", "--max-mailboxes", "4"])
        .args(["admission-token", "issue"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let printed = String::from_utf8_lossy(&output.stdout);
    assert_eq!(printed.lines().count(), 3, "token, id and expiry only");
    assert_log_clean(
        &format!("{printed}{}", String::from_utf8_lossy(&output.stderr)),
        &canaries,
    );
}
