// SPDX-License-Identifier: AGPL-3.0-only
//! Reads of what a real `pigeon-node` holds on its disk, for the facts of the
//! scene that no wire answer gives: the registration version and the public
//! write key of a mailbox, the blobs of an intro queue. The node keeps them in
//! plain `SQLite` files in its data directory; the scene reads them with the
//! standard library of `python3` (the `./dev` image has it), opened for
//! reading only, never with a node library (ADR 0004: the `sdk` and the node do
//! not see each other).

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111).
#![allow(clippy::unwrap_used, clippy::expect_used, dead_code)]

use std::{path::Path, process::Command};

use pigeon_proto::{mailbox_id::MailboxId, mailbox_v1::IntroQueueKey};

/// The database of the mailbox registrations and blobs (`DB_FILE` of the node).
const MAILBOX_DATABASE: &str = "mailboxes.db";
/// The database of the intro queues (`INTRO_DB_FILE` of the node).
const INTRO_DATABASE: &str = "intro.db";

/// The script: one query, its parameters as hexadecimal, one row per line,
/// every column a hexadecimal (a blob) or a decimal (an integer).
const QUERY: &str = r#"
import sqlite3, sys
path, sql = sys.argv[1], sys.argv[2]
params = [bytes.fromhex(value) for value in sys.argv[3:]]
connection = sqlite3.connect("file:" + path + "?mode=ro", uri=True, timeout=10)
connection.execute("PRAGMA query_only = ON")
for row in connection.execute(sql, params):
    print(" ".join(v.hex() if isinstance(v, (bytes, bytearray)) else str(v) for v in row))
"#;

/// What a node holds for one registered mailbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registration {
    /// The registration version.
    pub version: u64,
    /// The public key of the mailbox key.
    pub mailbox_public_key: Vec<u8>,
    /// The public write key.
    pub write_public_key: Vec<u8>,
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|index| u8::from_str_radix(&text[2 * index..2 * index + 2], 16).unwrap())
        .collect()
}

fn rows(data_dir: &Path, file: &str, sql: &str, params: &[Vec<u8>]) -> Vec<Vec<String>> {
    let path = data_dir.join(file);
    if !path.exists() {
        return Vec::new();
    }
    let output = Command::new("python3")
        .args(["-I", "-c", QUERY])
        .arg(&path)
        .arg(sql)
        .args(params.iter().map(|value| hex(value)))
        .output()
        .expect("cannot run python3 to read the node store");
    assert!(
        output.status.success(),
        "reading {file} of the node failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| line.split(' ').map(str::to_owned).collect())
        .collect()
}

/// The registration the node whose data directory is `data_dir` holds for
/// `mailbox`, or `None` when it holds none.
pub fn registration(data_dir: &Path, mailbox: &MailboxId) -> Option<Registration> {
    let found = rows(
        data_dir,
        MAILBOX_DATABASE,
        "SELECT version, mailbox_public_key, write_public_key FROM mailbox_registrations WHERE mailbox_id = ?",
        &[mailbox.as_bytes().to_vec()],
    );
    let row = found.first()?;
    let version: [u8; 8] = unhex(&row[0]).try_into().expect("an 8-byte version");
    Some(Registration {
        version: u64::from_be_bytes(version),
        mailbox_public_key: unhex(&row[1]),
        write_public_key: unhex(&row[2]),
    })
}

/// How many blobs the node whose data directory is `data_dir` holds in the intro
/// queue `queue`.
pub fn intro_blobs(data_dir: &Path, queue: &IntroQueueKey) -> usize {
    let found = rows(
        data_dir,
        INTRO_DATABASE,
        "SELECT COUNT(*) FROM intro_blobs WHERE queue_key = ?",
        &[queue.as_bytes().to_vec()],
    );
    found
        .first()
        .map_or(0, |row| row[0].parse().expect("a count"))
}
