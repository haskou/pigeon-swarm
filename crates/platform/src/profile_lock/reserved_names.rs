// SPDX-License-Identifier: AGPL-3.0-only
//! The rule for the file name of a profile database (card PS-865, review
//! SL-PS865 item 1, criterion 7b of the re-scope SL-RESCOPE865).
//!
//! Every file of a profile is named after its database `<db>`: the lock
//! sidecar `<db>.lock`, the files of `key_files::SiblingFile` (the key file,
//! the locators, the `SQLite` sidecars, the staging database and its journal,
//! the attempt list), and the temporary files of an atomic write, `<file>.tmp`
//! and `<file>.tmp-<n>`. A database whose own name were one of these, say
//! `<other>.rootkey`, would get the lock `<other>.rootkey.lock`, which is not
//! the lock of `<other>`; with it, the removal of that "profile" would remove
//! the live key file of `<other>` while another process holds the lock of
//! `<other>`.
//!
//! Two names a file system treats as one are the same hazard: a database
//! `profile.db.loc<U+212A>` is `profile.db.lock` on a volume that folds the
//! Kelvin sign to `k` (APFS), `profile.db:x` is a stream of `profile.db` on
//! NTFS, `PROFIL~1` can be the 8.3 alias of a long name, and `NUL` or `COM1.db`
//! is a device on Windows. ASCII case is the only fold every target file
//! system shares, so the name is held to an ASCII allowlist (producer
//! decision 2026-11-01, SL-RESCOPE865 Q1 = ii) and every other comparison
//! ignores ASCII case only. The directory of the profile is not affected.
//!
//! A database file name is accepted only when:
//! - every byte is printable ASCII (0x20 to 0x7E) and none of
//!   `< > : " / \ | ? * ~`;
//! - it does not end in a `.` or a space (Windows drops both);
//! - its stem before the first `.`, with trailing spaces trimmed, is not a
//!   DOS device name (`CON`, `PRN`, `AUX`, `NUL`, `COM0`-`COM9`,
//!   `LPT0`-`LPT9`, `CONIN$`, `CONOUT$`, any ASCII case): Windows reads
//!   `AUX .db` as the device `AUX` (`RtlIsDosDeviceName_U`);
//! - it does not end, in any ASCII case, in a reserved tail: `.lock`,
//!   `.rootkey`, `.locator-<2 hex>`, `-wal`, `-shm`, `-journal`, `.creating`,
//!   `.t1-attempts`, `.tmp`, `.tmp-<digits>`.
//!
//! With the closed set of `SiblingFile`, this keeps every name a key-file
//! target or a temporary file can take apart from every file of every other
//! profile in the directory (collision table of SL-RESCOPE865 note 3), which
//! the closure test of this module checks over every pair of name kinds.

/// Bytes refused anywhere in a database file name: the characters Windows
/// reserves in a file name (`:` also names an NTFS stream) and `~`, which
/// appears in the 8.3 alias of a long name.
const FORBIDDEN_BYTES: [u8; 10] = *b"<>:\"/\\|?*~";

/// DOS device names without a number, compared ignoring ASCII case.
const DEVICE_STEMS: [&str; 6] = ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"];

/// DOS device names followed by one decimal digit (`COM0`-`COM9`,
/// `LPT0`-`LPT9`), compared ignoring ASCII case.
const NUMBERED_DEVICE_STEMS: [&str; 2] = ["COM", "LPT"];

/// Tails compared as they are, ignoring ASCII case: the lock sidecar, the key
/// file, the `SQLite` sidecars (`-journal` also ends `.creating-journal`), the
/// staging database of an activation, the attempt list of T1 set-ups (card
/// PS-967), and the fixed temporary file of an atomic write
/// (`key_files::write_atomically`).
const FIXED_TAILS: [&str; 8] = [
    super::LOCK_SUFFIX,
    ".rootkey",
    "-wal",
    "-shm",
    "-journal",
    ".creating",
    ".t1-attempts",
    ".tmp",
];

/// Stem of a locator, `<db>.locator-<kk>`, followed by the kind as two hex
/// digits.
const LOCATOR_STEM: &str = ".locator-";

/// Stem of the numbered temporary file of an exclusive create,
/// `<file>.tmp-<n>` (`key_files::create_new_atomically`), followed by decimal
/// digits.
const NUMBERED_TEMPORARY_STEM: &str = ".tmp-";

/// Whether `name`, the file name of a profile database as bytes, passes every
/// rule of the module documentation. A non-UTF-8 name fails the allowlist.
pub(crate) fn is_allowed_database_name(name: &[u8]) -> bool {
    !name.is_empty()
        && name.iter().all(|byte| is_allowed_byte(*byte))
        && !matches!(name.last(), Some(b'.' | b' '))
        && !has_device_stem(name)
        && !ends_in_reserved_tail(name)
}

fn is_allowed_byte(byte: u8) -> bool {
    (0x20..=0x7e).contains(&byte) && !FORBIDDEN_BYTES.contains(&byte)
}

/// Whether the part of `name` before its first `.`, with trailing spaces
/// trimmed as Windows trims them (`RtlIsDosDeviceName_U`), is a DOS device
/// name.
fn has_device_stem(name: &[u8]) -> bool {
    let stem = name.split(|byte| *byte == b'.').next().unwrap_or_default();
    let stem = stem.trim_ascii_end();
    let numbered = stem.split_last().is_some_and(|(last, head)| {
        last.is_ascii_digit()
            && NUMBERED_DEVICE_STEMS
                .iter()
                .any(|device| head.eq_ignore_ascii_case(device.as_bytes()))
    });
    numbered
        || DEVICE_STEMS
            .iter()
            .any(|device| stem.eq_ignore_ascii_case(device.as_bytes()))
}

/// Whether `name` ends, ignoring ASCII case, in a tail of a file beside a
/// profile: a fixed tail, `.locator-` and two hex digits, or `.tmp-` and one
/// or more decimal digits. Also the rule of `key_files::write_user_file`, which
/// refuses a user file with such a tail (card PS-868).
pub(crate) fn ends_in_reserved_tail(name: &[u8]) -> bool {
    FIXED_TAILS
        .iter()
        .any(|tail| ends_with_ignoring_ascii_case(name, tail.as_bytes()))
        || ends_in_locator(name)
        || ends_in_numbered_temporary(name)
}

fn ends_in_locator(name: &[u8]) -> bool {
    name.split_last_chunk::<2>().is_some_and(|(head, kind)| {
        kind.iter().all(u8::is_ascii_hexdigit)
            && ends_with_ignoring_ascii_case(head, LOCATOR_STEM.as_bytes())
    })
}

fn ends_in_numbered_temporary(name: &[u8]) -> bool {
    let digits = name
        .iter()
        .rev()
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    let (head, _) = name.split_at(name.len() - digits);
    digits > 0 && ends_with_ignoring_ascii_case(head, NUMBERED_TEMPORARY_STEM.as_bytes())
}

fn ends_with_ignoring_ascii_case(name: &[u8], tail: &[u8]) -> bool {
    name.len()
        .checked_sub(tail.len())
        .and_then(|start| name.get(start..))
        .is_some_and(|end| end.eq_ignore_ascii_case(tail))
}

#[cfg(test)]
mod tests;
