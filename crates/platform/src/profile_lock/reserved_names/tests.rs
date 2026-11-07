// SPDX-License-Identifier: AGPL-3.0-only
//! The database name rule (criterion 7b, 7c and 7d of card PS-865) and its
//! closure over every pair of profile file name kinds.

use super::*;
use crate::key_files::{SiblingFile, every_sibling_file};

fn refused(name: &str) -> bool {
    !is_allowed_database_name(name.as_bytes())
}

#[test]
fn every_reserved_tail_is_refused_in_mixed_case() {
    for name in [
        "profile.db.LoCk",
        "profile.db.RootKey",
        "profile.db.Locator-0A",
        "profile.db.LOCATOR-ff",
        "foo-WaL",
        "foo-sHm",
        "foo-JOURNAL",
        "profile.db.CrEaTiNg",
        "profile.db.Creating-Journal",
        "profile.db.T1-Attempts",
        "profile.db.rootkey.TMP",
        "profile.db.locator-01.Tmp-123456",
    ] {
        assert!(refused(name), "{name}");
    }
}

#[test]
fn a_name_that_a_file_system_folds_into_a_reserved_tail_is_refused() {
    // Kelvin sign and long s (APFS, ext4 casefold), dotless i (NTFS upcase).
    for name in [
        "profile.db.loc\u{212a}",
        "profile.db.root\u{212a}ey",
        "foo-\u{17f}hm",
        "foo.creat\u{131}ng",
    ] {
        assert!(refused(name), "{name}");
    }
}

#[test]
fn a_name_with_an_ntfs_stream_is_refused() {
    for name in ["profile.db:x", "foo-wal::$DATA"] {
        assert!(refused(name), "{name}");
    }
}

#[test]
fn a_name_that_can_be_an_eight_dot_three_alias_is_refused() {
    assert!(refused("PROFIL~1"));
}

#[test]
fn a_dos_device_name_is_refused_with_or_without_an_extension() {
    for name in [
        "NUL",
        "con",
        "Prn.db",
        "aux",
        "com1.db",
        "COM0",
        "Lpt9.x",
        "CONIN$",
        "conout$.db",
    ] {
        assert!(refused(name), "{name}");
    }
}

#[test]
fn a_dos_device_name_with_spaces_before_its_extension_is_refused() {
    for name in ["AUX .db", "NUL  .txt", "con .x", "CONIN$ .db"] {
        assert!(refused(name), "{name:?}");
    }
}

#[test]
fn a_name_ending_in_a_dot_or_a_space_is_refused() {
    for name in ["foo-wal.", "foo-wal ", "profile."] {
        assert!(refused(name), "{name:?}");
    }
}

#[test]
fn a_name_outside_printable_ascii_is_refused() {
    for name in [
        &b"profile\xff.db"[..],
        b"tab\there",
        b"bell\x07",
        b"del\x7f",
        b"",
    ] {
        assert!(!is_allowed_database_name(name), "{name:?}");
    }
    for name in [
        "caf\u{e9}.db",
        "<x>",
        "a|b",
        "a?b",
        "a*b",
        "a\"b",
        "a\\b",
        "a/b",
    ] {
        assert!(refused(name), "{name}");
    }
}

#[test]
fn ordinary_database_names_are_accepted() {
    for name in [
        "profile.db",
        "work",
        "Work Profile.db",
        "foo-wall",
        "notes.locator-1",
        "com10.db",
        "console.db",
        "nullable",
        "lpt.db",
        "my_profile-2.db",
    ] {
        assert!(!refused(name), "{name}");
    }
}

/// Every kind of name a profile `<db>` owns, as the tail after `<db>`: the
/// database itself (`""`), the lock sidecar, every sibling file, and each of
/// these with `.tmp` and `.tmp-7` (the temporary files of a write).
fn every_name_kind() -> Vec<String> {
    let mut bases = vec![String::new(), super::super::LOCK_SUFFIX.to_owned()];
    bases.extend(every_sibling_file().into_iter().map(SiblingFile::suffix));
    let mut kinds = Vec::new();
    for base in bases {
        kinds.push(format!("{base}.tmp"));
        kinds.push(format!("{base}.tmp-7"));
        kinds.push(base);
    }
    kinds
}

#[test]
fn the_walk_names_every_sibling_file() {
    assert_eq!(every_sibling_file().len(), 1 + 256 + 6);
}

/// Criterion 7c: a name `p + x` of profile `p` is the name `q + y` of another
/// profile `q` exactly when `y` is a proper suffix of `x` (ASCII case, the one
/// fold left after the allowlist) and `q = p + (x minus y)`. Every such `q` is
/// refused as a database name, so no file of one profile is a file of another.
#[test]
fn no_name_of_one_profile_is_a_name_of_another_profile() {
    let kinds = every_name_kind();
    let mut implied = 0_usize;
    for x in &kinds {
        for y in &kinds {
            let shorter = y.len() < x.len();
            if !shorter || !ends_with_ignoring_ascii_case(x.as_bytes(), y.as_bytes()) {
                continue;
            }
            let other = format!("profile{}", &x[..x.len() - y.len()]);
            assert!(refused(&other), "{x:?} of `profile` is {y:?} of {other:?}");
            implied += 1;
        }
    }
    assert!(
        implied >= kinds.len() - 1,
        "every kind pairs with the database"
    );
}
