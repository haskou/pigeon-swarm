// SPDX-License-Identifier: AGPL-3.0-only
//! The boot a T1 name was prepared in, read from its locator (holder SL-HOLD-PS969
//! H3 and its Ready-check amendment, test B1 of note 3/4).
//!
//! Holder tests, written by the security lead before the predicate existed
//! (SL-PS1338-T, note "HOLDER API PS-1338"): the owner does not edit them; a test
//! it believes wrong goes to the producer as a card note. The pure core is fed a
//! fixed boot id, so the table does not depend on the boot the tests run in; the
//! last test reads the real one through the public function.

use super::super::locator::{ItemName, StoreTag};
use super::{BootTag, name_boot};
use crate::keystore::{KeyLocator, NameBoot, boot_of_t1_name};

/// The boot id the table takes as this boot.
const THIS_BOOT_ID: &[u8] = b"0123abcd-4567-89ef-0123-456789abcdef\n";

/// What every T1 locator starts with (ADR 0008 section 2.10).
const PREFIX: &[u8] = b"pigeon-swarm-t1:";

fn this_boot() -> BootTag {
    BootTag::from_boot_id(THIS_BOOT_ID).expect("a canonical boot id")
}

/// The canonical locator of a name prepared in the boot `boot`.
fn locator_in(boot: &BootTag) -> Vec<u8> {
    let store = StoreTag::from_attribute(&format!("{}{}", boot.as_str(), "0".repeat(40)))
        .expect("a canonical store tag");
    ItemName::from_parts(boot, &store, 1, 2, 3).to_locator()
}

/// `locator` with the 32 digits of its boot field in upper case.
fn with_upper_case_boot_field(locator: &[u8]) -> Vec<u8> {
    let mut bytes = locator.to_vec();
    let boot_field = PREFIX.len()..PREFIX.len() + BootTag::LENGTH;
    bytes
        .get_mut(boot_field)
        .expect("a boot field")
        .make_ascii_uppercase();
    bytes
}

/// `locator` with its last digit replaced by a byte that is no lowercase hex.
fn with_last_byte(locator: &[u8], byte: u8) -> Vec<u8> {
    let mut bytes = locator.to_vec();
    *bytes.last_mut().expect("a byte") = byte;
    bytes
}

/// B1 (properties "Unknown read as `AnotherBoot`" and "this and another boot
/// swapped"). Two canonical names give the two definite answers. Every other row
/// is `Unknown`, and each fails through one half of the guard only: the name rows
/// keep a readable boot id, so only the canonical check of the name answers them;
/// the boot-id rows keep a canonical name, so only the boot-id check answers them.
/// The name rows whose boot field differs from this boot are the ones a lost
/// canonical check would read as `AnotherBoot` and so drop.
#[test]
fn a_name_without_a_parseable_boot_field_is_unknown_never_another_boot() {
    let this = this_boot();
    let another = this.another_boot();
    let ours = locator_in(&this);
    let theirs = locator_in(&another);
    let digits_only = theirs.get(PREFIX.len()..).expect("the digits").to_vec();
    let wrong_prefix = [b"pigeon-swarm-t2:".as_slice(), &digits_only].concat();
    let rows: [(&str, &[u8], Option<&BootTag>, NameBoot); 14] = [
        ("this boot", &ours, Some(&this), NameBoot::ThisBoot),
        ("another boot", &theirs, Some(&this), NameBoot::AnotherBoot),
        // The name is not canonical; the boot id is read.
        ("empty", b"", Some(&this), NameBoot::Unknown),
        ("prefix only", PREFIX, Some(&this), NameBoot::Unknown),
        (
            "one digit short",
            &theirs[..theirs.len() - 1],
            Some(&this),
            NameBoot::Unknown,
        ),
        (
            "one digit more",
            &[theirs.as_slice(), b"0"].concat(),
            Some(&this),
            NameBoot::Unknown,
        ),
        ("no prefix", &digits_only, Some(&this), NameBoot::Unknown),
        (
            "wrong prefix",
            &wrong_prefix,
            Some(&this),
            NameBoot::Unknown,
        ),
        (
            "upper-case boot field of another boot",
            &with_upper_case_boot_field(&theirs),
            Some(&this),
            NameBoot::Unknown,
        ),
        (
            "upper-case boot field of this boot",
            &with_upper_case_boot_field(&ours),
            Some(&this),
            NameBoot::Unknown,
        ),
        (
            "a non-hex digit after a boot field of another boot",
            &with_last_byte(&theirs, b'g'),
            Some(&this),
            NameBoot::Unknown,
        ),
        (
            "a trailing NUL",
            &[theirs.as_slice(), b"\0"].concat(),
            Some(&this),
            NameBoot::Unknown,
        ),
        // The name is canonical; the boot id could not be read.
        (
            "no boot id, a name of another boot",
            &theirs,
            None,
            NameBoot::Unknown,
        ),
        (
            "no boot id, a name of this boot",
            &ours,
            None,
            NameBoot::Unknown,
        ),
    ];
    for (row, locator, boot, expected) in rows {
        assert_eq!(name_boot(locator, boot), expected, "{row}");
    }
    assert_eq!(
        name_boot(&theirs, Some(&another)),
        NameBoot::ThisBoot,
        "the answer follows the boot it is asked in"
    );
}

/// B1, the public function on Linux (properties "boot check removed" and "this and
/// another boot swapped" in the wrapper): it reads the boot this process runs in
/// and hands the locator bytes to the pure core.
#[test]
fn the_linux_answer_reads_the_boot_of_this_process() {
    let this = BootTag::of_this_boot().expect("a Linux kernel names its boot");
    let ours = KeyLocator::new(locator_in(&this));
    let theirs = KeyLocator::new(locator_in(&this.another_boot()));
    let not_canonical = KeyLocator::new(with_upper_case_boot_field(theirs.bytes()));
    assert_eq!(boot_of_t1_name(&ours), NameBoot::ThisBoot);
    assert_eq!(boot_of_t1_name(&theirs), NameBoot::AnotherBoot);
    assert_eq!(boot_of_t1_name(&not_canonical), NameBoot::Unknown);
}
