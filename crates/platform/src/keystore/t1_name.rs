// SPDX-License-Identifier: AGPL-3.0-only
//! The T1 name: one codec for the T1 adapters of Linux and macOS (ADR 0008 section 2.10; spec
//! section 3.15.7). The locator is the fixed ASCII prefix [`LOCATOR_PREFIX`] and the name of
//! [`NAME_LENGTH`] lowercase hex digits, so one value has one encoding, checked before any store
//! call. The name is the item's `account` attribute and holds no profile data.
//!
//! The name is a boot tag (a create lands only in its own boot, so a proven-absent name of
//! another boot can no longer appear), a store tag (the mark of the store it was prepared in),
//! then the clock, process id and a counter, which keep two names of one boot apart. Names are
//! unique by construction, need no randomness (no ADR 0013 row) and are not secret; the search
//! of the store before every create holds the uniqueness. The boot tag is the 32 hex digits of
//! the boot UUID the system names, lowercased; each adapter reads its own source and accepts one
//! form of it. Layout: ADR 0008 section 2.10.2, `keystore/t1_name.rs`.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::clock::{Clock as _, SystemClock};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use crate::keystore::NameBoot;

/// The `service` value of a store mark: not the one of a T1 item, so no item search of an
/// adapter ever matches a mark.
pub(super) const MARK_SERVICE: &str = "pigeon-swarm-store";
/// The constant label of a store mark: no profile data.
pub(super) const MARK_LABEL: &str = "Pigeon Swarm store mark";
/// The `service` value of a witness: neither the one of a T1 item nor the one of a store mark,
/// so no item search and no mark search of an adapter lists a witness.
pub(super) const WITNESS_SERVICE: &str = "pigeon-swarm-witness";
/// The constant label of a witness: no profile data (ADR 0008 section 2.10).
pub(super) const WITNESS_LABEL: &str = "Pigeon Swarm key witness";

/// What every T1 locator starts with (ADR 0008 section 2.10).
const LOCATOR_PREFIX: &[u8] = b"pigeon-swarm-t1:";

/// The hex digits of a stamp: 16 of clock, 8 of process id, 16 of counter.
const STAMP_LENGTH: usize = 40;

/// The hex digits of a store tag: a boot tag and a stamp.
const STORE_TAG_LENGTH: usize = BootTag::LENGTH + STAMP_LENGTH;

/// The hex digits of a name: a boot tag, a store tag and a stamp.
const NAME_LENGTH: usize = BootTag::LENGTH + STORE_TAG_LENGTH + STAMP_LENGTH;

/// The positions of the hyphens in the canonical UUID form.
const HYPHEN_POSITIONS: [usize; 4] = [8, 13, 18, 23];

/// The length of the canonical UUID form.
const UUID_LENGTH: usize = 36;

/// The counter that keeps two stamps of one process apart when the clock stands still.
static STAMPS_MADE: AtomicU64 = AtomicU64::new(0);

/// True when `byte` is a lowercase hex digit.
pub(super) const fn is_lowercase_hex_digit(byte: u8) -> bool {
    matches!(byte, b'0'..=b'9' | b'a'..=b'f')
}

/// True when `bytes` are exactly `length` lowercase hex digits.
fn is_lowercase_hex(bytes: &[u8], length: usize) -> bool {
    bytes.len() == length && bytes.iter().all(|byte| is_lowercase_hex_digit(*byte))
}

/// A new clock, process id and counter stamp in fixed-width lowercase hex.
fn new_stamp() -> String {
    stamp_of(
        nanos_since_epoch(SystemClock.now()),
        std::process::id(),
        STAMPS_MADE.fetch_add(1, Ordering::Relaxed),
    )
}

fn stamp_of(nanos: u64, process_id: u32, counter: u64) -> String {
    format!("{nanos:016x}{process_id:08x}{counter:016x}")
}

/// The tag of one boot: the 32 lowercase hex digits of its boot UUID, without the hyphens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct BootTag(String);

impl BootTag {
    /// The hex digits of a boot tag.
    pub(super) const LENGTH: usize = 32;

    /// The tag of `uuid`, or `None` unless it is exactly the 36-character canonical UUID form
    /// (hyphens at 8, 13, 18 and 23) with every digit one that `is_digit` accepts: each system
    /// writes one case (Linux lower case in `/proc/sys/kernel/random/boot_id`, macOS upper case in
    /// `kern.bootsessionuuid`). Each adapter strips the one terminator its source adds first, so
    /// one boot has one tag.
    pub(super) fn from_canonical_uuid(uuid: &[u8], is_digit: impl Fn(u8) -> bool) -> Option<Self> {
        if uuid.len() != UUID_LENGTH {
            return None;
        }
        let mut digits = String::with_capacity(Self::LENGTH);
        for (position, byte) in uuid.iter().enumerate() {
            match (HYPHEN_POSITIONS.contains(&position), *byte) {
                (true, b'-') => {}
                (false, digit) if is_digit(digit) && digit.is_ascii_hexdigit() => {
                    digits.push(char::from(digit.to_ascii_lowercase()));
                }
                _ => return None,
            }
        }
        Some(Self(digits))
    }

    /// The tag, as the first part of a name or of a store tag.
    pub(super) fn as_str(&self) -> &str {
        &self.0
    }

    /// The tag of another boot, for the tests of a name made before a reboot: this tag with
    /// its first digit changed.
    #[cfg(test)]
    pub(super) fn another_boot(&self) -> Self {
        let first = if self.0.starts_with('0') { '1' } else { '0' };
        let mut digits = String::from(first);
        digits.push_str(self.0.get(1..).unwrap_or_default());
        Self(digits)
    }
}

/// The id of a store mark, always [`STORE_TAG_LENGTH`] lowercase hex digits. Two tags of one
/// length compare as their numbers, so the smallest mark is the first in order.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct StoreTag(String);

impl StoreTag {
    /// A new tag, made in the boot `boot`.
    pub(super) fn new_unique(boot: &BootTag) -> Self {
        Self(format!("{}{}", boot.as_str(), new_stamp()))
    }

    /// The tag in the attribute of a mark, or `None` for any other text.
    pub(super) fn from_attribute(text: &str) -> Option<Self> {
        is_lowercase_hex(text.as_bytes(), STORE_TAG_LENGTH).then(|| Self(text.to_owned()))
    }

    /// The tag, as the attribute of a mark.
    pub(super) fn as_str(&self) -> &str {
        &self.0
    }
}

/// The name of a T1 item, always [`NAME_LENGTH`] lowercase hex digits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ItemName(String);

impl ItemName {
    /// A new name prepared in the boot `boot` for the store whose mark is `store`.
    pub(super) fn prepared(boot: &BootTag, store: &StoreTag) -> Self {
        Self(format!(
            "{}{}{}",
            boot.as_str(),
            store.as_str(),
            new_stamp()
        ))
    }

    /// A name of the given parts, for the tests that need a name of another boot.
    #[cfg(test)]
    pub(super) fn from_parts(
        boot: &BootTag,
        store: &StoreTag,
        nanos: u64,
        process_id: u32,
        counter: u64,
    ) -> Self {
        Self(format!(
            "{}{}{}",
            boot.as_str(),
            store.as_str(),
            stamp_of(nanos, process_id, counter)
        ))
    }

    /// The name in the one canonical encoding of a locator, or `None` for any other bytes: the
    /// empty locator, a wrong prefix or length, upper-case hex, a non-hex byte, a trailing NUL.
    pub(super) fn from_locator(bytes: &[u8]) -> Option<Self> {
        let digits = bytes.strip_prefix(LOCATOR_PREFIX)?;
        is_lowercase_hex(digits, NAME_LENGTH)
            .then(|| String::from_utf8(digits.to_vec()).ok())
            .flatten()
            .map(Self)
    }

    /// The locator bytes that name this item.
    pub(super) fn to_locator(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(LOCATOR_PREFIX.len() + NAME_LENGTH);
        bytes.extend_from_slice(LOCATOR_PREFIX);
        bytes.extend_from_slice(self.0.as_bytes());
        bytes
    }

    /// The name, as the `account` attribute of the item.
    pub(super) fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether the name was prepared in the boot `boot`.
    pub(super) fn is_from_boot(&self, boot: &BootTag) -> bool {
        self.0.get(..BootTag::LENGTH) == Some(boot.as_str())
    }

    /// The store tag of the name: the mark of the store it was prepared in.
    pub(super) fn store_tag(&self) -> StoreTag {
        let tag = self
            .0
            .get(BootTag::LENGTH..BootTag::LENGTH + STORE_TAG_LENGTH)
            .unwrap_or_default();
        StoreTag(tag.to_owned())
    }
}

/// The boot of the name `locator` against `this_boot`, for `boot_of_t1_name` of each adapter.
/// Only the one canonical encoding of a T1 locator has a boot field
/// ([`ItemName::from_locator`]); any other bytes, and a missing boot of this process, are
/// [`NameBoot::Unknown`], never [`NameBoot::AnotherBoot`]. Compiled where an adapter reads it;
/// its table is tested with the Linux adapter (`secret_service/boot/name_boot_tests.rs`).
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn name_boot(locator: &[u8], this_boot: Option<&BootTag>) -> NameBoot {
    let (Some(name), Some(this_boot)) = (ItemName::from_locator(locator), this_boot) else {
        return NameBoot::Unknown;
    };
    if name.is_from_boot(this_boot) {
        NameBoot::ThisBoot
    } else {
        NameBoot::AnotherBoot
    }
}

/// The clock reading of a stamp. A clock before 1970 reads zero: the process id and the counter
/// still keep the stamps apart.
fn nanos_since_epoch(now: SystemTime) -> u64 {
    now.duration_since(UNIX_EPOCH).map_or(0, |elapsed| {
        u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX)
    })
}

#[cfg(test)]
mod tests;
