// SPDX-License-Identifier: AGPL-3.0-only
//! The T1 locator, the item name and the store tag (ADR 0008 section 2.10; holders
//! SL-HOLD-PS839-r2 H6 and H7, SL-HOLD-PS966 H4 and H6).
//!
//! The locator bytes are the fixed ASCII prefix [`LOCATOR_PREFIX`] followed by the
//! name, [`NAME_LENGTH`] lowercase hex digits: one value has exactly one encoding,
//! checked before any bus call. The name is the `account` attribute of the item,
//! next to the constant `service` attribute; it holds no profile data. Its layout:
//!
//! ```text
//! boot tag (32) ‖ store tag (72) ‖ clock (16) ‖ process id (8) ‖ counter (16)
//! ```
//!
//! - the boot tag is the boot the name was prepared in (module `boot`): a
//!   `CreateItem` can land only in the boot it was sent in (holder F3), so a name of
//!   another boot that the store proves absent can no longer appear;
//! - the store tag is the id of a store mark (module `store_mark`): the boot tag of
//!   the boot that made the mark, then its own clock, process id and counter;
//! - the clock, the process id and a process counter, in fixed-width lowercase hex,
//!   keep two names of one boot apart.
//!
//! Names are unique by construction and need no randomness (no new ADR 0013 row);
//! they are not secret. The service-wide search before every create holds the
//! uniqueness against anything already in the store.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use super::boot::BootTag;
use crate::clock::{Clock as _, SystemClock};

/// What every T1 locator starts with (ADR 0008 section 2.10).
const LOCATOR_PREFIX: &[u8] = b"pigeon-swarm-t1:";

/// The hex digits of a stamp: 16 of clock, 8 of process id, 16 of counter.
const STAMP_LENGTH: usize = 40;

/// The hex digits of a store tag: a boot tag and a stamp.
const STORE_TAG_LENGTH: usize = BootTag::LENGTH + STAMP_LENGTH;

/// The hex digits of a name: a boot tag, a store tag and a stamp.
const NAME_LENGTH: usize = BootTag::LENGTH + STORE_TAG_LENGTH + STAMP_LENGTH;

/// The counter that keeps two stamps of one process apart when the clock stands still.
static STAMPS_MADE: AtomicU64 = AtomicU64::new(0);

/// True when `bytes` are exactly `length` lowercase hex digits.
fn is_lowercase_hex(bytes: &[u8], length: usize) -> bool {
    bytes.len() == length
        && bytes
            .iter()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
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

/// The id of a store mark, always [`STORE_TAG_LENGTH`] lowercase hex digits. Two tags
/// of one length compare as their numbers, so the smallest mark is the first in order.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct StoreTag(String);

impl StoreTag {
    /// A new tag, made in the boot `boot`.
    pub(super) fn new_unique(boot: &BootTag) -> Self {
        Self(format!("{}{}", boot.as_str(), new_stamp()))
    }

    /// The tag in the `store` attribute of a mark, or `None` for any other text.
    pub(super) fn from_attribute(text: &str) -> Option<Self> {
        is_lowercase_hex(text.as_bytes(), STORE_TAG_LENGTH).then(|| Self(text.to_owned()))
    }

    /// The tag, as the `store` attribute of a mark.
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

    /// The name in the one canonical encoding of a locator, or `None` for any
    /// other bytes: the empty locator, a wrong prefix or length, upper-case hex,
    /// a non-hex byte, a trailing NUL.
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

/// The clock reading of a stamp. A clock before 1970 reads zero: the process id
/// and the counter still keep the stamps apart.
fn nanos_since_epoch(now: SystemTime) -> u64 {
    now.duration_since(UNIX_EPOCH).map_or(0, |elapsed| {
        u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX)
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::time::Duration;

    use super::*;

    const BOOT_ID: &[u8] = b"0123abcd-4567-89ef-0123-456789abcdef\n";
    const OTHER_BOOT_ID: &[u8] = b"fedcba98-7654-3210-fedc-ba9876543210\n";

    fn boot() -> BootTag {
        BootTag::from_boot_id(BOOT_ID).expect("a canonical boot id")
    }

    fn store() -> StoreTag {
        StoreTag::from_attribute(&format!("{}{}", boot().as_str(), stamp_of(4, 5, 6)))
            .expect("a canonical tag")
    }

    fn canonical() -> Vec<u8> {
        ItemName::from_parts(&boot(), &store(), 1, 2, 3).to_locator()
    }

    #[test]
    fn the_name_has_one_encoding_of_the_new_length() {
        let locator = canonical();
        assert_eq!(NAME_LENGTH, 144);
        assert_eq!(locator.len(), LOCATOR_PREFIX.len() + 144);
        assert_eq!(
            locator,
            [
                b"pigeon-swarm-t1:".as_slice(),
                b"0123abcd456789ef0123456789abcdef",
                b"0123abcd456789ef0123456789abcdef",
                b"0000000000000004",
                b"00000005",
                b"0000000000000006",
                b"0000000000000001",
                b"00000002",
                b"0000000000000003",
            ]
            .concat()
        );
        assert_eq!(
            ItemName::from_locator(&locator).map(|name| name.to_locator()),
            Some(locator.clone())
        );

        let truncated = &locator[..locator.len() - 1];
        let longer = [locator.as_slice(), b"0"].concat();
        let mut upper_hex = locator.clone();
        let last = upper_hex.len() - 1;
        upper_hex[last] = b'A';
        let mut non_hex = locator.clone();
        non_hex[last] = b'g';
        let trailing_nul = [locator.as_slice(), b"\0"].concat();
        let mut non_utf8 = locator.clone();
        non_utf8[last] = 0xff;
        let old_layout = [b"pigeon-swarm-t1:".as_slice(), &[b'0'; 40]].concat();
        let refused: [&[u8]; 9] = [
            b"",
            truncated,
            &longer,
            &upper_hex,
            &non_hex,
            &trailing_nul,
            &non_utf8,
            &old_layout,
            &[b'a'; 4096],
        ];
        for bytes in refused {
            assert_eq!(ItemName::from_locator(bytes), None, "{bytes:?}");
        }
    }

    #[test]
    fn a_name_knows_its_boot_and_its_store() {
        let name = ItemName::from_locator(&canonical()).expect("canonical");
        let other = BootTag::from_boot_id(OTHER_BOOT_ID).expect("a canonical boot id");
        assert!(name.is_from_boot(&boot()));
        assert!(!name.is_from_boot(&other));
        assert_eq!(name.store_tag(), store());
        let prepared = ItemName::prepared(&other, &store());
        assert!(prepared.is_from_boot(&other));
        assert_eq!(prepared.store_tag(), store());
    }

    #[test]
    fn a_store_tag_has_one_encoding() {
        let tag = store();
        assert_eq!(tag.as_str().len(), 72);
        assert_eq!(StoreTag::from_attribute(tag.as_str()), Some(tag.clone()));
        let text = tag.as_str();
        let upper = text.to_uppercase();
        let short = &text[1..];
        let long = format!("{text}0");
        for refused in [upper.as_str(), short, long.as_str(), "", "pigeon"] {
            assert_eq!(StoreTag::from_attribute(refused), None, "{refused}");
        }
    }

    #[test]
    fn store_tags_order_as_their_numbers() {
        let small = StoreTag::from_attribute(&"0".repeat(72)).expect("canonical");
        let large = StoreTag::from_attribute(&format!("{}1", "0".repeat(71))).expect("canonical");
        assert!(small < large);
        assert_eq!([large, small.clone()].into_iter().min(), Some(small));
    }

    #[test]
    fn item_names_differ_within_a_process_and_parse_as_locators() {
        let names: BTreeSet<String> = (0..1000)
            .map(|_| {
                let name = ItemName::prepared(&boot(), &store());
                let parsed = ItemName::from_locator(&name.to_locator());
                assert_eq!(parsed.as_ref(), Some(&name));
                name.as_str().to_owned()
            })
            .collect();
        assert_eq!(names.len(), 1000);
    }

    #[test]
    fn a_clock_before_the_epoch_still_makes_a_name() {
        let before = UNIX_EPOCH - Duration::from_secs(1);
        assert_eq!(nanos_since_epoch(before), 0);
    }
}
