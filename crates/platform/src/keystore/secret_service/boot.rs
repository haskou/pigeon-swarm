// SPDX-License-Identifier: AGPL-3.0-only
//! The boot tag of a T1 name (ADR 0008 section 2.10).
//!
//! A `CreateItem` that the store has not run yet waits in a socket queue, and every
//! queue dies with the boot: a name prepared in another boot can no longer land.
//! The kernel names each boot in `/proc/sys/kernel/random/boot_id`, a lowercase UUID
//! followed by one line feed. Only that exact form is read: exactly one trailing
//! line feed is stripped, then the 36 characters must be the canonical lowercase
//! UUID ([`BootTag::from_canonical_uuid`]), so one boot has one tag. Anything else
//! is refused, and the caller answers `Temporary(AdapterFault)` before any bus call.

use std::fs::File;
use std::io::Read as _;

use super::classify::ADAPTER_FAULT;
pub(super) use crate::keystore::t1_name::BootTag;
use crate::keystore::t1_name::{is_lowercase_hex_digit, name_boot};
use crate::keystore::{FactorSourceError, KeyLocator, NameBoot};

/// Where the kernel names the current boot.
const BOOT_ID_PATH: &str = "/proc/sys/kernel/random/boot_id";

/// The bytes read from [`BOOT_ID_PATH`] at most: more than the 37 of the canonical
/// form, so a longer file is seen as longer and refused, never cut to fit.
const BOOT_ID_READ_LIMIT: u64 = 64;

impl BootTag {
    /// The tag of the boot this process runs in.
    ///
    /// # Errors
    ///
    /// `Temporary(AdapterFault)` when the boot id cannot be read or is not in its
    /// canonical form.
    pub(super) fn of_this_boot() -> Result<Self, FactorSourceError> {
        let file = File::open(BOOT_ID_PATH).map_err(|_| ADAPTER_FAULT)?;
        let mut contents = Vec::new();
        file.take(BOOT_ID_READ_LIMIT)
            .read_to_end(&mut contents)
            .map_err(|_| ADAPTER_FAULT)?;
        Self::from_boot_id(&contents).ok_or(ADAPTER_FAULT)
    }

    /// The tag of the boot id file contents `contents`, or `None` unless they are
    /// the canonical lowercase UUID followed by exactly one line feed.
    pub(super) fn from_boot_id(contents: &[u8]) -> Option<Self> {
        Self::from_canonical_uuid(contents.strip_suffix(b"\n")?, is_lowercase_hex_digit)
    }
}

/// See [`crate::keystore::boot_of_t1_name`]: the boot of `locator`, judged against
/// the boot this process runs in. A boot id that cannot be read is no boot.
pub(in crate::keystore) fn boot_of_t1_name(locator: &KeyLocator) -> NameBoot {
    name_boot(locator.bytes(), BootTag::of_this_boot().ok().as_ref())
}

#[cfg(test)]
mod name_boot_tests;

#[cfg(test)]
mod tests {
    use super::*;

    const CANONICAL: &[u8] = b"0123abcd-4567-89ef-0123-456789abcdef\n";

    #[test]
    fn boot_id_parse_accepts_only_the_canonical_form() {
        let tag = BootTag::from_boot_id(CANONICAL).expect("the canonical form");
        assert_eq!(tag.as_str(), "0123abcd456789ef0123456789abcdef");
        assert_eq!(tag.as_str().len(), BootTag::LENGTH);

        let uuid = &CANONICAL[..36];
        let mut upper = CANONICAL.to_vec();
        upper[0] = b'A';
        let mut hyphen_moved = CANONICAL.to_vec();
        hyphen_moved.swap(8, 9);
        let mut no_hyphen = CANONICAL.to_vec();
        no_hyphen[8] = b'0';
        let mut non_hex = CANONICAL.to_vec();
        non_hex[1] = b'g';
        let refused: [&[u8]; 10] = [
            b"",
            b"\n",
            uuid,
            &[uuid, b"\n\n"].concat(),
            &[uuid, b"\r\n"].concat(),
            &[b" ", CANONICAL].concat(),
            &upper,
            &hyphen_moved,
            &no_hyphen,
            &non_hex,
        ];
        for contents in refused {
            assert_eq!(BootTag::from_boot_id(contents), None, "{contents:?}");
        }
        assert_eq!(
            BootTag::from_boot_id(b"0123abcd456789ef0123456789abcdef\n"),
            None
        );
    }

    #[test]
    fn another_boot_has_another_tag_of_the_same_form() {
        let tag = BootTag::from_boot_id(CANONICAL).expect("the canonical form");
        let other = tag.another_boot();
        assert_ne!(other, tag);
        assert_eq!(other.as_str().len(), BootTag::LENGTH);
        assert_eq!(other.another_boot(), tag);
    }

    #[test]
    fn the_boot_of_this_process_has_a_canonical_tag() {
        let tag = BootTag::of_this_boot().expect("a Linux kernel names its boot");
        assert_eq!(tag.as_str().len(), BootTag::LENGTH);
        assert_eq!(BootTag::of_this_boot(), Ok(tag));
    }
}
