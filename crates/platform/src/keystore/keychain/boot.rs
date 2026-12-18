// SPDX-License-Identifier: AGPL-3.0-only
//! The boot tag of a T1 name on macOS (spec section 3.15.7).
//!
//! A keychain create already sent can still run after the adapter gave up, in this boot only.
//! The kernel names each boot in `kern.bootsessionuuid`: the canonical UUID in upper case and one
//! NUL, 37 bytes. Only that exact form is read: exactly one trailing NUL is stripped, then the 36
//! characters must be the canonical upper-case UUID ([`BootTag::from_canonical_uuid`]), so one
//! boot has one tag. Anything else is refused, and the caller answers `Temporary(AdapterFault)`
//! before any keychain call.

use crate::keystore::t1_name::BootTag;

/// The tag of the `kern.bootsessionuuid` answer `bytes`, or `None` unless they are the
/// canonical upper-case UUID followed by exactly one NUL.
pub(super) fn tag_of_boot_session(bytes: &[u8]) -> Option<BootTag> {
    BootTag::from_canonical_uuid(bytes.strip_suffix(b"\0")?, is_upper_case_hex_digit)
}

/// True when `byte` is an upper-case hex digit, the case of `kern.bootsessionuuid`.
const fn is_upper_case_hex_digit(byte: u8) -> bool {
    matches!(byte, b'0'..=b'9' | b'A'..=b'F')
}

#[cfg(test)]
mod tests {
    use super::*;

    const CANONICAL: &[u8] = b"0123ABCD-4567-89EF-0123-456789ABCDEF\0";

    #[test]
    fn the_boot_session_uuid_has_one_canonical_form() {
        assert_eq!(CANONICAL.len(), 37);
        let tag = tag_of_boot_session(CANONICAL).expect("the canonical form");
        assert_eq!(tag.as_str(), "0123abcd456789ef0123456789abcdef");
        assert_eq!(tag.as_str().len(), BootTag::LENGTH);

        let uuid = &CANONICAL[..36];
        let lower = b"0123abcd-4567-89ef-0123-456789abcdef\0";
        let mut hyphen_moved = CANONICAL.to_vec();
        hyphen_moved.swap(18, 19);
        let mut one_lower = CANONICAL.to_vec();
        one_lower[0] = b'a';
        let mut non_hex = CANONICAL.to_vec();
        non_hex[1] = b'G';
        let refused: [&[u8]; 12] = [
            b"",
            b"\0",
            uuid,
            lower,
            &[uuid, b"\0\0"].concat(),
            &[uuid, b"\n"].concat(),
            &[uuid, b"\n\0"].concat(),
            &CANONICAL[1..],
            &[b"0", CANONICAL].concat(),
            &hyphen_moved,
            &one_lower,
            &non_hex,
        ];
        for bytes in refused {
            assert_eq!(tag_of_boot_session(bytes), None, "{bytes:?}");
        }
        assert_eq!(
            tag_of_boot_session(b"0123ABCD456789EF0123456789ABCDEF\0"),
            None
        );
    }
}
