// SPDX-License-Identifier: AGPL-3.0-only
//! A signing domain that carries the kind of the key that signs it (ADR 0001
//! section 2.3.1): the signers and verifiers of `pigeon-crypto` take a
//! [`SigningDomain`] of their own key kind, so a raw byte string or the domain
//! of another key does not compile.
//!
//! Only this crate makes a domain, as a constant next to the builder of the
//! fields it separates; the registry in `signing_domains` (tests only) lists
//! them all. The kind is never written into a message: the signed bytes are
//! `domain || fields`.

use core::marker::PhantomData;

/// Longest domain in bytes: the domain of an identity-key record is also the
/// FIPS 204 context string, which holds at most 255 bytes.
const MAX_SIGNING_DOMAIN_BYTES: usize = 255;

/// Key kind: a device authentication key, or the temporary device key of a
/// linking invitation (ADR 0025 section 2.1).
pub enum DeviceAuth {}

/// Key kind: the identity keys of an account, `XEdDSA` and ML-DSA-87, or the
/// temporary identity key of a linking invitation (ADR 0025 section 2.1).
pub enum Identity {}

/// Key kind: a mailbox key `MK` (ADR 0021 section 2.1).
pub enum MailboxKey {}

/// Key kind: a mailbox write key `WK`, made here or received in a write grant
/// (ADR 0021 sections 2.1 and 2.5).
pub enum MailboxWriteKey {}

/// The domain prefix of the messages that a key of the kind `K` signs for one
/// purpose.
///
/// There is no conversion from bytes and none between kinds; the constructor is
/// private to `pigeon-proto`.
pub struct SigningDomain<K> {
    bytes: &'static [u8],
    key: PhantomData<fn() -> K>,
}

// By hand: a derive would ask the key kind, which has no values, for the same trait.
impl<K> Clone for SigningDomain<K> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<K> Copy for SigningDomain<K> {}

impl<K> SigningDomain<K> {
    /// The domain `bytes` of the key kind `K`.
    ///
    /// # Panics
    ///
    /// Unless `bytes` is 1 to 255 bytes of graphic ASCII (`!` to `~`: no space,
    /// no control byte). Every domain is a constant, so a bad one does not
    /// compile.
    pub(crate) const fn new(bytes: &'static [u8]) -> Self {
        assert!(
            is_well_formed(bytes),
            "a signing domain is 1 to 255 bytes of graphic ASCII"
        );
        Self {
            bytes,
            key: PhantomData,
        }
    }

    /// The bytes that start every message signed under this domain.
    #[must_use]
    pub const fn as_bytes(self) -> &'static [u8] {
        self.bytes
    }
}

/// Whether `bytes` can be a signing domain and a FIPS 204 context string.
const fn is_well_formed(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > MAX_SIGNING_DOMAIN_BYTES {
        return false;
    }
    let mut rest = bytes;
    while let [first, tail @ ..] = rest {
        if !first.is_ascii_graphic() {
            return false;
        }
        rest = tail;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_domain_keeps_its_bytes() {
        let domain = SigningDomain::<DeviceAuth>::new(b"!domain~");
        assert_eq!(domain.as_bytes(), b"!domain~");
    }

    #[test]
    fn a_domain_is_1_to_255_bytes() {
        assert!(!is_well_formed(b""));
        assert!(is_well_formed(b"a"));
        assert!(is_well_formed(&[b'a'; 255]));
        assert!(!is_well_formed(&[b'a'; 256]));
    }

    #[test]
    fn a_domain_is_graphic_ascii_at_every_place() {
        assert!(is_well_formed(b"!~"));
        for bad in [0x00, b' ', 0x7f, 0x80, 0xff] {
            for bytes in [[bad, b'a', b'a'], [b'a', bad, b'a'], [b'a', b'a', bad]] {
                assert!(!is_well_formed(&bytes), "{bytes:?}");
            }
        }
    }

    #[test]
    #[should_panic(expected = "a signing domain is 1 to 255 bytes of graphic ASCII")]
    fn a_malformed_domain_is_refused() {
        let _ = SigningDomain::<Identity>::new(b"pigeon domain");
    }
}
