// SPDX-License-Identifier: AGPL-3.0-only
//! The padded plaintext, the only thing the history writer accepts (ADR 0019
//! section 2.11 rule 1).
//!
//! Padding is a rule of the format: every history object is padded inside its
//! plaintext before it is sealed, so a swarm node sees a padded size and not the
//! exact one. [`PaddedPlaintext`] makes the rule a type. Its buffer is private
//! to this module, it has no `Default`, no `From` or `Into` from bytes, strings
//! or vectors, no `Deserialize`, and no `Debug`, `Display`, `Clone` or
//! `Serialize`; so no code outside this module can build one.
//!
//! **Outside `cfg(test)` the type is uninhabited.** It holds a
//! [`core::convert::Infallible`] field, so no value of it exists in a product
//! build, whatever code is written in this module or in a cargo feature: the
//! compiler refuses to build the missing field. A test build holds `()` there
//! instead, which is what lets `for_test_vector` build one. The padding
//! function of PS-383 replaces the uninhabited field by the real gate in the
//! same change that reviewers read (ADR 0019 section 2.11 rule 1).
//!
//! **There is no production constructor yet, and that is intended.** The padding
//! scheme and its bucket values are an open spec value (ADR 0019 section 2.11,
//! O2; card PS-383 decides it). The padding function that PS-383 adds belongs in
//! this module and is the only code that may call a private constructor.
//! Until then the writer is unreachable from product code, which is what ADR
//! 0019 asks: "a sender that cannot pad must not send". The vector tests build
//! one through a `#[cfg(test)]` constructor that does not exist in any other
//! build and is not behind a cargo feature.

use zeroize::Zeroizing;

/// A plaintext that already carries its padding (ADR 0019 section 2.11).
///
/// Zeroized on drop. The compile-fail tests in `tests/ui/fail/padded_plaintext_*.rs`
/// prove there is no way to build one from outside, and none of `Debug`,
/// `Display`, `Clone` or `Serialize`.
pub struct PaddedPlaintext {
    bytes: Zeroizing<Vec<u8>>,
    /// Uninhabited in a product build: no value of the struct can exist there.
    never: Never,
}

/// Picks the gate field type from `cfg!(test)`. The choice is a const generic
/// argument and not a `#[cfg(not(test))]` item because the public-surface
/// scanner (`tests/it/public_inventory.rs`) understands only `cfg(test)` and
/// `cfg(feature = "test-support")`, and refuses a glob import.
struct Build<const TEST: bool>;

/// What the gate field of a build is.
trait Gate {
    /// The field type.
    type Never;
}

/// A product build: no value exists, so no `PaddedPlaintext` can exist
/// (ADR 0019 section 2.11).
impl Gate for Build<false> {
    type Never = core::convert::Infallible;
}

/// A test build: one value, so the vector tests can build a `PaddedPlaintext`
/// (ADR 0019 section 3).
impl Gate for Build<true> {
    type Never = ();
}

/// The gate field type of this build.
type Never = <Build<{ cfg!(test) }> as Gate>::Never;

/// Positive probe (ADR 0019 section 2.9 test 6): `match padded.never {}`
/// compiles only while the field is uninhabited. It is an item of a block so
/// that `cfg(not(test))` stays out of the scanned item list. If the field
/// becomes inhabited, a product build stops compiling here.
const _: () = {
    #[cfg(not(test))]
    const _: fn(PaddedPlaintext) -> core::convert::Infallible = |padded| match padded.never {};
};

impl PaddedPlaintext {
    /// Wraps already padded bytes. Private on purpose: only the padding function
    /// of this module may call it (ADR 0019 section 2.11 rule 1).
    #[cfg(test)]
    fn new(bytes: Zeroizing<Vec<u8>>) -> Self {
        Self { bytes, never: () }
    }

    /// The length of the padded plaintext in bytes: the length the cap and the
    /// object length count (ADR 0019 section 2.11 rule 3).
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Whether the padded plaintext is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// The bytes, for the writer of this module tree only.
    pub(super) fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Test-only constructor: wraps fixed bytes as "the padded plaintext" of a
    /// vector. The vectors of ADR 0019 section 3 seal fixed byte strings and test
    /// the container only (section 2.11 rule 1). It exists under `cfg(test)`
    /// only: there is no cargo feature that turns it on.
    #[cfg(test)]
    pub(crate) fn for_test_vector(bytes: &[u8]) -> Self {
        Self::new(Zeroizing::new(bytes.to_vec()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The buffer is a `Zeroizing` one (wiped on drop); this binding stops
    /// compiling if the field changes type.
    #[test]
    fn the_buffer_is_a_zeroizing_vector() {
        const _: fn(PaddedPlaintext) -> Zeroizing<Vec<u8>> =
            |PaddedPlaintext { bytes, never: () }| bytes;
    }

    /// A test build holds a one-value gate, which is what lets the vector tests
    /// build a padded plaintext; the product build holds an uninhabited one.
    #[test]
    fn a_test_build_holds_a_one_value_gate() {
        let padded = PaddedPlaintext::for_test_vector(&[1]);
        let () = padded.never;
    }

    #[test]
    fn the_length_is_the_padded_length() {
        let padded = PaddedPlaintext::for_test_vector(&[7; 12]);
        assert_eq!((padded.len(), padded.is_empty()), (12, false));
        assert_eq!(padded.as_bytes(), &[7; 12]);
        assert!(PaddedPlaintext::for_test_vector(&[]).is_empty());
    }
}
