// SPDX-License-Identifier: AGPL-3.0-only
//! The generation of a new libsignal `AccountEntropyPool`, the text of a new
//! seed (ADR 0001 section 2.6).
//!
//! The pool is neither `Zeroize` nor wiped on drop, and `generate` returns it
//! by value, so it may leave un-wiped stack copies of the 64 characters
//! (amendment A1). The mitigation of section 2.6: the generation, the
//! `Display` write into the caller's sink and the drop of the pool are the
//! whole of one `#[inline(never)]` function (no logging, no other secret, no
//! `.await`), so the frame holding the copies is short-lived. The pool never
//! leaves that function.

use core::fmt::{self, Write};

use libsignal_account_keys::AccountEntropyPool;
use rand09::CryptoRng;

/// Generates a pool with `rng` and writes its 64 characters into `sink`.
///
/// # Errors
///
/// The [`fmt::Error`] of `sink`.
#[inline(never)]
pub(crate) fn write_new_pool<R: CryptoRng + ?Sized>(
    rng: &mut R,
    sink: &mut impl Write,
) -> fmt::Result {
    let pool = AccountEntropyPool::generate(rng);
    write!(sink, "{pool}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::random::AbortingRng;

    /// A sink that keeps the text, for the test only.
    struct Collected(Vec<u8>);

    impl Write for Collected {
        fn write_str(&mut self, text: &str) -> fmt::Result {
            self.0.extend_from_slice(text.as_bytes());
            Ok(())
        }
    }

    /// A sink that refuses every write.
    struct Refusing;

    impl Write for Refusing {
        fn write_str(&mut self, _text: &str) -> fmt::Result {
            Err(fmt::Error)
        }
    }

    #[test]
    fn a_new_pool_is_64_characters_of_the_seed_alphabet() {
        let mut sink = Collected(Vec::new());
        write_new_pool(&mut AbortingRng, &mut sink).expect("written");
        assert_eq!(sink.0.len(), 64);
        assert!(
            sink.0
                .iter()
                .all(|byte| byte.is_ascii_digit() || byte.is_ascii_lowercase())
        );
    }

    #[test]
    fn two_new_pools_differ() {
        let (mut first, mut second) = (Collected(Vec::new()), Collected(Vec::new()));
        write_new_pool(&mut AbortingRng, &mut first).expect("written");
        write_new_pool(&mut AbortingRng, &mut second).expect("written");
        assert_ne!(first.0, second.0);
    }

    #[test]
    fn a_refused_write_is_an_error() {
        assert_eq!(
            write_new_pool(&mut AbortingRng, &mut Refusing),
            Err(fmt::Error)
        );
    }
}
