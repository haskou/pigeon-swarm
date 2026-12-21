// SPDX-License-Identifier: AGPL-3.0-only
//! The primitive layer of the key derivations of `pigeon-crypto`: the seed
//! derive (ADR 0001 section 2.3), the password key (ADR 0002 sections 2.1 to
//! 2.4), the wrap keys of the unlock modes (ADR 0002 section 2.6, ADR 0008
//! section 2.9), the keystore factor (ADR 0008 sections 2.7 and 2.8), the
//! object key of a history object (ADR 0019 section 2.3), the record keys of
//! the client store (ADR 0002 section 2.12) and the node key blocks with the
//! seal of a node key file (ADR 0031 sections 5.1, 5.2 and 6.2), and the
//! operating-system draw with the hedged derivation of every random value (ADR
//! 0013 sections 3.2 and 3.6). Each is one function per purpose.
//!
//! No function takes a label, a salt rule, a free cost or a length, and no
//! public item names a hash, MAC, KDF, password-hash or generator type (the
//! two trait impls of `random::AbortingRng` are the listed exception), so a
//! second caller can only recompute the same value. `pigeon-crypto` is the only
//! dependent, and `pigeon-keys` in its tests (ADR 0004 section 3;
//! `tools/guards/metadata_check.py` and `deny.toml`); its tests hold this
//! surface to `public_items.txt` (`tests/it/primitives_surface.rs`).
#![deny(unreachable_pub)]

#[cfg(any(test, feature = "test-support"))]
mod argon2_group;
pub mod factor;
mod lengths;
pub mod local_protection;
pub mod node_keys;
pub mod password;
pub mod random;
pub mod seed;
pub mod unlock;

#[cfg(test)]
mod test_support {
    //! Helpers shared by the unit tests.

    use std::fs::{File, OpenOptions};

    /// Serializes across processes the tests that allocate an Argon2 matrix of
    /// 256 MiB or more: nextest runs each test in its own process, and several
    /// such matrices at once are killed by the OOM killer without a message
    /// (ADR 0002 section 1). The lock is an exclusive lock on a file in the
    /// system temporary directory, the same file as the tests of
    /// `pigeon-crypto`, released when the returned file is dropped.
    pub(crate) fn exclusive_memory_lock() -> File {
        let path = std::env::temp_dir().join("pigeon-crypto-argon2-heavy.lock");
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .expect("the lock file can be opened");
        file.lock().expect("the lock can be taken");
        file
    }

    pub(crate) use pigeon_crypto_base::test_support::assert_zeroize_on_drop;

    /// The bytes of a hex text of exactly `N` bytes.
    pub(crate) fn unhex<const N: usize>(text: &str) -> [u8; N] {
        let bytes: Vec<u8> = (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
            .collect();
        bytes.try_into().expect("length")
    }
}
