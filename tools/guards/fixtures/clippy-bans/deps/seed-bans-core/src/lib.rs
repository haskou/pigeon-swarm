// SPDX-License-Identifier: AGPL-3.0-only
//! The item path of `pigeon_core` that the seed bans of `crates/*/clippy.toml` name (PS-766): an
//! account that holds a seed and lends it, with a fixed body (never run).

/// `pigeon_core::account`.
pub mod account {
    use pigeon_crypto::seed::Seed;

    /// The account of a device; the stub holds only its seed.
    pub struct Account {
        seed: Seed,
    }

    impl Account {
        /// An account over `seed`.
        #[must_use]
        pub const fn new(seed: Seed) -> Self {
            Self { seed }
        }

        /// The seed of the account, borrowed.
        #[must_use]
        pub const fn seed(&self) -> &Seed {
            &self.seed
        }
    }
}
