// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control of the seed bans in `clippy.toml` (card PS-766): `Seed::from_provisioning`,
//! `Seed::parse_typed` and `Account::seed`.
//!
//! Each function below reaches an entry through one of the ways a ban could be walked around: a
//! method call, the fully qualified path, the `<T>::` form, a `use ... as` rename, a type alias, a
//! glob import, a function value, a function pointer, a call through a closure or a macro, and (for
//! `Account::seed`) a constant item. `clippy_disallowed` runs clippy on this example and counts one
//! error per use, so a ban that names something unreachable, or a spelling clippy resolves
//! differently, shows up as a missing error. The example is never built into a product: it needs the
//! `lint-negative-controls` feature.
//!
//! The fourth entry, `DeviceAccount::seed`, is `pub(crate)`, so no example can name it; its control
//! is the `expect` of the provisioning writer in `src/linking/wire/provisioning.rs`, which fails
//! `clippy -D warnings` when the entry stops firing.
//!
//! It lives under `tests/clippy_controls/` and Cargo registers it by path (`Cargo.toml`,
//! `tests/clippy_disallowed.rs`).

use pigeon_core::account::Account;
use pigeon_core::account::Account as RenamedAccount;
use pigeon_crypto::seed::Seed;
use pigeon_crypto::seed::Seed as RenamedSeed;

type SeedAlias = Seed;
type AccountAlias = Account;

/// The glob import of the module of each type.
mod glob {
    use pigeon_core::account::*;
    use pigeon_crypto::seed::*;

    pub fn reads(account: &Account) {
        let _ = Seed::from_provisioning(b"x");
        let _ = Seed::parse_typed("x");
        let _ = account.seed();
    }
}

/// A macro that expands to the call: the error is reported once, at the expansion.
macro_rules! through_macro {
    () => {
        pigeon_crypto::seed::Seed::from_provisioning(b"x")
    };
}

/// `Seed::from_provisioning` in the ten other ways (the glob one is in `glob`).
fn from_provisioning() {
    let _ = Seed::from_provisioning(b"x");
    let _ = pigeon_crypto::seed::Seed::from_provisioning(b"x");
    let _ = <Seed>::from_provisioning(b"x");
    let _ = RenamedSeed::from_provisioning(b"x");
    let _ = SeedAlias::from_provisioning(b"x");
    let _value = Seed::from_provisioning;
    let _pointer: fn(&[u8]) -> Result<Seed, pigeon_crypto::error::SeedError> =
        Seed::from_provisioning;
    let _ = Some(b"x".as_slice()).map(Seed::from_provisioning);
    let _ = (|bytes: &[u8]| Seed::from_provisioning(bytes))(b"x");
    let _ = through_macro!();
}

/// `Seed::parse_typed` in the six other ways (the glob one is in `glob`).
fn parse_typed() {
    let _ = <Seed>::parse_typed("x");
    let _ = Seed::parse_typed("x");
    let _ = RenamedSeed::parse_typed("x");
    let _ = SeedAlias::parse_typed("x");
    let _value = Seed::parse_typed;
    let _ = pigeon_crypto::seed::Seed::parse_typed("x");
}

/// `Account::seed` in the ten other ways (the glob one is in `glob`).
fn account_seed(account: &Account) {
    let _ = account.seed();
    let _ = Account::seed(account);
    let _ = <Account>::seed(account);
    let _ = RenamedAccount::seed(account);
    let _ = AccountAlias::seed(account);
    let _value = Account::seed;
    let _ = pigeon_core::account::Account::seed(account);
    let _ = Some(account).map(Account::seed);
    let _ = (|held: &Account| held.seed().identity().is_ok())(account);
    let _pointer: for<'a> fn(&'a Account) -> &'a Seed = Account::seed;
}

/// `Account::seed` as a constant item.
const AS_A_CONSTANT: for<'a> fn(&'a Account) -> &'a Seed = Account::seed;

fn main() {
    let _ = (
        from_provisioning,
        parse_typed,
        account_seed,
        glob::reads,
        AS_A_CONSTANT,
    );
}
