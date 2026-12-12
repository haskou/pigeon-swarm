// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control of the seed ban in `clippy.toml`: `Seed::provision_into`.
//!
//! Each function below reaches the entry through one of the ways a ban could be walked around: a
//! method call, the fully qualified path, the `<T>::` form, a `use ... as` rename, a type alias, a
//! glob import, a function value, a function pointer, a call through a closure and a macro.
//! `clippy_disallowed` runs clippy on this example and counts one error per use, so a ban that
//! names something unreachable, or a spelling clippy resolves differently, shows up as a missing
//! error. The example is never built into a product: it needs the `lint-negative-controls`
//! feature.
//!
//! It lives under `tests/clippy_controls/` and Cargo registers it by path (`Cargo.toml`,
//! `tests/clippy_disallowed.rs`).

use pigeon_crypto::seed::Seed;
use pigeon_crypto::seed::Seed as RenamedSeed;
use pigeon_crypto::session::linking::{error::ProvisioningError, plaintext::ProvisioningPlaintext};

type SeedAlias = Seed;

/// The glob import of the module of the type.
mod glob {
    use pigeon_crypto::seed::*;
    use pigeon_crypto::session::linking::plaintext::ProvisioningPlaintext;

    pub fn writes(seed: &Seed, plaintext: &mut ProvisioningPlaintext) {
        let _ = seed.provision_into(plaintext);
    }
}

/// A macro that expands to the call: the error is reported once, at the expansion.
macro_rules! through_macro {
    ($seed:expr, $plaintext:expr) => {
        $seed.provision_into($plaintext)
    };
}

/// `Seed::provision_into` in the nine other ways (the glob one is in `glob`).
fn provision_into(seed: &Seed, plaintext: &mut ProvisioningPlaintext) {
    let _ = seed.provision_into(plaintext);
    let _ = pigeon_crypto::seed::Seed::provision_into(seed, plaintext);
    let _ = <Seed>::provision_into(seed, plaintext);
    let _ = RenamedSeed::provision_into(seed, plaintext);
    let _ = SeedAlias::provision_into(seed, plaintext);
    let _value = Seed::provision_into;
    let _pointer: fn(&Seed, &mut ProvisioningPlaintext) -> Result<(), ProvisioningError> =
        Seed::provision_into;
    let _ = (|held: &Seed, target: &mut ProvisioningPlaintext| held.provision_into(target))(
        seed, plaintext,
    );
    let _ = through_macro!(seed, plaintext);
}

fn main() {
    let _ = (provision_into, glob::writes);
}
