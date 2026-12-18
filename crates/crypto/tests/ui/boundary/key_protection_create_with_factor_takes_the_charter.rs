// SPDX-License-Identifier: AGPL-3.0-only
// `local_protection::factor_modes::create_with_factor` takes the key protection
// charter as its last argument (ADR 0004 section 13.3); a call without it does
// not compile (E0061), so a crate that cannot name
// `pigeon-key-protection-charter` cannot call it (twin:
// `key_protection_charter_twins`).
use pigeon_crypto::clock::Clock;
use pigeon_crypto::local_protection::UnlockEnvironment;
use pigeon_crypto::local_protection::factor_modes::{FactorAccess, create_with_factor};
use pigeon_crypto::password::Password;
use pigeon_crypto::seed::Seed;

fn without_charter(
    password: Option<&Password>,
    access: FactorAccess<'_>,
    seed: &Seed,
    clock: &dyn Clock,
    environment: &UnlockEnvironment<'_>,
) {
    let _ = create_with_factor(password, access, seed, clock, environment);
}

fn main() {
    let _ = without_charter;
}
