// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture: a file that is not a draw site.

use rand09::TryRngCore as _;
use rand09::rngs::OsRng;

pub fn fill(bytes: &mut [u8]) -> bool {
    OsRng.try_fill_bytes(bytes).is_ok()
}

pub fn seeded_from_the_os() {
    let _ = StdRng::from_os_rng();
    let _ = SmallRng::try_from_os_rng();
    let _ = ChaCha20Rng::from_entropy();
}

// One value position per `OsRng` and `SysRng` path of the generator census (clippy `disallowed_types` does not see the
// value of a unit struct).
pub fn value_positions() {
    let _ = argon2::password_hash::rand_core::OsRng;
    let _ = rand09::rngs::OsRng;
    let _ = rand09::rand_core::OsRng;
    let _ = hkdf::hmac::digest::common::getrandom::SysRng;
    let _ = hmac::digest::common::getrandom::SysRng;
    let _ = ml_dsa::common::getrandom::SysRng;
    let _ = ml_dsa::signature::digest::common::getrandom::SysRng;
    let _ = p256::elliptic_curve::common::getrandom::SysRng;
    let _ = sha2::digest::common::getrandom::SysRng;
    let _ = shake::digest::common::getrandom::SysRng;
}
