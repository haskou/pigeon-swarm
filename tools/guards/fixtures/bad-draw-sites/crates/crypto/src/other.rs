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
