// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture crate: pigeon-crypto is exempt from the security-random
//! rule (its own review covers it), so none of this is reported.

use rand09::rngs::ThreadRng;

pub fn exempt() -> u64 {
    rand09::random()
}
