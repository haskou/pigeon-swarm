// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture crate: pigeon-crypto is exempt from the security-random
//! rule (its own review covers it), so none of this is reported.

pub fn exempt() -> SmallRng {
    SmallRng::seed_from_u64(1)
}
