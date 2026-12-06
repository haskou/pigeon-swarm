// SPDX-License-Identifier: AGPL-3.0-only
//! The draw of the rotation delay of a draft is the hedged draw over the draft's own root key:
//! below its bound, and not a constant.

use std::num::NonZeroU64;

use pigeon_core::rotation::DelayDraw;
use pigeon_platform::clock::SystemClock;

use super::DraftDelayDraw;
use crate::new_device_draft::{secrets::locked, tests::drafted};

const DRAWS: usize = 8;

#[test]
fn the_draft_draws_the_rotation_delay_below_its_bound_and_not_a_constant() {
    let drafted = drafted();
    let secrets = locked(&drafted.items);
    let draw = DraftDelayDraw {
        root_key: secrets.root_key().expect("the root key of the draft"),
        clock: &SystemClock,
    };
    let bound = NonZeroU64::new(1 << 40).expect("a bound");

    let draws: Vec<u64> = (0..DRAWS)
        .map(|_| draw.below(bound).expect("a draw"))
        .collect();

    assert!(draws.iter().all(|value| *value < bound.get()), "{draws:?}");
    assert!(draws.iter().any(|value| *value > 1), "{draws:?}");
}
