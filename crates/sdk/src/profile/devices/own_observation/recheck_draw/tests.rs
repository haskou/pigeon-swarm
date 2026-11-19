// SPDX-License-Identifier: AGPL-3.0-only
//! The production draw of the re-check (ADR 0027 O1; ADR 0013 rows 33 and 34)
//! on the hedge key of a real profile. The uniformity of the draw itself is
//! proved in `pigeon-crypto` (`random::uniform`); here the adapter is shown to
//! keep the bound, to serve both uses and to fail toward the longest interval.

use std::{collections::BTreeSet, num::NonZeroU64, sync::Arc};

use pigeon_crypto::error::CryptoError;
use pigeon_platform::clock::SystemClock;

use super::{RecheckDraw, last_of_range_on_failure};
use crate::{own_recheck::UniformDraw, profile::devices::own_observation::tests::Scene};

/// The 1 801 whole seconds of the default interval, 15 to 45 minutes inclusive.
const DEFAULT_SPAN: u64 = 1_801;

fn interval_draw(scene: &Scene) -> RecheckDraw<'_> {
    RecheckDraw::interval(&scene.profile, Arc::new(SystemClock))
}

fn node_draw(scene: &Scene) -> RecheckDraw<'_> {
    RecheckDraw::node(&scene.profile, Arc::new(SystemClock))
}

#[test]
fn an_interval_draw_stays_below_its_bound() {
    let scene = Scene::new();
    let draw = interval_draw(&scene);

    for _ in 0..300 {
        assert!(draw.below(DEFAULT_SPAN) < DEFAULT_SPAN);
    }
}

#[test]
fn an_interval_draw_is_not_a_constant() {
    let scene = Scene::new();
    let draw = interval_draw(&scene);

    let distinct: BTreeSet<u64> = (0..300).map(|_| draw.below(DEFAULT_SPAN)).collect();

    // 300 uniform draws from 1 801 values repeat rarely; fewer than 100
    // distinct values would mean a stuck source.
    assert!(distinct.len() > 100, "{} distinct values", distinct.len());
}

#[test]
fn a_node_draw_reaches_every_node_of_a_small_network() {
    let scene = Scene::new();
    let draw = node_draw(&scene);

    let picked: BTreeSet<u64> = (0..200).map(|_| draw.below(3)).collect();

    assert_eq!(picked, BTreeSet::from([0, 1, 2]));
}

#[test]
fn a_bound_of_one_draws_zero_and_a_bound_of_zero_is_answered_with_zero() {
    let scene = Scene::new();
    let draw = node_draw(&scene);

    assert_eq!(draw.below(1), 0);
    assert_eq!(draw.below(0), 0);
}

#[test]
fn a_draw_that_succeeded_is_returned_as_it_is() {
    let bound = NonZeroU64::new(DEFAULT_SPAN).unwrap();

    assert_eq!(last_of_range_on_failure(Ok(1_234), bound), 1_234);
}

#[test]
fn a_draw_that_failed_gives_the_last_value_of_the_range() {
    let bound = NonZeroU64::new(DEFAULT_SPAN).unwrap();

    assert_eq!(
        last_of_range_on_failure(Err(CryptoError::Internal), bound),
        DEFAULT_SPAN - 1
    );
    assert_eq!(
        last_of_range_on_failure(Err(CryptoError::Internal), NonZeroU64::MIN),
        0
    );
}
