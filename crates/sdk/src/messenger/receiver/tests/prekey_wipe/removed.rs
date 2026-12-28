// SPDX-License-Identifier: AGPL-3.0-only
//! A device that was removed from its account sends nothing, so no answer ever stamps its keys: the
//! first look of the late rule after the removal does (ADR 0014 section 2.6.1), and the rule then
//! ends them. Bob's pair is rotated by the step itself and no node confirmed it, and one of his
//! one-time prekeys waits for its publication.

use std::sync::Arc;

use super::{
    Bob, DAY, Duration, GRACE, IntroDirectory, Key, LATE, MILLISECOND, SECOND, STAMP, current_pair,
    environment, late_note, nothing_from, plant_retired_keys, plant_seen_row, public, seen_rows,
    short_of,
};
use crate::{
    error::{SdkError, TransportError},
    identifiers::NetworkId as SdkNetworkId,
    messenger::Messenger,
    node_roles::NodeRoles,
    profile::prekeys::planted::{
        plant_damaged_observed_set, plant_damaged_retired_list, retired_key_stamps,
    },
    test_profile_net::address,
};

use super::intro_directory::{Answer, Net};

/// When Bob's pair rotates.
const ROTATED: Duration = GRACE;
/// When the list that removes Bob's device arrives.
const REMOVED: Duration = Duration::from_hours(35 * 24);

/// Bob with an unstamped pair, that has a seen base key, and a one-time prekey at stamp 0.
struct Scene {
    bob: Bob,
    directory: IntroDirectory,
    waiting: u32,
}

impl Scene {
    async fn new() -> Self {
        let bob = Bob::new().await;
        let directory = IntroDirectory::default();
        directory.answer_bundles(Answer::Fails(TransportError::TimedOut));
        let first = current_pair(&bob.peer.profile);
        bob.pair.set(Some(first));
        bob.at(ROTATED);
        nothing_from(&mut bob.receiver_at(&directory)).await;
        plant_seen_row(&bob.peer.profile, first, 1);
        let waiting = bob.peer.one_time_ids[0];
        plant_retired_keys(&bob.peer.profile, &[waiting], 0);
        directory.take_asked();
        Self {
            bob,
            directory,
            waiting,
        }
    }

    fn reopened(self) -> Self {
        Self {
            bob: self.bob.reopened(),
            ..self
        }
    }

    fn messenger(&self) -> Messenger<'_, Net> {
        let net = Net {
            node: self.bob.node.clone(),
            directory: self.directory.clone(),
        };
        let clock = Arc::new(self.bob.clock.clone());
        Messenger::new(net, &self.bob.peer.profile, clock).unwrap()
    }

    /// Asserts that neither key has a stamp.
    fn assert_no_stamp(&self, why: &str) {
        assert!(self.bob.holds(Key::Pair), "{why}: the pair");
        assert!(!self.bob.pair_has_stamp(), "{why}: the pair");
        let stamps = retired_key_stamps(&self.bob.peer.profile);
        assert_eq!(stamps, [(self.waiting, 0)], "{why}: the one-time key");
    }

    /// Asserts that both keys were stamped at `after` the whole second [`STAMP`].
    fn assert_stamped_at(&self, after: Duration, why: &str) {
        assert!(self.bob.holds(Key::Pair), "{why}: the pair");
        self.bob.assert_pair_stamped_at(after, why);
        self.assert_one_time_key_stamped_at(after, why);
    }

    fn assert_one_time_key_stamped_at(&self, after: Duration, why: &str) {
        let stamps = retired_key_stamps(&self.bob.peer.profile);
        let stamp = STAMP + after.as_secs();
        assert_eq!(stamps, [(self.waiting, stamp)], "{why}: the one-time key");
    }

    /// Asserts that the pair, its seen base key and the one-time key are gone.
    fn assert_gone(&self, why: &str) {
        let profile = &self.bob.peer.profile;
        assert!(!self.bob.holds(Key::Pair), "{why}: the pair");
        assert_eq!(seen_rows(profile), [""; 0], "{why}: its seen base key");
        let held = profile.held_one_time_prekey_ids().unwrap();
        assert!(!held.contains(&self.waiting), "{why}: the one-time key");
    }
}

/// How a removed device looks for its late keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Row {
    /// The start of the messenger, and nothing after it.
    Start,
    /// The opening of an inbox.
    Inbox,
    /// The rounds of a receiver.
    Round,
}

impl Row {
    /// One attempt of a new open, which is refused where a node would be asked.
    async fn attempt(self, scene: &Scene) {
        let refused = match self {
            Self::Start => {
                drop(scene.messenger());
                return;
            }
            Self::Inbox => {
                let roles = NodeRoles::choose(&[address(3)]).unwrap();
                let network = SdkNetworkId::from_proto(public());
                let messenger = scene.messenger();
                messenger.publish_inbox(&network, &roles).await.err()
            }
            Self::Round => {
                let mut receiver = scene.bob.receiver_at(&scene.directory);
                receiver.poll().await.err()
            }
        };
        assert!(
            matches!(refused, Some(SdkError::OwnDeviceRemoved)),
            "{self:?}: {refused:?}"
        );
    }

    /// The removal and the first look after it, whose time it returns.
    async fn first_look(self, scene: &Scene) -> Duration {
        let bob = &scene.bob;
        if self != Self::Round {
            bob.at(REMOVED);
            bob.peer.remove_this_device();
            scene.assert_no_stamp("before the first look");
            self.attempt(scene).await;
            return REMOVED;
        }
        // The receiver was running, and looked less than a day before.
        let mut receiver = bob.receiver_with_no_directory();
        bob.at(REMOVED);
        nothing_from(&mut receiver).await;
        bob.peer.remove_this_device();
        for (after, stamped) in [(short_of(DAY, SECOND), false), (DAY, true)] {
            bob.at(REMOVED + after);
            let refused = receiver.poll().await.err();
            assert!(matches!(refused, Some(SdkError::OwnDeviceRemoved)));
            assert_eq!(bob.pair_has_stamp(), stamped, "{after:?}");
        }
        REMOVED + DAY
    }
}

/// The first look after the removal stamps the keys, and the late rule ends them from there.
async fn the_keys_of_a_removed_device_end(row: Row) {
    let scene = Scene::new().await.reopened();
    let stamp = row.first_look(&scene).await;
    scene.assert_stamped_at(stamp, &format!("{row:?}"));

    let scene = scene.reopened();
    scene.bob.at(stamp + short_of(LATE, MILLISECOND));
    row.attempt(&scene).await;
    assert_eq!(late_note(&scene.bob.peer.profile), None, "{row:?}");

    let scene = scene.reopened();
    scene.bob.at(stamp + LATE);
    row.attempt(&scene).await;
    assert!(late_note(&scene.bob.peer.profile).is_some(), "{row:?}");
    scene.assert_stamped_at(stamp, "a later look moves no stamp");

    let scene = scene.reopened();
    scene.bob.at(stamp + LATE + DAY);
    row.attempt(&scene).await;
    scene.assert_gone(&format!("{row:?}"));
    assert_eq!(late_note(&scene.bob.peer.profile), None, "{row:?}");
    assert_eq!(scene.directory.asked(), [], "{row:?}: no request");
    assert_eq!(scene.directory.dials(), [], "{row:?}: no dial");
}

#[tokio::test]
async fn the_start_of_a_messenger_ends_the_keys_of_a_removed_device() {
    the_keys_of_a_removed_device_end(Row::Start).await;
}

#[tokio::test]
async fn the_opening_of_an_inbox_ends_the_keys_of_a_removed_device() {
    the_keys_of_a_removed_device_end(Row::Inbox).await;
}

#[tokio::test]
async fn the_rounds_of_a_running_receiver_end_the_keys_of_a_removed_device() {
    the_keys_of_a_removed_device_end(Row::Round).await;
}

#[tokio::test]
async fn a_device_that_is_listed_gets_no_stamp_from_any_look() {
    let mut scene = Scene::new().await;
    for days in [30, 60, 61, 120, 121] {
        scene = scene.reopened();
        scene.bob.at(ROTATED + DAY * days);
        Row::Start.attempt(&scene).await;
        nothing_from(&mut scene.bob.receiver_with_no_directory()).await;
        scene.assert_no_stamp(&format!("{days} days after the rotation"));
        assert_eq!(late_note(&scene.bob.peer.profile), None);
    }
}

#[tokio::test]
async fn an_observed_set_that_cannot_be_read_is_no_removal_and_stops_no_late_wipe() {
    let scene = Scene::new().await;
    let profile = &scene.bob.peer.profile;
    let stamped = scene.bob.peer.one_time_ids[1];
    plant_retired_keys(profile, &[stamped], STAMP);
    plant_damaged_observed_set(profile);
    assert!(profile.own_device_is_removed().is_err(), "not readable");

    let mut scene = scene;
    for after in [LATE, LATE + DAY] {
        scene = scene.reopened();
        scene.bob.at(after);
        Row::Start.attempt(&scene).await;
        assert!(!scene.bob.pair_has_stamp(), "{after:?}: no stamp");
    }

    assert!(scene.bob.holds(Key::Pair));
    let held = scene.bob.peer.profile.held_one_time_prekey_ids().unwrap();
    assert!(!held.contains(&stamped), "the late rule still ran");
}

#[tokio::test]
async fn a_removal_while_the_kept_bundle_is_on_its_way_leaves_one_stamp() {
    // Whether another handle looks between the removal and the confirmation.
    for looks_between in [false, true] {
        let scene = Scene::new().await;
        let Scene { bob, directory, .. } = &scene;
        let clock = bob.clock.clone();
        let hook = bob
            .peer
            .removal_by_another_handle(&environment(&bob.clock), move |other| {
                if looks_between {
                    other.check_late_wipe();
                }
                clock.advance(SECOND);
            });
        directory.before_next_answer(hook);
        directory.answer_bundles(Answer::Takes);
        bob.at(REMOVED);

        nothing_from(&mut bob.receiver_at(directory)).await;

        assert_eq!(directory.bundle_versions(), [2], "it was on its way");
        let stamp = if looks_between {
            REMOVED
        } else {
            REMOVED + SECOND
        };
        bob.assert_pair_stamped_at(stamp, "the first of the two");
        let mut scene = scene;
        for days in [1, 2] {
            scene = scene.reopened();
            scene.bob.at(REMOVED + DAY * days);
            Row::Start.attempt(&scene).await;
            scene
                .bob
                .assert_pair_stamped_at(stamp, "after a later look");
        }
    }
}

#[tokio::test]
async fn an_older_copy_of_the_files_has_no_stamp_until_the_list_is_observed_again() {
    let scene = Scene::new().await;
    let files = scene.bob.peer.files();
    scene.bob.at(REMOVED);
    scene.bob.peer.remove_this_device();
    Row::Start.attempt(&scene).await;
    scene.assert_stamped_at(REMOVED, "the device");

    let Scene { bob, .. } = scene;
    let peer = bob.peer.restored_in(&files, &environment(&bob.clock));
    let scene = Scene {
        bob: Bob { peer, ..bob },
        ..scene
    };
    scene.bob.at(REMOVED + DAY);
    Row::Start.attempt(&scene).await;
    scene.assert_no_stamp("the copy acts as a listed device");

    scene.bob.peer.remove_this_device();
    let scene = scene.reopened();
    let observed = REMOVED + DAY * 2;
    scene.bob.at(observed);
    Row::Start.attempt(&scene).await;
    scene.assert_stamped_at(observed, "observed again");
}

#[tokio::test]
async fn a_kind_that_cannot_be_stamped_does_not_stop_the_other() {
    let scene = Scene::new().await;
    plant_damaged_retired_list(&scene.bob.peer.profile);
    scene.bob.at(REMOVED);
    scene.bob.peer.remove_this_device();

    Row::Start.attempt(&scene).await;

    scene
        .bob
        .assert_pair_stamped_at(REMOVED, "the list is damaged");
}

#[tokio::test]
async fn a_removed_device_with_no_retired_key_writes_no_record() {
    let bob = Bob::new().await;
    bob.at(REMOVED);
    bob.peer.remove_this_device();
    let scene = Scene {
        bob,
        directory: IntroDirectory::default(),
        waiting: 0,
    };

    Row::Round.attempt(&scene).await;

    assert_eq!(retired_key_stamps(&scene.bob.peer.profile), []);
    assert_eq!(late_note(&scene.bob.peer.profile), None);
}
