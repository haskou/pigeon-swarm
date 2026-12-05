// SPDX-License-Identifier: AGPL-3.0-only
//! The renewal of a published username before its 90-day expiry (spec 3.6.5, "Expiry") on the
//! same profile file, clock, account and node double as the publication tests: it is due when
//! the oldest entry a node holds is `renew_after_days` old, it is one entry under every key the
//! name holds as the next version, and it goes through the path of any step.

use pigeon_crypto::identity_records::handle_entry::VerifiedHandleEntry;
use pigeon_proto::directory::HandleRefusedStep;

use super::config::{DEFAULT_RENEW_AFTER_DAYS, MAX_RENEW_AFTER_DAYS, MIN_RENEW_AFTER_DAYS};
use super::*;

const STATE_2: PublicationState = PublicationState::FullHandleOnly;
const STATE_3: PublicationState = PublicationState::FindableByName;
const FULL: IndexKeys = IndexKeys {
    full_handle: true,
    name: false,
};

impl Scene {
    async fn renew<N: UsernameNode>(&self, node: &mut N) -> Result<UsernameOutcome, UsernameError> {
        self.profile
            .renew_username_if_due(&self.account, &network(), &self.config, node)
            .await
    }

    /// The record `node` was sent as number `at`, read by a client whose clock is `reading_at`.
    fn read_at(&self, node: &Node, at: usize, reading_at: u64) -> VerifiedHandleEntry {
        let (kind, key, record) = &node.sent[at];
        let found = verify_served(
            std::slice::from_ref(record),
            &network(),
            *kind,
            *key,
            &self.config,
            reading_at,
        );
        assert_eq!(found.len(), 1, "record {at} verifies under its key");
        found.into_iter().next().unwrap()
    }
}

fn published(scene: &Scene, node: &mut Node, state: PublicationState) {
    block_on(scene.publish(node, &wanted("alice", state))).unwrap();
}

#[test]
fn the_default_renewal_age_is_60_days_and_a_value_outside_30_to_80_is_refused() {
    let config = UsernameConfig::standard().unwrap();
    assert_eq!(config.renew_after_days(), DEFAULT_RENEW_AFTER_DAYS);
    assert_eq!(DEFAULT_RENEW_AFTER_DAYS, 60);
    for refused in [0, 29, 81, u64::MAX] {
        assert_eq!(
            config.clone().with_renew_after_days(refused).err(),
            Some(UsernameConfigError::RenewAfterOutOfRange),
            "{refused}"
        );
    }
    for accepted in [MIN_RENEW_AFTER_DAYS, 45, MAX_RENEW_AFTER_DAYS] {
        let set = config.clone().with_renew_after_days(accepted).unwrap();
        assert_eq!(set.renew_after_days(), accepted);
        assert_eq!(
            set.max_clock_skew_seconds(),
            config.max_clock_skew_seconds()
        );
        assert_eq!(set.reserved(), config.reserved());
    }
}

#[test]
fn the_longest_renewal_age_leaves_room_before_the_expiry_for_the_largest_skew() {
    let latest = MAX_RENEW_AFTER_DAYS * DAY + 3_600;
    assert!(latest + 5 * DAY <= pigeon_proto::handle_entry::HANDLE_ENTRY_LIFETIME_SECONDS);
}

#[test]
fn a_renewal_at_60_days_replaces_both_entries_with_one_record_of_the_next_version() {
    let scene = Scene::new();
    let mut node = Node::default();
    published(&scene, &mut node, STATE_3);
    scene.move_clock(60 * DAY);

    let outcome = block_on(scene.renew(&mut node)).unwrap();

    assert_eq!(
        outcome,
        UsernameOutcome::Published {
            results: vec![stored(IndexKind::FullHandle), stored(IndexKind::Name)]
        }
    );
    let (full, name_key) = scene.keys_of("alice");
    assert_eq!(node.sent.len(), 4);
    assert_eq!(
        (
            node.sent[2].0,
            node.sent[2].1,
            node.sent[3].0,
            node.sent[3].1
        ),
        (IndexKind::FullHandle, full, IndexKind::Name, name_key)
    );
    assert_eq!(
        node.sent[2].2, node.sent[3].2,
        "one signature under both keys"
    );
    let entry = scene.read_at(&node, 2, NOW + 61 * DAY);
    assert_eq!(
        (entry.version(), entry.kind(), entry.published_at()),
        (2, HandleKind::Entry, NOW + 60 * DAY)
    );
    assert_eq!(entry.name(), &name("alice"));
    let kept = scene.own().unwrap();
    assert_eq!(kept.last_version(), 2);
    assert_eq!(kept.entries_from(), Some(NOW + 60 * DAY));
    assert_eq!(kept.current().unwrap().state, STATE_3);
    assert!(kept.pending().is_none());
}

#[test]
fn a_renewal_of_state_two_sends_the_full_handle_key_only() {
    let scene = Scene::new();
    let mut node = Node::default();
    published(&scene, &mut node, STATE_2);
    scene.move_clock(60 * DAY);

    let outcome = block_on(scene.renew(&mut node)).unwrap();

    assert_eq!(
        outcome,
        UsernameOutcome::Published {
            results: vec![stored(IndexKind::FullHandle)]
        }
    );
    assert_eq!(node.sent.len(), 2);
    assert_eq!(scene.read_at(&node, 1, NOW + 61 * DAY).version(), 2);
}

#[test]
fn no_renewal_is_signed_a_second_before_60_days_and_the_version_stays() {
    let scene = Scene::new();
    let mut node = Node::default();
    published(&scene, &mut node, STATE_3);
    scene.move_clock(60 * DAY - 1);

    assert_eq!(
        block_on(scene.renew(&mut node)).unwrap(),
        UsernameOutcome::Unchanged
    );

    assert_eq!(node.sent.len(), 2, "nothing was sent");
    assert_eq!(scene.own().unwrap().last_version(), 1);
    scene.move_clock(1);
    assert!(matches!(
        block_on(scene.renew(&mut node)).unwrap(),
        UsernameOutcome::Published { .. }
    ));
}

#[test]
fn a_renewal_age_of_the_config_decides_when_it_is_due() {
    let mut scene = Scene::new();
    scene.config = UsernameConfig::standard()
        .unwrap()
        .with_renew_after_days(MIN_RENEW_AFTER_DAYS)
        .unwrap();
    let mut node = Node::default();
    published(&scene, &mut node, STATE_2);
    scene.move_clock(30 * DAY - 1);
    assert_eq!(
        block_on(scene.renew(&mut node)).unwrap(),
        UsernameOutcome::Unchanged
    );
    scene.move_clock(1);
    assert!(matches!(
        block_on(scene.renew(&mut node)).unwrap(),
        UsernameOutcome::Published { .. }
    ));
}

#[test]
fn each_renewal_takes_the_next_version_and_the_age_starts_again() {
    let scene = Scene::new();
    let mut node = Node::default();
    published(&scene, &mut node, STATE_2);
    scene.move_clock(60 * DAY);
    block_on(scene.renew(&mut node)).unwrap();
    scene.move_clock(59 * DAY);
    assert_eq!(
        block_on(scene.renew(&mut node)).unwrap(),
        UsernameOutcome::Unchanged,
        "the age counts from the renewal, not from the first entry"
    );
    scene.move_clock(DAY);
    block_on(scene.renew(&mut node)).unwrap();

    assert_eq!(scene.own().unwrap().last_version(), 3);
    assert_eq!(
        scene.read_at(&node, 2, NOW + 121 * DAY).published_at(),
        NOW + 120 * DAY
    );
}

#[test]
fn a_name_key_added_at_day_50_does_not_delay_the_renewal_of_the_older_full_handle_entry() {
    let scene = Scene::new();
    let mut node = Node::default();
    published(&scene, &mut node, STATE_2);
    scene.move_clock(50 * DAY);
    published(&scene, &mut node, STATE_3);
    assert_eq!(scene.own().unwrap().entries_from(), Some(NOW));
    scene.move_clock(9 * DAY);

    assert_eq!(
        block_on(scene.renew(&mut node)).unwrap(),
        UsernameOutcome::Unchanged,
        "day 59"
    );
    scene.move_clock(DAY);
    let outcome = block_on(scene.renew(&mut node)).unwrap();

    assert!(
        matches!(&outcome, UsernameOutcome::Published { results } if results.len() == 2),
        "day 60 renews both keys, not at day 110: {outcome:?}"
    );
    assert_eq!(scene.own().unwrap().entries_from(), Some(NOW + 60 * DAY));
}

#[test]
fn leaving_state_three_keeps_the_older_time_and_withdrawing_everything_clears_it() {
    let scene = Scene::new();
    let mut node = Node::default();
    published(&scene, &mut node, STATE_3);
    scene.move_clock(10 * DAY);
    published(&scene, &mut node, STATE_2);
    assert_eq!(scene.own().unwrap().entries_from(), Some(NOW));

    scene.move_clock(DAY);
    published(&scene, &mut node, PublicationState::NotPublished);

    assert_eq!(scene.own().unwrap().entries_from(), None);
    scene.move_clock(90 * DAY);
    assert_eq!(
        block_on(scene.renew(&mut node)).unwrap(),
        UsernameOutcome::Unchanged,
        "a withdrawn name is not renewed"
    );
}

#[test]
fn a_rename_starts_the_oldest_time_at_the_new_entry_and_a_renewal_leaves_the_rename_clock() {
    let scene = Scene::new();
    let mut node = Node::default();
    published(&scene, &mut node, STATE_3);
    scene.move_clock(2 * DAY);
    block_on(scene.publish(&mut node, &wanted("alicia", STATE_3))).unwrap();
    let renamed = scene.own().unwrap();
    assert_eq!(renamed.entries_from(), Some(NOW + 2 * DAY));
    scene.move_clock(60 * DAY);

    block_on(scene.renew(&mut node)).unwrap();

    let renewed = scene.own().unwrap();
    assert_eq!(renewed.name_published_at(), renamed.name_published_at());
    assert_eq!(renewed.current().unwrap().name, name("alicia"));
}

#[test]
fn nothing_is_renewed_before_a_first_publication() {
    let scene = Scene::new();
    let mut node = Node::default();
    scene.move_clock(120 * DAY);

    assert_eq!(
        block_on(scene.renew(&mut node)).unwrap(),
        UsernameOutcome::Unchanged
    );
    assert_eq!((node.calls, scene.own()), (0, None));
}

#[test]
fn a_retry_after_a_failed_request_sends_the_kept_bytes_and_signs_nothing_new() {
    let scene = Scene::new();
    let mut node = Node::default();
    published(&scene, &mut node, STATE_3);
    scene.move_clock(60 * DAY);
    node.fail_on = Some(node.calls + 2);

    let failed = block_on(scene.renew(&mut node));

    assert!(
        matches!(failed, Err(UsernameError::Transport(_))),
        "{failed:?}"
    );
    let kept = scene.own().unwrap();
    let signed = kept.pending().unwrap().record().to_vec();
    assert_eq!(kept.last_version(), 2, "the step is kept before it is sent");
    assert!(kept.pending().unwrap().is_renewal());
    assert_eq!(node.sent[2].2, signed, "the full-handle key took it");

    node.fail_on = None;
    let retried = block_on(scene.renew(&mut node)).unwrap();

    assert_eq!(
        retried,
        UsernameOutcome::Published {
            results: vec![stored(IndexKind::Name)]
        }
    );
    assert_eq!(node.sent[3].2, signed, "the same bytes");
    let done = scene.own().unwrap();
    assert_eq!((done.last_version(), done.pending()), (2, None));
    assert_eq!(done.entries_from(), Some(NOW + 60 * DAY));
}

#[test]
fn a_clock_behind_the_held_time_still_renews_with_the_held_time() {
    let scene = Scene::new();
    let mut node = Node::default();
    published(&scene, &mut node, STATE_2);
    scene.move_clock(60 * DAY + 200);
    published(&scene, &mut node, STATE_3);
    scene.clock.set_back(Duration::from_secs(100));
    let sent = node.sent.len();

    let outcome = block_on(scene.renew(&mut node)).unwrap();

    assert!(
        matches!(outcome, UsernameOutcome::Published { .. }),
        "{outcome:?}"
    );
    assert_eq!(
        scene.read_at(&node, sent, NOW + 61 * DAY).published_at(),
        NOW + 60 * DAY + 200,
        "the floor, not the clock behind it"
    );
    assert_eq!(scene.own().unwrap().last_version(), 3);
}

#[test]
fn an_oldest_time_later_than_the_clock_plus_the_skew_counts_as_0_and_renews_at_once() {
    let scene = Scene::new();
    let mut node = Node::default();
    published(&scene, &mut node, STATE_3);
    let held = scene.own().unwrap();
    let ahead = NOW + 2 * DAY;
    let planted = OwnHandle::new(
        held.current().cloned(),
        held.name_published_at(),
        held.last_version() + 1,
        None,
    )
    .with_last_published_at(held.last_published_at())
    .with_entries_from(Some(ahead));
    own_handles::replace(&scene.profile.database, &network(), Some(&held), &planted).unwrap();
    assert_eq!(
        scene
            .profile
            .renewal_due_at(&planted, &scene.config)
            .unwrap(),
        Some(60 * DAY)
    );

    let outcome = block_on(scene.renew(&mut node)).unwrap();

    assert!(matches!(outcome, UsernameOutcome::Published { .. }));
    assert_eq!(scene.own().unwrap().entries_from(), Some(NOW));
}

#[test]
fn a_renewal_refused_at_a_check_keeps_the_state_and_the_next_call_renews_again() {
    let scene = Scene::new();
    let mut node = Node::default();
    published(&scene, &mut node, STATE_3);
    scene.move_clock(60 * DAY);
    node.answers
        .push_back(HandlePublishOutcome::Refused(HandleRefusedStep::Time));

    let refused = block_on(scene.renew(&mut node));

    assert!(
        matches!(&refused, Err(UsernameError::NodeRefused { held, refused })
            if *held == NAME && refused.len() == 1),
        "{refused:?}"
    );
    let kept = scene.own().unwrap();
    assert_eq!(
        kept.current().unwrap().state,
        STATE_3,
        "the node checked the record and still holds the old entries"
    );
    assert_eq!(
        kept.entries_from(),
        Some(0),
        "not later than the older entry"
    );
    assert!(kept.pending().is_none());

    let again = block_on(scene.renew(&mut node)).unwrap();

    assert!(matches!(again, UsernameOutcome::Published { .. }));
    assert_eq!(scene.own().unwrap().last_version(), 3);
    assert_eq!(scene.own().unwrap().entries_from(), Some(NOW + 60 * DAY));
}

/// What a node answers under the name key of a renewal when it holds a record that this
/// device did not sign, or none at all for the account.
const NOT_THE_OLDER_ENTRY: [HandlePublishOutcome; 5] = [
    HandlePublishOutcome::Stale { current: 7 },
    HandlePublishOutcome::KeyFull,
    HandlePublishOutcome::AccountCapReached,
    HandlePublishOutcome::ShareFull,
    HandlePublishOutcome::IdentityLimitReached,
];

#[test]
fn a_renewal_the_node_does_not_take_under_the_name_key_drops_that_key_and_never_signs_again() {
    for answer in NOT_THE_OLDER_ENTRY {
        let scene = Scene::new();
        let mut node = Node::default();
        published(&scene, &mut node, STATE_3);
        scene.move_clock(60 * DAY);
        node.answers
            .extend([HandlePublishOutcome::Stored { version: 2 }, answer]);

        let refused = block_on(scene.renew(&mut node));

        assert!(
            matches!(&refused, Err(UsernameError::NodeRefused { held, refused })
                if *held == FULL && refused.len() == 1),
            "{answer:?}: {refused:?}"
        );
        let kept = scene.own().unwrap();
        assert_eq!(kept.current().unwrap().state, STATE_2, "{answer:?}");
        assert_eq!(kept.entries_from(), Some(NOW + 60 * DAY), "{answer:?}");
        assert_eq!((kept.last_version(), kept.pending()), (2, None));
        let sent = node.sent.len();

        scene.move_clock(DAY);
        let next = block_on(scene.renew(&mut node)).unwrap();

        assert_eq!(next, UsernameOutcome::Unchanged, "{answer:?}");
        assert_eq!(node.sent.len(), sent, "{answer:?}: nothing was sent");
        assert_eq!(scene.own().unwrap().last_version(), 2, "no climb");
    }
}

#[test]
fn a_renewal_the_node_does_not_take_under_the_full_handle_key_never_signs_again_either() {
    for answer in NOT_THE_OLDER_ENTRY {
        let scene = Scene::new();
        let mut node = Node::default();
        published(&scene, &mut node, STATE_3);
        scene.move_clock(60 * DAY);
        node.answers.push_back(answer);

        let refused = block_on(scene.renew(&mut node));

        assert!(
            matches!(&refused, Err(UsernameError::NodeRefused { refused, .. }) if refused.len() == 1),
            "{answer:?}: {refused:?}"
        );
        let sent = node.sent.len();
        assert_eq!(scene.own().unwrap().last_version(), 2);

        scene.move_clock(30 * DAY);
        for _ in 0..2 {
            let next = block_on(scene.renew(&mut node)).unwrap();
            assert_eq!(next, UsernameOutcome::Unchanged, "{answer:?}");
        }

        assert_eq!(node.sent.len(), sent, "{answer:?}: nothing was sent");
        assert_eq!(scene.own().unwrap().last_version(), 2, "no climb");
    }
}

#[test]
fn an_entry_that_no_key_took_leaves_no_oldest_time_and_a_refused_added_key_leaves_the_old_one() {
    let scene = Scene::new();
    let mut node = Node::default();
    node.answers.extend([HandlePublishOutcome::KeyFull; 2]);
    let refused = block_on(scene.publish(&mut node, &wanted("alice", STATE_3)));
    assert!(refused.is_err());
    assert_eq!(scene.own().unwrap().entries_from(), None);

    published(&scene, &mut node, STATE_2);
    assert_eq!(scene.own().unwrap().entries_from(), Some(NOW));
    scene.move_clock(DAY);
    node.answers.push_back(HandlePublishOutcome::KeyFull);
    let name_key_refused = block_on(scene.publish(&mut node, &wanted("alice", STATE_3)));
    assert!(name_key_refused.is_err());
    assert_eq!(scene.own().unwrap().entries_from(), Some(NOW));
}

#[test]
fn the_time_of_the_next_renewal_is_read_from_the_record_and_none_for_a_withdrawn_name() {
    let scene = Scene::new();
    let mut node = Node::default();
    assert!(
        !scene
            .profile
            .username_renewal_waits(&network(), &scene.config)
            .unwrap()
    );
    published(&scene, &mut node, STATE_3);
    let own = scene.own().unwrap();
    assert_eq!(
        scene.profile.renewal_due_at(&own, &scene.config).unwrap(),
        Some(NOW + 60 * DAY)
    );
    assert!(
        !scene
            .profile
            .username_renewal_waits(&network(), &scene.config)
            .unwrap()
    );
    scene.move_clock(60 * DAY);
    assert!(
        scene
            .profile
            .username_renewal_waits(&network(), &scene.config)
            .unwrap()
    );

    published(&scene, &mut node, PublicationState::NotPublished);
    let withdrawn = scene.own().unwrap();
    assert_eq!(
        scene
            .profile
            .renewal_due_at(&withdrawn, &scene.config)
            .unwrap(),
        None
    );
    assert!(
        !scene
            .profile
            .username_renewal_waits(&network(), &scene.config)
            .unwrap()
    );
}

#[test]
fn a_kept_step_makes_the_renewal_call_wait_even_when_no_renewal_is_due() {
    let scene = Scene::new();
    let mut node = Node {
        fail_on: Some(1),
        ..Node::default()
    };
    assert!(block_on(scene.publish(&mut node, &wanted("alice", STATE_2))).is_err());
    assert!(scene.own().unwrap().pending().is_some());

    assert!(
        scene
            .profile
            .username_renewal_waits(&network(), &scene.config)
            .unwrap()
    );
    node.fail_on = None;
    let resumed = block_on(scene.renew(&mut node)).unwrap();

    assert_eq!(
        resumed,
        UsernameOutcome::Published {
            results: vec![stored(IndexKind::FullHandle)]
        },
        "the kept step is sent, and no renewal is signed on top of it"
    );
    assert_eq!(scene.own().unwrap().last_version(), 1);
}
