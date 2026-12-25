// SPDX-License-Identifier: AGPL-3.0-only
//! The join of a revocation into the schedule of every held mailbox (spec section 4.5.7, rows W1
//! and W2): which mailbox needs a draw, where a key goes, what a clock set back does to a join.

use super::*;

/// The schedule `verdict` gives the mailbox `name`.
fn given<'a>(verdict: &'a RoundVerdict, name: &[u8]) -> &'a MailboxSchedule {
    let wanted = network(name);
    verdict
        .next_schedules()
        .find_map(|(network, schedule)| (*network == wanted).then_some(schedule))
        .unwrap()
}

#[test]
fn a_revocation_learned_before_the_deadline_joins_the_round_with_no_new_draw() {
    let (first, second) = (key(), key());
    let public = network(b"public");
    let record = Record::of(vec![(
        public.clone(),
        schedule(&[], vec![parts(1_000, 5_000, false, &[first])]),
    )]);
    let (verdict, draw) = join_at(&record, &[second], &[public], 4_999, 9_000);
    assert_eq!(draw.calls(), 0);
    assert_eq!(
        given(&verdict.unwrap(), b"public").rounds(),
        [round(1_000, 5_000, false, &[first, second])]
    );
}

#[test]
fn a_revocation_learned_after_the_deadline_starts_a_second_round_with_its_own_draw() {
    let (first, second) = (key(), key());
    let public = network(b"public");
    for now in [5_000, 6_000] {
        let record = Record::of(vec![(
            public.clone(),
            schedule(&[], vec![parts(1_000, 5_000, false, &[first])]),
        )]);
        let (verdict, draw) = join_at(
            &record,
            &[second],
            std::slice::from_ref(&public),
            now,
            now + 7_000,
        );
        assert_eq!(draw.calls(), 1, "now {now}");
        assert_eq!(
            given(&verdict.unwrap(), b"public").rounds(),
            [
                round(1_000, 5_000, true, &[first]),
                round(now, now + 7_000, false, &[second])
            ],
            "the first round has started and completes as it is, now {now}"
        );
    }
}

#[test]
fn a_mailbox_with_no_schedule_starts_its_first_round_with_a_draw() {
    let new_key = key();
    let public = network(b"public");
    let (verdict, draw) = join_at(&Record::absent(), &[new_key], &[public], 100, 4_000);
    assert_eq!(draw.calls(), 1);
    let verdict = verdict.unwrap();
    assert_eq!(verdict.transition(), Transition::Join);
    assert_eq!(verdict.read_bytes(), None, "decided from no record");
    assert_eq!(
        given(&verdict, b"public").rounds(),
        [round(100, 4_000, false, &[new_key])]
    );
}

#[test]
fn a_key_learned_after_the_seal_never_joins_the_sealed_round() {
    let (first, late) = (key(), key());
    let public = network(b"public");
    let mut record = Record::of(vec![(
        public.clone(),
        schedule(&[], vec![parts(1_000, 5_000, false, &[first])]),
    )]);
    let started = due_at(&mut record, std::slice::from_ref(&public), 5_000);
    assert_eq!(started.len(), 1, "the rotation of the round started");
    // The clock is set back below the deadline of the sealed round.
    let (verdict, draw) = join_at(
        &record,
        &[late],
        std::slice::from_ref(&public),
        2_000,
        9_000,
    );
    assert_eq!(draw.calls(), 1);
    record.apply(verdict.unwrap());
    assert_eq!(
        record.schedule(b"public").rounds(),
        [
            round(1_000, 5_000, true, &[first]),
            round(2_000, 9_000, false, &[late])
        ]
    );
    let first_round = due_at(&mut record, &[public], 5_000).remove(0);
    record.apply(complete(&record.read(), first_round).unwrap());
    let done = record.schedule(b"public");
    assert_eq!(
        done.rotated_for().collect::<Vec<_>>(),
        vec![&first],
        "the rotation started before the late key was learned"
    );
}

#[test]
fn a_join_after_a_clock_set_back_below_a_sealed_round_clamps_it_and_stays_lawful() {
    let (first, late) = (key(), key());
    let public = network(b"public");
    let mut record = Record::of(vec![(
        public.clone(),
        schedule(
            &[],
            vec![parts(1_000_000, 1_000_000 + MAXIMUM, false, &[first])],
        ),
    )]);
    assert_eq!(
        due_at(
            &mut record,
            std::slice::from_ref(&public),
            1_000_000 + MAXIMUM
        )
        .len(),
        1
    );
    // The clock is corrected back to 500: far below the time of writing of round 1.
    let (verdict, draw) = join_at(&record, &[late], &[public], 500, 900);
    assert_eq!(draw.calls(), 1);
    assert_eq!(
        given(&verdict.unwrap(), b"public").rounds(),
        [
            round(500, 500 + MAXIMUM, true, &[first]),
            round(500, 900, false, &[late])
        ],
        "the sealed round is clamped by the join and the new round is written after it"
    );
}

#[test]
fn a_join_after_a_clock_set_back_clamps_an_open_round_and_joins_it() {
    let (first, second) = (key(), key());
    let public = network(b"public");
    let record = Record::of(vec![(
        public.clone(),
        schedule(
            &[],
            vec![parts(1_000_000, 1_000_000 + MAXIMUM, false, &[first])],
        ),
    )]);
    let (verdict, draw) = join_at(&record, &[second], &[public], 500, 900);
    assert_eq!(draw.calls(), 0);
    assert_eq!(
        given(&verdict.unwrap(), b"public").rounds(),
        [round(500, 500 + MAXIMUM, false, &[first, second])]
    );
}

#[test]
fn keys_the_mailbox_knows_give_no_verdict_and_no_draw() {
    let (rotated, pending, sealed) = (key(), key(), key());
    let public = network(b"public");
    let record = Record::of(vec![(
        public.clone(),
        schedule(
            &[rotated],
            vec![parts(1, 2, true, &[sealed]), parts(3, 9, false, &[pending])],
        ),
    )]);
    let (verdict, draw) = join_at(&record, &[rotated, pending, sealed], &[public], 4, 8_000);
    assert!(verdict.is_none(), "no change gives no verdict");
    assert_eq!(draw.calls(), 0);
}

#[test]
fn no_revoked_key_gives_no_verdict_and_asks_nothing() {
    let (verdict, draw) = join_at(&Record::absent(), &[], &[network(b"public")], 100, 4_000);
    assert!(verdict.is_none());
    assert_eq!(draw.calls(), 0);
}

#[test]
fn the_subjects_are_the_mailboxes_that_took_a_new_key_and_the_others_stay_out() {
    let (known, new_key) = (key(), key());
    let (public, private) = (network(b"public"), network(b"private"));
    let record = Record::of(vec![(public.clone(), schedule(&[known], vec![]))]);
    let (verdict, _) = join_at(
        &record,
        &[known, new_key],
        &[public.clone(), private.clone()],
        100,
        4_000,
    );
    let verdict = verdict.unwrap();
    assert_eq!(
        verdict.subjects().collect::<Vec<_>>(),
        vec![&private, &public],
        "both took the new key; ascending byte order"
    );
    let only_private = Record::of(vec![(public.clone(), schedule(&[known, new_key], vec![]))]);
    let (verdict, _) = join_at(
        &only_private,
        &[known, new_key],
        &[public, private.clone()],
        100,
        4_000,
    );
    assert_eq!(
        verdict.unwrap().subjects().collect::<Vec<_>>(),
        vec![&private],
        "the mailbox that knows every key is no subject"
    );
}

#[test]
fn one_draw_per_mailbox_that_needs_a_round_in_ascending_network_order() {
    let new_key = key();
    let (alpha, bravo, charlie) = (network(b"a"), network(b"b"), network(b"c"));
    let record = Record::of(vec![(
        bravo.clone(),
        schedule(&[], vec![parts(1, 99_000, false, &[key()])]),
    )]);
    let mailboxes = [charlie.clone(), alpha.clone(), bravo, alpha.clone()];
    let (verdict, draw) = join_at(&record, &[new_key], &mailboxes, 100, 4_000);
    assert!(verdict.is_some());
    assert_eq!(
        *draw.asked.borrow(),
        vec![alpha, charlie],
        "bravo joins its open round with no draw; the others draw once, ascending"
    );
}

#[test]
fn a_failing_draw_gives_its_error_and_no_verdict() {
    #[derive(Debug, PartialEq)]
    enum Failure {
        Draw,
        Refused,
    }
    impl From<RoundRefusal> for Failure {
        fn from(_: RoundRefusal) -> Self {
            Self::Refused
        }
    }
    let (first, second) = (key(), key());
    let public = network(b"public");
    let record = Record::of(vec![(
        public.clone(),
        schedule(&[], vec![parts(1_000, 5_000, false, &[first])]),
    )]);
    let outcome = join(
        &record.read(),
        &[second],
        &[public],
        RoundTime {
            now: 6_000,
            maximum: MAXIMUM,
        },
        |_| Err(Failure::Draw),
    );
    assert_eq!(outcome.err(), Some(Failure::Draw));
}

#[test]
fn a_deadline_that_is_not_later_than_now_is_refused() {
    let new_key = key();
    for deadline in [99, 100] {
        let outcome = join(
            &Record::absent().read(),
            &[new_key],
            &[network(b"public")],
            RoundTime {
                now: 100,
                maximum: MAXIMUM,
            },
            |_| Ok::<_, RoundRefusal>(deadline),
        );
        assert_eq!(
            outcome.err(),
            Some(RoundRefusal::DeadlineInvalid),
            "deadline {deadline}"
        );
    }
    let later = join(
        &Record::absent().read(),
        &[new_key],
        &[network(b"public")],
        RoundTime {
            now: 100,
            maximum: MAXIMUM,
        },
        |_| Ok::<_, RoundRefusal>(101),
    );
    assert!(later.unwrap().is_some(), "one second later is lawful");
}

#[test]
fn more_mailboxes_than_networks_an_identity_lists_are_refused() {
    let new_key = key();
    let named = |count: usize| -> Vec<NetworkId> {
        (0..count)
            .map(|index| network(format!("network-{index:03}").as_bytes()))
            .collect()
    };
    let draw = Draw::answering(4_000);
    let at_most = join(
        &Record::absent().read(),
        &[new_key],
        &named(MAX_NETWORKS),
        RoundTime {
            now: 100,
            maximum: MAXIMUM,
        },
        |network| Ok::<_, RoundRefusal>(draw.ask(network)),
    );
    assert_eq!(at_most.unwrap().unwrap().subjects().count(), MAX_NETWORKS);
    let draw = Draw::answering(4_000);
    let over = join(
        &Record::absent().read(),
        &[new_key],
        &named(MAX_NETWORKS + 1),
        RoundTime {
            now: 100,
            maximum: MAXIMUM,
        },
        |network| Ok::<_, RoundRefusal>(draw.ask(network)),
    );
    assert_eq!(over.err(), Some(RoundRefusal::Full));
    assert_eq!(draw.calls(), 0, "refused before any draw");
}

#[test]
fn a_record_that_would_hold_more_schedules_than_networks_an_identity_lists_is_refused() {
    let (held, new_key) = (key(), key());
    let stored: Vec<(NetworkId, MailboxSchedule)> = (0..MAX_NETWORKS)
        .map(|index| {
            (
                network(format!("stored-{index:03}").as_bytes()),
                schedule(&[held], vec![]),
            )
        })
        .collect();
    let record = Record::of(stored);
    let outcome = join(
        &record.read(),
        &[new_key],
        &[network(b"one-more")],
        RoundTime {
            now: 100,
            maximum: MAXIMUM,
        },
        |_| Ok::<_, RoundRefusal>(4_000),
    );
    assert_eq!(outcome.err(), Some(RoundRefusal::Full));
    let into_a_stored_one = join(
        &record.read(),
        &[new_key],
        &[network(b"stored-000")],
        RoundTime {
            now: 100,
            maximum: MAXIMUM,
        },
        |_| Ok::<_, RoundRefusal>(4_000),
    );
    assert!(
        into_a_stored_one.unwrap().is_some(),
        "a mailbox that has a schedule is no new schedule"
    );
}

#[test]
fn a_mailbox_that_would_hold_more_keys_than_a_device_list_names_is_refused() {
    let keys = sorted_keys(MAX_DEVICE_ENTRIES + 1);
    let public = network(b"public");
    let record = Record::of(vec![(
        public.clone(),
        schedule(&keys[..MAX_DEVICE_ENTRIES - 1], vec![]),
    )]);
    let join_of = |revoked: &[DeviceAuthPublicKey]| {
        join(
            &record.read(),
            revoked,
            std::slice::from_ref(&public),
            RoundTime {
                now: 100,
                maximum: MAXIMUM,
            },
            |_| Ok::<_, RoundRefusal>(4_000),
        )
    };
    assert!(
        join_of(&keys[MAX_DEVICE_ENTRIES - 1..MAX_DEVICE_ENTRIES])
            .unwrap()
            .is_some()
    );
    assert_eq!(
        join_of(&keys[MAX_DEVICE_ENTRIES - 1..]).err(),
        Some(RoundRefusal::Full)
    );
}

#[test]
fn a_clamp_that_would_leave_no_time_before_a_deadline_is_refused() {
    let (first, late) = (key(), key());
    let public = network(b"public");
    let record = Record::of(vec![(
        public.clone(),
        schedule(&[], vec![parts(1_000, 5_000, false, &[first])]),
    )]);
    let outcome = join(
        &record.read(),
        &[late],
        &[public],
        RoundTime {
            now: 500,
            maximum: 0,
        },
        |_| Ok::<_, RoundRefusal>(900),
    );
    assert_eq!(
        outcome.err(),
        Some(RoundRefusal::Malformed(
            ScheduleMalformed::RoundNotBeforeDeadline
        ))
    );
}
