// SPDX-License-Identifier: AGPL-3.0-only
//! The due call (spec section 4.5.7, rows W3 and W4): the clamp of a clock set back, the seal of
//! the rounds whose deadline came, and the handles of the sealed rounds of the held mailboxes.

use super::*;

fn one_round(sealed: bool, written_at: u64, deadline: u64, key: DeviceAuthPublicKey) -> Record {
    Record::of(vec![(
        network(b"public"),
        schedule(&[], vec![parts(written_at, deadline, sealed, &[key])]),
    )])
}

#[test]
fn a_round_is_sealed_when_its_deadline_is_reached_and_not_before() {
    let key_a = key();
    let public = [network(b"public")];
    let mut record = one_round(false, 1_000, 5_000, key_a);
    let (verdict, handles) = due(
        &record.read(),
        &public,
        RoundTime {
            now: 4_999,
            maximum: MAXIMUM,
        },
    )
    .unwrap();
    assert!(verdict.is_none() && handles.is_empty(), "one second early");
    let (verdict, handles) = due(
        &record.read(),
        &public,
        RoundTime {
            now: 5_000,
            maximum: MAXIMUM,
        },
    )
    .unwrap();
    let verdict = verdict.unwrap();
    assert_eq!(verdict.transition(), Transition::Seal);
    assert_eq!(handles.len(), 1);
    assert_eq!(handles[0].keys().collect::<Vec<_>>(), vec![&key_a]);
    record.apply(verdict);
    assert_eq!(
        record.schedule(b"public").rounds(),
        [round(1_000, 5_000, true, &[key_a])]
    );
}

#[test]
fn a_sealed_round_comes_back_until_it_completes_and_a_repeat_call_changes_nothing() {
    let key_a = key();
    let public = [network(b"public")];
    let mut record = one_round(true, 1_000, 5_000, key_a);
    for now in [1_000, 2_000, 6_000] {
        let (verdict, handles) = due(
            &record.read(),
            &public,
            RoundTime {
                now,
                maximum: MAXIMUM,
            },
        )
        .unwrap();
        assert!(verdict.is_none(), "now {now}: sealed already, not clamped");
        assert_eq!(handles.len(), 1, "now {now}");
    }
    // Even with the clock set back below the deadline: the rotation has started.
    let (verdict, handles) = due(
        &record.read(),
        &public,
        RoundTime {
            now: 10,
            maximum: MAXIMUM,
        },
    )
    .unwrap();
    assert_eq!(handles.len(), 1);
    assert_eq!(verdict.unwrap().transition(), Transition::Clamp);
    let handle = due_at(&mut record, &public, 6_000).remove(0);
    record.apply(complete(&record.read(), handle).unwrap());
    assert_eq!(due_at(&mut record, &public, 6_000).len(), 0);
}

#[test]
fn the_handle_carries_the_link_the_round_holds() {
    let key_a = key();
    let public = [network(b"public")];
    let record = Record::of(vec![(
        public[0].clone(),
        schedule(&[], vec![linked(1_000, 5_000, 7, &[key_a])]),
    )]);
    let (_, handles) = due(
        &record.read(),
        &public,
        RoundTime {
            now: 6_000,
            maximum: MAXIMUM,
        },
    )
    .unwrap();
    assert_eq!(handles[0].rotated_version(), Some(7));
    assert_eq!(handles[0].network(), &public[0]);
    let unlinked = one_round(true, 1_000, 5_000, key_a);
    let (_, handles) = due(
        &unlinked.read(),
        &public,
        RoundTime {
            now: 6_000,
            maximum: MAXIMUM,
        },
    )
    .unwrap();
    assert_eq!(handles[0].rotated_version(), None);
}

#[test]
fn a_clock_set_back_cannot_hold_the_rotation_off() {
    let key_a = key();
    let public = [network(b"public")];
    let mut record = one_round(false, 1_000_000, 1_150_000, key_a);
    let (verdict, handles) = due(
        &record.read(),
        &public,
        RoundTime {
            now: 100,
            maximum: MAXIMUM,
        },
    )
    .unwrap();
    let verdict = verdict.unwrap();
    assert_eq!(verdict.transition(), Transition::Clamp);
    assert!(handles.is_empty(), "not due yet at 100");
    record.apply(verdict);
    assert_eq!(
        record.schedule(b"public").rounds(),
        [round(100, 100 + MAXIMUM, false, &[key_a])]
    );
    assert_eq!(due_at(&mut record, &public, 100 + MAXIMUM - 1).len(), 0);
    assert_eq!(
        due_at(&mut record, &public, 100 + MAXIMUM).len(),
        1,
        "due once the maximum has passed"
    );
}

#[test]
fn a_clamp_never_moves_a_deadline_later() {
    let key_a = key();
    let record = one_round(false, 1_000, 4_000, key_a);
    let (verdict, _) = due(
        &record.read(),
        &[network(b"public")],
        RoundTime {
            now: 500,
            maximum: MAXIMUM,
        },
    )
    .unwrap();
    let verdict = verdict.unwrap();
    let (_, clamped) = verdict.next_schedules().next().unwrap();
    assert_eq!(
        clamped.rounds(),
        [round(500, 4_000, false, &[key_a])],
        "the earlier deadline stays"
    );
}

#[test]
fn a_round_written_at_or_before_now_is_not_clamped() {
    let key_a = key();
    let record = one_round(false, 1_000, 900_000, key_a);
    for now in [1_000, 1_001] {
        let (verdict, handles) = due(
            &record.read(),
            &[network(b"public")],
            RoundTime {
                now,
                maximum: MAXIMUM,
            },
        )
        .unwrap();
        assert!(verdict.is_none() && handles.is_empty(), "now {now}");
    }
}

#[test]
fn the_clamp_of_a_mailbox_that_is_no_longer_held_is_a_subject_and_its_round_is_not_sealed() {
    let (held_key, gone_key) = (key(), key());
    let (held, gone) = (network(b"held"), network(b"gone"));
    let record = Record::of(vec![
        (
            gone.clone(),
            schedule(&[], vec![parts(1_000_000, 1_000_010, false, &[gone_key])]),
        ),
        (
            held.clone(),
            schedule(&[], vec![parts(50, 60, false, &[held_key])]),
        ),
    ]);
    let (verdict, handles) = due(
        &record.read(),
        std::slice::from_ref(&held),
        RoundTime {
            now: 100,
            maximum: MAXIMUM,
        },
    )
    .unwrap();
    let verdict = verdict.unwrap();
    assert_eq!(
        verdict.subjects().collect::<Vec<_>>(),
        vec![&gone, &held],
        "the clamped mailbox that is no longer held, and the sealed one"
    );
    let schedules: BTreeMap<_, _> = verdict.next_schedules().collect();
    assert_eq!(
        schedules[&gone].rounds(),
        [round(100, 100 + MAXIMUM, false, &[gone_key])]
    );
    assert_eq!(
        schedules[&held].rounds(),
        [round(50, 60, true, &[held_key])]
    );
    assert_eq!(handles.len(), 1);
    assert_eq!(
        handles[0].network(),
        &held,
        "no handle for a mailbox that is not held"
    );
}

#[test]
fn a_mailbox_that_is_not_held_is_not_sealed_even_when_its_deadline_came() {
    let key_a = key();
    let record = one_round(false, 1_000, 5_000, key_a);
    let (verdict, handles) = due(
        &record.read(),
        &[network(b"other")],
        RoundTime {
            now: 6_000,
            maximum: MAXIMUM,
        },
    )
    .unwrap();
    assert!(verdict.is_none() && handles.is_empty());
}

#[test]
fn the_subjects_are_the_mailboxes_the_call_changes() {
    let (key_a, key_b) = (key(), key());
    let (changed, untouched) = (network(b"changed"), network(b"untouched"));
    let record = Record::of(vec![
        (
            changed.clone(),
            schedule(&[], vec![parts(1, 5, false, &[key_a])]),
        ),
        (
            untouched.clone(),
            schedule(&[], vec![parts(1, 90_000, false, &[key_b])]),
        ),
    ]);
    let (verdict, _) = due(
        &record.read(),
        &[changed.clone(), untouched],
        RoundTime {
            now: 10,
            maximum: MAXIMUM,
        },
    )
    .unwrap();
    assert_eq!(
        verdict.unwrap().subjects().collect::<Vec<_>>(),
        vec![&changed]
    );
}

#[test]
fn no_record_has_nothing_due() {
    let (verdict, handles) = due(
        &Record::absent().read(),
        &[network(b"public")],
        RoundTime {
            now: 10,
            maximum: MAXIMUM,
        },
    )
    .unwrap();
    assert!(verdict.is_none() && handles.is_empty());
}

#[test]
fn the_verdict_is_decided_from_the_bytes_of_the_whole_record() {
    let key_a = key();
    let record = one_round(false, 1_000, 5_000, key_a);
    let (verdict, _) = due(
        &record.read(),
        &[network(b"public")],
        RoundTime {
            now: 5_000,
            maximum: MAXIMUM,
        },
    )
    .unwrap();
    assert_eq!(verdict.unwrap().read_bytes(), record.bytes().as_deref());
}

#[test]
fn a_clamp_that_would_leave_no_time_before_a_deadline_is_refused() {
    let key_a = key();
    let record = one_round(false, 1_000, 5_000, key_a);
    assert_eq!(
        due(
            &record.read(),
            &[network(b"public")],
            RoundTime {
                now: 500,
                maximum: 0
            }
        )
        .err(),
        Some(RoundRefusal::Malformed(
            ScheduleMalformed::RoundNotBeforeDeadline
        ))
    );
}
