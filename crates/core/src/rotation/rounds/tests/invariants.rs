// SPDX-License-Identifier: AGPL-3.0-only
//! The invariants of a schedule, the one home of them: `MailboxSchedule::from_parts` accepts what
//! a writer produces and refuses every other schedule with the error of the first failing check.

use super::*;

fn from_parts(
    rotated_for: &[DeviceAuthPublicKey],
    rounds: Vec<RoundParts>,
) -> Result<MailboxSchedule, ScheduleMalformed> {
    MailboxSchedule::from_parts(set_of(rotated_for), rounds)
}

#[test]
fn a_schedule_holds_what_it_was_made_of() {
    let (earlier, first, second) = (key(), key(), key());
    let made = from_parts(
        &[earlier],
        vec![linked(1, 2, 7, &[first]), parts(3, 9, false, &[second])],
    )
    .unwrap();
    assert_eq!(made.rotated_for().collect::<Vec<_>>(), vec![&earlier]);
    assert!(made.is_rotated_for(&earlier) && !made.is_rotated_for(&first));
    assert_eq!(
        made.rounds(),
        [
            Round::from(linked(1, 2, 7, &[first])),
            round(3, 9, false, &[second])
        ]
    );
    assert_eq!(made.key_count(), 3);
}

#[test]
fn a_round_reads_back_every_field_it_was_made_of() {
    let (first, second) = (key(), key());
    let made = from_parts(
        &[],
        vec![linked(11, 29, 7, &[first]), parts(31, 47, false, &[second])],
    )
    .unwrap();
    let [sealed, open] = made.rounds() else {
        panic!("two rounds");
    };
    assert_eq!(
        (
            sealed.written_at(),
            sealed.deadline(),
            sealed.is_sealed(),
            sealed.rotated_version()
        ),
        (11, 29, true, Some(7))
    );
    assert_eq!(
        (
            open.written_at(),
            open.deadline(),
            open.is_sealed(),
            open.rotated_version()
        ),
        (31, 47, false, None)
    );
    assert_eq!(sealed.keys().collect::<Vec<_>>(), vec![&first]);
    assert_eq!(open.keys().collect::<Vec<_>>(), vec![&second]);
}

#[test]
fn a_schedule_of_rotated_for_keys_only_and_one_of_rounds_only_are_lawful() {
    let (first, second) = (key(), key());
    assert!(from_parts(&[first], vec![]).is_ok());
    assert!(from_parts(&[], vec![parts(1, 2, false, &[second])]).is_ok());
}

#[test]
fn a_schedule_with_no_key_and_no_round_is_refused() {
    assert_eq!(from_parts(&[], vec![]), Err(ScheduleMalformed::Empty));
}

#[test]
fn a_schedule_of_the_most_keys_is_lawful_and_one_over_is_refused() {
    let keys = sorted_keys(MAX_DEVICE_ENTRIES + 1);
    let room = MAX_DEVICE_ENTRIES - 1;
    assert!(from_parts(&keys[..1], vec![parts(1, 2, false, &keys[1..=room])]).is_ok());
    assert_eq!(
        from_parts(&keys[..1], vec![parts(1, 2, false, &keys[1..])]),
        Err(ScheduleMalformed::TooManyKeys),
        "the rotated-for keys and the keys of the rounds count together"
    );
}

#[test]
fn a_round_with_no_key_is_refused() {
    assert_eq!(
        from_parts(&[key()], vec![parts(1, 2, false, &[])]),
        Err(ScheduleMalformed::RoundWithoutKeys)
    );
}

#[test]
fn a_round_written_at_or_after_its_deadline_is_refused() {
    let first = key();
    assert!(from_parts(&[], vec![parts(1, 2, false, &[first])]).is_ok());
    for (written_at, deadline) in [(2, 2), (3, 2)] {
        assert_eq!(
            from_parts(&[], vec![parts(written_at, deadline, false, &[first])]),
            Err(ScheduleMalformed::RoundNotBeforeDeadline),
            "written at {written_at}, due {deadline}"
        );
    }
}

#[test]
fn a_link_is_lawful_only_on_a_sealed_round_at_the_least_version_or_later() {
    let first = key();
    assert!(from_parts(&[], vec![linked(1, 2, MIN_LINKED_VERSION, &[first])]).is_ok());
    for version in [0, MIN_LINKED_VERSION - 1] {
        assert_eq!(
            from_parts(&[], vec![linked(1, 2, version, &[first])]),
            Err(ScheduleMalformed::UnlawfulLink),
            "version {version}"
        );
    }
    let unsealed = RoundParts {
        sealed: false,
        ..linked(1, 2, MIN_LINKED_VERSION, &[first])
    };
    assert_eq!(
        from_parts(&[], vec![unsealed]),
        Err(ScheduleMalformed::UnlawfulLink),
        "linked and not sealed"
    );
}

#[test]
fn only_the_last_round_of_a_mailbox_may_be_open() {
    let (first, second, third) = (key(), key(), key());
    assert!(
        from_parts(
            &[],
            vec![parts(1, 2, true, &[first]), parts(3, 9, false, &[second])]
        )
        .is_ok()
    );
    assert_eq!(
        from_parts(
            &[],
            vec![parts(1, 2, false, &[first]), parts(3, 9, false, &[second])]
        ),
        Err(ScheduleMalformed::RoundAfterOpenRound)
    );
    assert_eq!(
        from_parts(
            &[],
            vec![
                parts(1, 2, true, &[first]),
                parts(3, 9, false, &[second]),
                parts(4, 9, false, &[third]),
            ]
        ),
        Err(ScheduleMalformed::RoundAfterOpenRound)
    );
}

#[test]
fn rounds_that_go_back_in_time_are_refused_and_rounds_of_the_same_second_are_lawful() {
    let (first, second) = (key(), key());
    for (earlier, later, lawful) in [(5, 5, true), (5, 6, true), (5, 4, false)] {
        let outcome = from_parts(
            &[],
            vec![
                parts(earlier, 90, true, &[first]),
                parts(later, 99, false, &[second]),
            ],
        );
        assert_eq!(
            outcome.is_ok(),
            lawful,
            "written at {earlier} then at {later}"
        );
        if !lawful {
            assert_eq!(outcome, Err(ScheduleMalformed::RoundsOutOfOrder));
        }
    }
}

#[test]
fn a_key_held_twice_is_refused_in_the_rotated_for_set_and_a_round_and_in_two_rounds() {
    let (shared, other) = (key(), key());
    assert_eq!(
        from_parts(&[shared], vec![parts(1, 2, false, &[shared])]),
        Err(ScheduleMalformed::KeyHeldTwice)
    );
    assert_eq!(
        from_parts(
            &[],
            vec![
                parts(1, 2, true, &[shared, other]),
                parts(3, 9, false, &[shared])
            ]
        ),
        Err(ScheduleMalformed::KeyHeldTwice)
    );
}

#[test]
fn a_key_filed_under_other_bytes_is_refused_in_the_rotated_for_set_and_in_a_round() {
    let (first, second) = (key(), key());
    let misfiled: KeySet = [(second.serialize(), first)].into();
    assert_eq!(
        MailboxSchedule::from_parts(misfiled.clone(), vec![]),
        Err(ScheduleMalformed::KeyFiledUnderOtherBytes)
    );
    let round = RoundParts {
        keys: misfiled,
        ..parts(1, 2, false, &[])
    };
    assert_eq!(
        MailboxSchedule::from_parts(KeySet::new(), vec![round]),
        Err(ScheduleMalformed::KeyFiledUnderOtherBytes)
    );
}

#[test]
fn the_checks_run_cheap_first() {
    // Over the cap, with a round that holds no key and a key held twice: the count answers.
    let keys = sorted_keys(MAX_DEVICE_ENTRIES + 1);
    assert_eq!(
        from_parts(&keys[..], vec![parts(2, 1, false, &[])]),
        Err(ScheduleMalformed::TooManyKeys)
    );
    // A round that holds no key, written after its deadline and held twice: the key answers.
    let shared = key();
    assert_eq!(
        from_parts(&[shared], vec![parts(2, 1, false, &[])]),
        Err(ScheduleMalformed::RoundWithoutKeys)
    );
    assert_eq!(
        from_parts(&[shared], vec![parts(2, 1, false, &[shared])]),
        Err(ScheduleMalformed::RoundNotBeforeDeadline)
    );
}

#[test]
fn a_refusal_names_its_cause_and_a_full_schedule_is_the_full_refusal() {
    assert_eq!(
        RoundRefusal::from(ScheduleMalformed::TooManyKeys),
        RoundRefusal::Full
    );
    assert_eq!(
        RoundRefusal::from(ScheduleMalformed::KeyHeldTwice),
        RoundRefusal::Malformed(ScheduleMalformed::KeyHeldTwice)
    );
}
