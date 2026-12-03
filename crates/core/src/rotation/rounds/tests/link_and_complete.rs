// SPDX-License-Identifier: AGPL-3.0-only
//! The link and the completion of a sealed round (spec section 4.5.7, rows W5 and W9): decided
//! against the record read in their own transaction, so a handle whose seal was not stored, or a
//! round that is completed already, is refused.

use super::*;

/// A record with one sealed round for `key`, and its handle.
fn sealed_round(key: DeviceAuthPublicKey) -> (Record, DueRound) {
    let public = network(b"public");
    let mut record = Record::of(vec![(
        public.clone(),
        schedule(&[], vec![parts(1_000, 5_000, false, &[key])]),
    )]);
    let handle = due_at(&mut record, &[public], 5_000).remove(0);
    (record, handle)
}

#[test]
fn a_link_is_stored_with_the_round_and_comes_back_with_the_next_due_call() {
    let key_a = key();
    let (mut record, handle) = sealed_round(key_a);
    let verdict = link(&record.read(), &handle, MIN_LINKED_VERSION).unwrap();
    assert_eq!(verdict.transition(), Transition::Link);
    assert_eq!(
        verdict.subjects().collect::<Vec<_>>(),
        vec![handle.network()]
    );
    record.apply(verdict);
    assert_eq!(
        record.schedule(b"public").rounds(),
        [Round::from(linked(
            1_000,
            5_000,
            MIN_LINKED_VERSION,
            &[key_a]
        ))]
    );
    let again = due_at(&mut record, &[network(b"public")], 6_000);
    assert_eq!(again[0].rotated_version(), Some(MIN_LINKED_VERSION));
    assert_eq!(
        handle.rotated_version(),
        None,
        "the handle holds the link of its call"
    );
}

#[test]
fn a_second_link_of_the_same_round_is_refused_and_the_first_stays() {
    let (mut record, handle) = sealed_round(key());
    record.apply(link(&record.read(), &handle, 3).unwrap());
    for version in [3, 4] {
        assert_eq!(
            link(&record.read(), &handle, version).err(),
            Some(RoundRefusal::LinkRefused),
            "version {version}"
        );
    }
}

#[test]
fn a_version_below_the_least_is_not_a_link() {
    let (record, handle) = sealed_round(key());
    for version in [0, 1] {
        assert_eq!(
            link(&record.read(), &handle, version).err(),
            Some(RoundRefusal::LinkRefused),
            "version {version}"
        );
    }
    assert!(link(&record.read(), &handle, MIN_LINKED_VERSION).is_ok());
}

#[test]
fn a_handle_whose_seal_was_not_stored_is_refused_by_link_and_by_complete() {
    let key_a = key();
    let public = network(b"public");
    let record = Record::of(vec![(
        public.clone(),
        schedule(&[], vec![parts(1_000, 5_000, false, &[key_a])]),
    )]);
    let (sealing, mut handles) = due(
        &record.read(),
        &[public],
        RoundTime {
            now: 5_000,
            maximum: MAXIMUM,
        },
    )
    .unwrap();
    drop(sealing);
    let handle = handles.remove(0);
    assert_eq!(
        link(&record.read(), &handle, 3).err(),
        Some(RoundRefusal::Unknown)
    );
    assert_eq!(
        complete(&record.read(), handle).err(),
        Some(RoundRefusal::Unknown)
    );
}

#[test]
fn a_handle_of_a_mailbox_the_record_does_not_hold_is_refused() {
    let (_, handle) = sealed_round(key());
    let record = Record::absent();
    assert_eq!(
        link(&record.read(), &handle, 3).err(),
        Some(RoundRefusal::Unknown)
    );
    assert_eq!(
        complete(&record.read(), handle).err(),
        Some(RoundRefusal::Unknown)
    );
}

#[test]
fn completing_the_first_round_leaves_the_second_pending() {
    let (first, second, earlier) = (key(), key(), key());
    let public = network(b"public");
    let mut record = Record::of(vec![(
        public.clone(),
        schedule(
            &[earlier],
            vec![parts(1, 2, true, &[first]), parts(3, 9, false, &[second])],
        ),
    )]);
    let mut handles = due_at(&mut record, &[public], 3);
    assert_eq!(handles.len(), 1, "only the first round is due");
    let verdict = complete(&record.read(), handles.remove(0)).unwrap();
    assert_eq!(verdict.transition(), Transition::Complete);
    record.apply(verdict);
    let done = record.schedule(b"public");
    assert!(done.is_rotated_for(&first) && done.is_rotated_for(&earlier));
    assert!(!done.is_rotated_for(&second));
    assert_eq!(done.rounds(), [round(3, 9, false, &[second])]);
}

#[test]
fn completing_a_linked_round_removes_the_round_and_its_link() {
    let key_a = key();
    let (mut record, handle) = sealed_round(key_a);
    record.apply(link(&record.read(), &handle, 4).unwrap());
    let linked_handle = due_at(&mut record, &[network(b"public")], 6_000).remove(0);
    record.apply(complete(&record.read(), linked_handle).unwrap());
    let done = record.schedule(b"public");
    assert_eq!(done.rounds().len(), 0);
    assert!(done.is_rotated_for(&key_a));
}

#[test]
fn a_round_that_is_completed_already_cannot_be_completed_or_linked_again() {
    let (mut record, handle) = sealed_round(key());
    let twin = due_at(&mut record, &[network(b"public")], 6_000).remove(0);
    record.apply(complete(&record.read(), handle).unwrap());
    assert_eq!(
        link(&record.read(), &twin, 3).err(),
        Some(RoundRefusal::Unknown)
    );
    assert_eq!(
        complete(&record.read(), twin).err(),
        Some(RoundRefusal::Unknown)
    );
}

#[test]
fn a_handle_covers_exactly_the_keys_of_its_round() {
    let (first, other) = (key(), key());
    let public = network(b"public");
    let mut record = Record::of(vec![(
        public.clone(),
        schedule(&[], vec![parts(1, 2, false, &[first])]),
    )]);
    let handle = due_at(&mut record, std::slice::from_ref(&public), 2).remove(0);
    // The same mailbox now holds a round of other keys, so the handle matches none.
    let changed = Record::of(vec![(
        public,
        schedule(&[], vec![parts(1, 2, true, &[first, other])]),
    )]);
    assert_eq!(
        complete(&changed.read(), handle).err(),
        Some(RoundRefusal::Unknown)
    );
}
