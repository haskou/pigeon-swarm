// SPDX-License-Identifier: AGPL-3.0-only
//! One test per rule of the publication verdicts (spec 3.6.4 and 3.6.5).

use pigeon_proto::directory::handle_limits::DEFAULT_RESERVED_HANDLE_NAMES;

use super::*;

const NOW: u64 = 1_800_000_000;

fn name(text: &str) -> HandleName {
    HandleName::from_canonical(text.as_bytes()).expect("canonical name")
}

fn published(text: &str, state: PublicationState) -> Published {
    Published {
        name: name(text),
        state,
    }
}

/// The name `text` whose choice is `state`, held under exactly the keys of that choice.
fn settled(text: &str, state: PublicationState) -> HeldName {
    row(text, state, state.keys())
}

fn row(text: &str, choice: PublicationState, held: IndexKeys) -> HeldName {
    HeldName::new(name(text), choice, held).expect("one of the eight rows")
}

fn reserved() -> ReservedNames {
    ReservedNames::new(DEFAULT_RESERVED_HANDLE_NAMES).expect("default list")
}

fn step(kind: HandleKind, text: &str, keys: IndexKeys) -> HandleStep {
    HandleStep {
        kind,
        name: name(text),
        keys,
    }
}

const FULL: IndexKeys = IndexKeys {
    full_handle: true,
    name: false,
};
const NAME: IndexKeys = IndexKeys {
    full_handle: false,
    name: true,
};
const BOTH: IndexKeys = IndexKeys {
    full_handle: true,
    name: true,
};

fn plan_at(
    current: Option<&HeldName>,
    named_at: Option<u64>,
    wanted: &Published,
    now: u64,
) -> Result<Plan, PublicationRefusal> {
    plan(current, named_at, wanted, &reserved(), now)
}

#[test]
fn the_default_state_of_a_network_is_not_published() {
    assert_eq!(PublicationState::default(), PublicationState::NotPublished);
}

#[test]
fn each_state_writes_the_keys_of_the_design() {
    assert_eq!(PublicationState::NotPublished.keys(), IndexKeys::NONE);
    assert_eq!(PublicationState::FullHandleOnly.keys(), FULL);
    assert_eq!(PublicationState::FindableByName.keys(), BOTH);
}

#[test]
fn the_kinds_of_a_key_set_list_the_full_handle_key_first() {
    assert_eq!(BOTH.kinds(), [IndexKind::FullHandle, IndexKind::Name]);
    assert_eq!(NAME.kinds(), [IndexKind::Name]);
    assert_eq!(IndexKeys::NONE.kinds().len(), 0);
}

#[test]
fn the_set_of_one_kind_holds_its_key_and_no_other() {
    for (kind, keys) in [(IndexKind::FullHandle, FULL), (IndexKind::Name, NAME)] {
        assert_eq!(IndexKeys::only(kind), keys, "{kind:?}");
        assert_eq!(IndexKeys::only(kind).kinds(), [kind]);
    }
}

#[test]
fn an_entry_introduces_a_name_that_is_not_the_held_one_and_a_withdrawal_introduces_none() {
    let alice = settled("alice", PublicationState::FullHandleOnly);
    let withdrawn = row("alice", PublicationState::NotPublished, IndexKeys::NONE);
    for (kind, text, before, introduces) in [
        (HandleKind::Entry, "alice", None, true),
        (HandleKind::Entry, "bobby", Some(&alice), true),
        (HandleKind::Entry, "bobby", Some(&withdrawn), true),
        (HandleKind::Entry, "alice", Some(&alice), false),
        (HandleKind::Entry, "alice", Some(&withdrawn), false),
        (HandleKind::Withdrawal, "alice", Some(&alice), false),
        (HandleKind::Withdrawal, "bobby", Some(&alice), false),
        (HandleKind::Withdrawal, "alice", None, false),
    ] {
        assert_eq!(
            step(kind, text, FULL).introduces_name(before),
            introduces,
            "{kind:?} of {text} after {before:?}"
        );
    }
}

#[test]
fn the_next_rename_opens_24_hours_after_the_name_and_without_a_time_nothing_limits_it() {
    for (named_at, opens_at) in [
        (None, None),
        (Some(0), Some(86_400)),
        (Some(NOW), Some(NOW + 86_400)),
        (Some(u64::MAX - 1), Some(u64::MAX)),
    ] {
        assert_eq!(next_rename(named_at), opens_at, "{named_at:?}");
    }
}

#[test]
fn a_first_name_is_never_limited() {
    assert_eq!(rename_allowed(None, NOW), Ok(()));
}

#[test]
fn a_rename_one_second_short_of_24_hours_is_refused_with_the_time_it_opens() {
    let named_at = NOW - (RENAME_INTERVAL_SECONDS - 1);
    assert_eq!(
        rename_allowed(Some(named_at), NOW),
        Err(PublicationRefusal::RenameTooSoon {
            available_at: NOW + 1
        })
    );
}

#[test]
fn a_rename_at_exactly_24_hours_is_allowed() {
    assert_eq!(
        rename_allowed(Some(NOW - RENAME_INTERVAL_SECONDS), NOW),
        Ok(())
    );
}

#[test]
fn a_clock_before_the_current_name_counts_as_too_early_and_never_overflows() {
    assert!(rename_allowed(Some(NOW + 5), NOW).is_err());
    assert_eq!(
        rename_allowed(Some(u64::MAX), NOW),
        Err(PublicationRefusal::RenameTooSoon {
            available_at: u64::MAX
        })
    );
}

#[test]
fn a_network_with_no_name_and_state_one_writes_nothing() {
    let wanted = published("alice", PublicationState::NotPublished);
    assert_eq!(plan_at(None, None, &wanted, NOW), Ok(Plan::Unchanged));
}

#[test]
fn the_first_publication_writes_an_entry_under_the_keys_of_its_state() {
    for (state, keys) in [
        (PublicationState::FullHandleOnly, FULL),
        (PublicationState::FindableByName, BOTH),
    ] {
        assert_eq!(
            plan_at(None, None, &published("alice", state), NOW),
            Ok(Plan::Steps(vec![step(HandleKind::Entry, "alice", keys)]))
        );
    }
}

#[test]
fn repeating_the_current_choice_writes_nothing() {
    let current = settled("alice", PublicationState::FindableByName);
    let wanted = published("alice", PublicationState::FindableByName);
    assert_eq!(
        plan_at(Some(&current), Some(NOW), &wanted, NOW),
        Ok(Plan::Unchanged)
    );
}

#[test]
fn leaving_state_three_withdraws_only_the_name_key() {
    let current = settled("alice", PublicationState::FindableByName);
    let wanted = published("alice", PublicationState::FullHandleOnly);
    assert_eq!(
        plan_at(Some(&current), Some(NOW), &wanted, NOW),
        Ok(Plan::Steps(vec![step(
            HandleKind::Withdrawal,
            "alice",
            NAME
        )]))
    );
}

#[test]
fn entering_state_three_adds_only_the_name_key() {
    let current = settled("alice", PublicationState::FullHandleOnly);
    let wanted = published("alice", PublicationState::FindableByName);
    assert_eq!(
        plan_at(Some(&current), Some(NOW), &wanted, NOW),
        Ok(Plan::Steps(vec![step(HandleKind::Entry, "alice", NAME)]))
    );
}

#[test]
fn unpublishing_withdraws_the_name_under_every_key_it_holds() {
    for (state, keys) in [
        (PublicationState::FullHandleOnly, FULL),
        (PublicationState::FindableByName, BOTH),
    ] {
        let current = settled("alice", state);
        let wanted = published("alice", PublicationState::NotPublished);
        assert_eq!(
            plan_at(Some(&current), Some(NOW), &wanted, NOW),
            Ok(Plan::Steps(vec![step(
                HandleKind::Withdrawal,
                "alice",
                keys
            )]))
        );
    }
}

#[test]
fn a_rename_withdraws_the_old_name_under_its_keys_then_publishes_the_new_name() {
    let current = settled("alice", PublicationState::FindableByName);
    let wanted = published("bob", PublicationState::FullHandleOnly);
    let later = NOW + RENAME_INTERVAL_SECONDS;
    assert_eq!(
        plan_at(Some(&current), Some(NOW), &wanted, later),
        Ok(Plan::Steps(vec![
            step(HandleKind::Withdrawal, "alice", BOTH),
            step(HandleKind::Entry, "bob", FULL),
        ]))
    );
}

#[test]
fn the_old_name_key_is_withdrawn_only_if_the_old_entry_was_findable_by_name() {
    let current = settled("alice", PublicationState::FullHandleOnly);
    let wanted = published("bob", PublicationState::FindableByName);
    assert_eq!(
        plan_at(
            Some(&current),
            Some(NOW),
            &wanted,
            NOW + RENAME_INTERVAL_SECONDS
        ),
        Ok(Plan::Steps(vec![
            step(HandleKind::Withdrawal, "alice", FULL),
            step(HandleKind::Entry, "bob", BOTH),
        ]))
    );
}

#[test]
fn a_rename_inside_the_interval_is_refused_and_writes_nothing() {
    let current = settled("alice", PublicationState::FullHandleOnly);
    let wanted = published("bob", PublicationState::FullHandleOnly);
    assert_eq!(
        plan_at(
            Some(&current),
            Some(NOW),
            &wanted,
            NOW + RENAME_INTERVAL_SECONDS - 1
        ),
        Err(PublicationRefusal::RenameTooSoon {
            available_at: NOW + RENAME_INTERVAL_SECONDS
        })
    );
}

#[test]
fn a_state_change_of_the_same_name_is_not_a_rename() {
    let current = settled("alice", PublicationState::FullHandleOnly);
    let wanted = published("alice", PublicationState::FindableByName);
    assert!(plan_at(Some(&current), Some(NOW), &wanted, NOW).is_ok());
}

#[test]
fn a_new_name_after_unpublishing_is_still_a_rename() {
    let current = settled("alice", PublicationState::NotPublished);
    let wanted = published("bob", PublicationState::FullHandleOnly);
    assert!(matches!(
        plan_at(Some(&current), Some(NOW), &wanted, NOW + 60),
        Err(PublicationRefusal::RenameTooSoon { .. })
    ));
    assert_eq!(
        plan_at(
            Some(&current),
            Some(NOW),
            &wanted,
            NOW + RENAME_INTERVAL_SECONDS
        ),
        Ok(Plan::Steps(vec![step(HandleKind::Entry, "bob", FULL)]))
    );
}

#[test]
fn choosing_a_new_name_in_state_one_publishes_nothing_and_is_not_limited() {
    let current = settled("alice", PublicationState::NotPublished);
    let wanted = published("bob", PublicationState::NotPublished);
    assert_eq!(
        plan_at(Some(&current), Some(NOW), &wanted, NOW),
        Ok(Plan::Unchanged)
    );
}

#[test]
fn every_reserved_name_is_refused_when_it_would_be_published() {
    for text in DEFAULT_RESERVED_HANDLE_NAMES {
        let wanted = published(text, PublicationState::FullHandleOnly);
        assert_eq!(
            plan_at(None, None, &wanted, NOW),
            Err(PublicationRefusal::ReservedName),
            "{text}"
        );
    }
}

#[test]
fn a_reserved_name_in_state_one_publishes_nothing() {
    let wanted = published("admin", PublicationState::NotPublished);
    assert_eq!(plan_at(None, None, &wanted, NOW), Ok(Plan::Unchanged));
}

mod signing {
    use pigeon_crypto::handle::index_key::{HandleIndexKey, HandleSuffix};
    use pigeon_crypto::identity_records::handle_entry::{
        HandleEntryContext, HandleEntryError, HandleEntryRules, VerifiedHandleEntry,
    };
    use pigeon_crypto::mothers;
    use pigeon_crypto::registration_id::RegistrationId;

    use super::*;

    fn account() -> Account {
        Account::for_device(
            crate::test_seed::from_provisioning(mothers::provisioning_a()).unwrap(),
            pigeon_crypto::device::DeviceId::new(1).unwrap(),
            RegistrationId::generate(),
        )
    }

    fn network() -> NetworkId {
        NetworkId::new(b"net".to_vec()).unwrap()
    }

    /// What a reader of the index `index` makes of `record` under the key of `alice` of `account`.
    fn read_under(
        account: &Account,
        index: IndexKind,
        record: &[u8],
    ) -> Result<VerifiedHandleEntry, HandleEntryError> {
        let key = match index {
            IndexKind::FullHandle => HandleIndexKey::full_handle(
                &name("alice"),
                &HandleSuffix::of(&account.account_id().unwrap()),
            ),
            IndexKind::Name => HandleIndexKey::name(&name("alice")),
        };
        let context = HandleEntryContext {
            network_id: &network(),
            received_under: &key,
            now: NOW,
        };
        VerifiedHandleEntry::verify(record, &HandleEntryRules::new(reserved(), 300), &context)
    }

    /// Entry and withdrawal, each for the key sets a step can have: one record per key, the
    /// full-handle key first, all of one version and one time.
    #[test]
    fn a_step_signs_one_record_per_key_with_one_version_and_one_time() {
        let account = account();
        for kind in [HandleKind::Entry, HandleKind::Withdrawal] {
            for keys in [FULL, NAME, BOTH] {
                let case = format!("{kind:?} under {keys:?}");
                let signed =
                    sign_step(&account, &step(kind, "alice", keys), &network(), 4, NOW).unwrap();

                assert_eq!(signed.len(), keys.kinds().len(), "{case}");
                for (record, index) in signed.iter().zip(keys.kinds()) {
                    let verified = read_under(&account, index, record)
                        .unwrap_or_else(|refusal| panic!("{case} for {index:?}: {refusal:?}"));
                    assert_eq!(
                        (
                            verified.kind(),
                            verified.name(),
                            verified.version(),
                            verified.published_at()
                        ),
                        (kind, &name("alice"), 4, NOW),
                        "{case}"
                    );
                    assert_eq!(verified.account_id(), &account.account_id().unwrap());
                }
            }
        }
    }

    #[test]
    fn a_step_under_no_key_signs_nothing() {
        let nothing = step(HandleKind::Entry, "alice", IndexKeys::NONE);
        let signed = sign_step(&account(), &nothing, &network(), 1, NOW).unwrap();
        assert_eq!(signed, Vec::<Vec<u8>>::new());
    }
}

mod after_a_step {
    use super::*;

    #[test]
    fn an_entry_under_both_keys_makes_the_name_findable() {
        assert_eq!(
            step(HandleKind::Entry, "alice", BOTH).after(None),
            settled("alice", PublicationState::FindableByName)
        );
    }

    #[test]
    fn an_entry_adds_to_what_the_same_name_holds() {
        let held = settled("alice", PublicationState::FullHandleOnly);
        assert_eq!(
            step(HandleKind::Entry, "alice", NAME).after(Some(&held)),
            settled("alice", PublicationState::FindableByName)
        );
    }

    #[test]
    fn an_entry_of_another_name_starts_from_nothing() {
        let held = settled("alice", PublicationState::FindableByName);
        assert_eq!(
            step(HandleKind::Entry, "alicia", FULL).after(Some(&held)),
            settled("alicia", PublicationState::FullHandleOnly)
        );
    }

    #[test]
    fn a_withdrawal_moves_the_choice_and_leaves_what_is_held() {
        use PublicationState::{FindableByName, FullHandleOnly, NotPublished};
        for (choice, held, keys, left) in [
            (FullHandleOnly, FULL, FULL, NotPublished),
            (FindableByName, BOTH, NAME, FullHandleOnly),
            (FindableByName, BOTH, BOTH, NotPublished),
            (FindableByName, NAME, NAME, NotPublished),
            (FullHandleOnly, BOTH, BOTH, NotPublished),
            (FullHandleOnly, BOTH, NAME, FullHandleOnly),
            (NotPublished, BOTH, BOTH, NotPublished),
            // The name key alone is no choice.
            (FindableByName, BOTH, FULL, NotPublished),
        ] {
            assert_eq!(
                step(HandleKind::Withdrawal, "alice", keys)
                    .after(Some(&row("alice", choice, held))),
                row("alice", left, held),
                "{choice:?} {held:?} without {keys:?}"
            );
        }
    }

    #[test]
    fn a_settled_withdrawal_and_a_refused_entry_take_the_key_out_of_both() {
        use PublicationState::{FindableByName, FullHandleOnly, NotPublished};
        for (choice, held, key, left, still) in [
            (NotPublished, BOTH, FULL, NotPublished, NAME),
            (NotPublished, NAME, NAME, NotPublished, IndexKeys::NONE),
            (FullHandleOnly, BOTH, NAME, FullHandleOnly, FULL),
            (FindableByName, BOTH, NAME, FullHandleOnly, FULL),
            (FindableByName, BOTH, FULL, FindableByName, NAME),
            (FullHandleOnly, FULL, FULL, NotPublished, IndexKeys::NONE),
        ] {
            assert_eq!(
                row("alice", choice, held).without(key),
                row("alice", left, still),
                "{choice:?} {held:?} without {key:?}"
            );
        }
    }
}

/// The rows of the choice and the held keys, with how people may find the name and the held keys
/// the person wants. The other four pairs of the twelve cannot be built.
#[test]
fn a_name_is_held_in_eight_rows_and_no_other() {
    use PublicationState::{FindableByName, FullHandleOnly, NotPublished};
    let rows = [
        (NotPublished, IndexKeys::NONE, NotPublished, IndexKeys::NONE),
        (FullHandleOnly, FULL, FullHandleOnly, FULL),
        (FindableByName, BOTH, FindableByName, BOTH),
        (FindableByName, NAME, FindableByName, NAME),
        (NotPublished, FULL, FullHandleOnly, IndexKeys::NONE),
        (NotPublished, NAME, FindableByName, IndexKeys::NONE),
        (NotPublished, BOTH, FindableByName, IndexKeys::NONE),
        (FullHandleOnly, BOTH, FindableByName, FULL),
    ];
    let mut built = 0;
    for choice in [NotPublished, FullHandleOnly, FindableByName] {
        for keys in [IndexKeys::NONE, FULL, NAME, BOTH] {
            let held = HeldName::new(name("alice"), choice, keys);
            let expected = rows.iter().find(|row| (row.0, row.1) == (choice, keys));
            assert_eq!(held.is_some(), expected.is_some(), "{choice:?} {keys:?}");
            let (Some(held), Some((_, _, found, wanted))) = (held, expected) else {
                continue;
            };
            built += 1;
            assert_eq!((held.choice(), held.held()), (choice, keys));
            assert_eq!(held.name(), &name("alice"));
            assert_eq!(held.found(), *found, "{choice:?} {keys:?}");
            assert_eq!(held.wanted(), *wanted, "{choice:?} {keys:?}");
            assert_eq!(
                held.unwanted(),
                keys.without(*wanted),
                "{choice:?} {keys:?}"
            );
        }
    }
    assert_eq!(built, 8);
}

#[test]
fn an_entry_over_a_key_still_held_goes_under_every_wanted_key() {
    use PublicationState::{FindableByName, FullHandleOnly, NotPublished};
    for (choice, held, wanted, keys) in [
        (NotPublished, FULL, FullHandleOnly, FULL),
        (NotPublished, FULL, FindableByName, BOTH),
        (NotPublished, NAME, FindableByName, BOTH),
        (NotPublished, BOTH, FindableByName, BOTH),
        (FullHandleOnly, BOTH, FindableByName, BOTH),
        // Nothing was withdrawn here: only the missing key.
        (FindableByName, NAME, FindableByName, FULL),
    ] {
        let current = row("alice", choice, held);
        let entry = step(HandleKind::Entry, "alice", keys);
        assert_eq!(
            plan_at(Some(&current), Some(NOW), &published("alice", wanted), NOW),
            Ok(Plan::Steps(vec![entry.clone()])),
            "{choice:?} {held:?} to {wanted:?}"
        );
        assert_eq!(
            entry.after(Some(&current)),
            settled("alice", wanted),
            "{choice:?} {held:?} to {wanted:?}"
        );
    }
}

#[test]
fn what_a_choice_takes_back_is_one_withdrawal_and_a_rename_takes_nothing_back_here() {
    use PublicationState::{FindableByName, FullHandleOnly, NotPublished};
    let by_name = settled("alice", FindableByName);
    for (current, wanted, keys) in [
        (&by_name, published("alice", NotPublished), Some(BOTH)),
        (&by_name, published("bob", NotPublished), Some(BOTH)),
        (&by_name, published("alice", FullHandleOnly), Some(NAME)),
        (&by_name, published("alice", FindableByName), None),
        (&by_name, published("bob", FullHandleOnly), None),
        (
            &settled("alice", NotPublished),
            published("alice", NotPublished),
            None,
        ),
        // A withdrawal that a newer record stopped is asked again.
        (
            &row("alice", FullHandleOnly, BOTH),
            published("alice", FullHandleOnly),
            Some(NAME),
        ),
    ] {
        assert_eq!(
            plan_withdrawal(Some(current), &wanted),
            keys.map(|keys| step(HandleKind::Withdrawal, "alice", keys)),
            "{current:?} to {wanted:?}"
        );
    }
    assert_eq!(
        plan_withdrawal(None, &published("alice", NotPublished)),
        None
    );
}

#[test]
fn the_rename_interval_is_24_hours_in_seconds() {
    assert_eq!(RENAME_INTERVAL_SECONDS, 86_400);
}
