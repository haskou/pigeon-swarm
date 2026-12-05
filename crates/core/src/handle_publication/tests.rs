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
    current: Option<&Published>,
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
    let current = published("alice", PublicationState::FindableByName);
    assert_eq!(
        plan_at(Some(&current), Some(NOW), &current, NOW),
        Ok(Plan::Unchanged)
    );
}

#[test]
fn leaving_state_three_withdraws_only_the_name_key() {
    let current = published("alice", PublicationState::FindableByName);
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
    let current = published("alice", PublicationState::FullHandleOnly);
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
        let current = published("alice", state);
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
    let current = published("alice", PublicationState::FindableByName);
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
    let current = published("alice", PublicationState::FullHandleOnly);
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
    let current = published("alice", PublicationState::FullHandleOnly);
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
    let current = published("alice", PublicationState::FullHandleOnly);
    let wanted = published("alice", PublicationState::FindableByName);
    assert!(plan_at(Some(&current), Some(NOW), &wanted, NOW).is_ok());
}

#[test]
fn a_new_name_after_unpublishing_is_still_a_rename() {
    let current = published("alice", PublicationState::NotPublished);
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
    let current = published("alice", PublicationState::NotPublished);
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
    use pigeon_crypto::handle::name::ReservedNames;
    use pigeon_crypto::identity_records::handle_entry::{
        HandleEntryContext, HandleEntryRules, VerifiedHandleEntry,
    };
    use pigeon_crypto::mothers;
    use pigeon_crypto::registration_id::RegistrationId;
    use pigeon_proto::identity_records::NetworkId;

    use super::*;

    #[test]
    fn a_signed_step_verifies_as_the_record_of_its_version_name_and_time() {
        let account = Account::for_device(
            crate::test_seed::from_provisioning(mothers::provisioning_a()).unwrap(),
            pigeon_crypto::device::DeviceId::new(1).unwrap(),
            RegistrationId::generate(),
        );
        let network = NetworkId::new(b"net".to_vec()).unwrap();
        let signed = sign_step(
            &account,
            &step(HandleKind::Entry, "alice", FULL),
            &network,
            4,
            NOW,
        )
        .unwrap();
        let rules = HandleEntryRules::new(
            ReservedNames::new(DEFAULT_RESERVED_HANDLE_NAMES).unwrap(),
            300,
        );
        let suffix = HandleSuffix::of(&account.account_id().unwrap());
        let key = HandleIndexKey::full_handle(&name("alice"), &suffix);
        let verified = VerifiedHandleEntry::verify(
            &signed,
            &rules,
            &HandleEntryContext {
                network_id: &network,
                received_under: &key,
                now: NOW,
            },
        )
        .unwrap();
        assert_eq!(verified.version(), 4);
        assert_eq!(verified.published_at(), NOW);
        assert_eq!(verified.kind(), HandleKind::Entry);
        assert_eq!(verified.account_id(), &account.account_id().unwrap());
    }

    #[test]
    fn a_withdrawal_is_signed_with_the_old_name() {
        let account = Account::for_device(
            crate::test_seed::from_provisioning(mothers::provisioning_b()).unwrap(),
            pigeon_crypto::device::DeviceId::new(1).unwrap(),
            RegistrationId::generate(),
        );
        let network = NetworkId::new(b"net".to_vec()).unwrap();
        let signed = sign_step(
            &account,
            &step(HandleKind::Withdrawal, "alice", NAME),
            &network,
            2,
            NOW,
        )
        .unwrap();
        let rules = HandleEntryRules::new(
            ReservedNames::new(DEFAULT_RESERVED_HANDLE_NAMES).unwrap(),
            300,
        );
        let key = HandleIndexKey::name(&name("alice"));
        let verified = VerifiedHandleEntry::verify(
            &signed,
            &rules,
            &HandleEntryContext {
                network_id: &network,
                received_under: &key,
                now: NOW,
            },
        )
        .unwrap();
        assert_eq!(verified.kind(), HandleKind::Withdrawal);
        assert_eq!(verified.name(), &name("alice"));
    }
}

mod after_a_step {
    use super::*;

    #[test]
    fn an_entry_under_both_keys_makes_the_name_findable() {
        let entry = step(
            HandleKind::Entry,
            "alice",
            IndexKeys {
                full_handle: true,
                name: true,
            },
        );
        assert_eq!(
            entry.after(None),
            published("alice", PublicationState::FindableByName)
        );
    }

    #[test]
    fn an_entry_adds_to_what_the_same_name_holds() {
        let held = published("alice", PublicationState::FullHandleOnly);
        assert_eq!(
            step(HandleKind::Entry, "alice", NAME).after(Some(&held)),
            published("alice", PublicationState::FindableByName)
        );
    }

    #[test]
    fn an_entry_of_another_name_starts_from_nothing() {
        let held = published("alice", PublicationState::FindableByName);
        assert_eq!(
            step(HandleKind::Entry, "alicia", FULL).after(Some(&held)),
            published("alicia", PublicationState::FullHandleOnly)
        );
    }

    #[test]
    fn a_withdrawal_of_the_name_key_leaves_the_full_handle_entry() {
        let held = published("alice", PublicationState::FindableByName);
        assert_eq!(
            step(HandleKind::Withdrawal, "alice", NAME).after(Some(&held)),
            published("alice", PublicationState::FullHandleOnly)
        );
    }

    #[test]
    fn a_withdrawal_of_every_key_leaves_the_name_unpublished() {
        let held = published("alice", PublicationState::FindableByName);
        let both = IndexKeys {
            full_handle: true,
            name: true,
        };
        assert_eq!(
            step(HandleKind::Withdrawal, "alice", both).after(Some(&held)),
            published("alice", PublicationState::NotPublished)
        );
    }

    #[test]
    fn a_name_key_alone_is_not_a_state() {
        assert_eq!(
            PublicationState::of_keys(NAME),
            PublicationState::NotPublished
        );
    }
}

#[test]
fn the_rename_interval_is_24_hours_in_seconds() {
    assert_eq!(RENAME_INTERVAL_SECONDS, 86_400);
}
