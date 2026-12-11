// SPDX-License-Identifier: AGPL-3.0-only
//! The platform capability query of the first-run screen (ADR 0008 sections 2.3
//! rule 3 and 2.9 rule 1): the password rule, the tier the selection gives and
//! whether the no-password mode is offered, through the real selection over the
//! counting store, and against what a real creation then does.

use super::*;
use crate::profile::environment::ProfileEnvironment;
use crate::profile::{PasswordRule, ProtectionOffer, TierOffer};

const REASONS: [TemporaryReason; 3] = [
    TemporaryReason::StoreLocked,
    TemporaryReason::ServiceUnavailable,
    TemporaryReason::Unclassified,
];

/// Every answer of the T1 store, with the tier offer it must give.
fn answers() -> Vec<(Availability, TierOffer)> {
    let mut table = vec![
        (
            Availability::Present,
            TierOffer::Selected(ProtectionLevel::SystemLogin),
        ),
        (
            Availability::Absent,
            TierOffer::Selected(ProtectionLevel::PasswordOnly),
        ),
    ];
    table.extend(
        REASONS
            .into_iter()
            .map(|reason| (Availability::Temporary(reason), TierOffer::Retry)),
    );
    table
}

/// The offer under `choice`; the environment is made under the store, which it takes
/// from the thread when it is made.
fn offer_choosing_on(store: &CountingKeyStore, choice: FirstRunChoice) -> ProtectionOffer {
    with_key_store(store, || {
        let environment = ProfileEnvironment::for_open().with_first_run_choice(choice);
        Profile::protection_offer_in(&environment)
    })
    .unwrap()
}

fn offer_on(store: &CountingKeyStore) -> ProtectionOffer {
    offer_choosing_on(store, FirstRunChoice::FollowSelection)
}

#[test]
fn the_password_rule_is_the_rule_of_this_build() {
    let store = CountingKeyStore::new(Script::present());

    let offer = offer_on(&store);

    assert_eq!(offer.password_rule(), PasswordRule::CURRENT);
}

#[test]
fn no_password_is_not_offered_whatever_the_store_answers() {
    for (availability, _) in answers() {
        let store = CountingKeyStore::new(Script::answering(availability));

        let offer = offer_on(&store);

        assert!(!offer.no_password_offered(), "{availability:?}");
    }
}

#[test]
fn a_temporary_answer_never_makes_a_lower_tier_the_default() {
    for reason in REASONS {
        let store = CountingKeyStore::new(Script::answering(Availability::Temporary(reason)));
        for choice in [
            FirstRunChoice::FollowSelection,
            FirstRunChoice::PasswordOnlyIfStoreCannotAnswer,
        ] {
            let offer = offer_choosing_on(&store, choice);

            assert_eq!(offer.tiers(), TierOffer::Retry, "{reason:?} {choice:?}");
        }
    }
}

#[test]
fn the_query_asks_the_store_once_and_stores_nothing() {
    for (availability, _) in answers() {
        let store = CountingKeyStore::new(Script::answering(availability));

        offer_on(&store);

        assert_eq!(
            store.calls(),
            vec![StoreCall::Available],
            "{availability:?}"
        );
        assert!(store.item_names().is_empty(), "{availability:?}");
    }
}

#[test]
fn the_default_tier_is_the_tier_a_creation_following_the_selection_writes() {
    for (availability, expected) in answers() {
        let directory = tempfile::tempdir().unwrap();
        let path = database_path(&directory);
        let store = CountingKeyStore::new(Script::answering(availability));
        let offer = offer_on(&store);

        let created = create_on(&store, &path);

        assert_eq!(offer.tiers(), expected, "{availability:?}");
        match offer.tiers() {
            TierOffer::Selected(level) => {
                assert_eq!(
                    created.unwrap().protection().level(),
                    level,
                    "{availability:?}"
                );
            }
            TierOffer::Retry => {
                let refused = created.err().unwrap();
                assert_eq!(
                    refused.key_store_class(),
                    Some(KeyStoreClass::Temporary),
                    "{availability:?}"
                );
            }
        }
    }
}
