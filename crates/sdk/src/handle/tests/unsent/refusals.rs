// SPDX-License-Identifier: AGPL-3.0-only
//! Every refusal of a store or a deletion of an unsent text is one typed answer, and nothing in the
//! profile changes.

use pigeon_core::outbox::settings::{OutboxSettings, OutboxValues};
use pigeon_crypto::mothers;

use super::{
    super::{
        contact_list::{added, home_with, of},
        fixture::{Home, network, start, within},
        message_requests::{FIRST_SEEN, requested},
        net::Script,
    },
    bob_id, home_with_bob, read_through, stored_in, text,
};
use crate::{
    Profile,
    error::{NotKept, SdkError, UnsentRefused},
    handle::HandleError,
    identifiers::AccountId,
    messenger::{HistoryRowId, OutboxCap},
    profile::devices::own_observation::tests::Scene,
    test_profile_net::Peer,
};

/// The account of the seed C.
fn carol_id() -> AccountId {
    of(&Peer::new(mothers::provisioning_c()))
}

/// Whether an answer is the refusal of an account that nobody accepted.
fn is_not_accepted<T>(answer: &Result<T, HandleError>) -> bool {
    matches!(
        answer,
        Err(HandleError::Sdk(SdkError::NotKept(NotKept::NotAccepted)))
    )
}

#[tokio::test]
async fn an_account_that_was_never_accepted_takes_no_unsent_text() {
    Box::pin(within(async {
        let home = home_with(|profile| {
            drop(requested(profile, mothers::provisioning_b(), FIRST_SEEN));
            // Carol was only confirmed: her records are held and nobody accepted her.
            let carol = Peer::new(mothers::provisioning_c());
            let (doc, list) = (
                carol.identity_doc(),
                carol.device_list(1, &carol.first_devices()),
            );
            profile
                .accept_contact_crypto(&carol.account_id(), &doc, &list)
                .unwrap();
        });
        let handle = start(&home, &Script::new()).await;
        let public = network(b"public");

        for account in [bob_id(), carol_id()] {
            let answer = handle
                .store_unsent(&account, &public, text("no"), None)
                .await;
            assert!(is_not_accepted(&answer), "{:?}", answer.err());
            let read = handle.unsent_texts(&account).await.unwrap();
            assert!(read.texts().is_empty() && read.unreadable() == 0);
        }
        let found = handle.accounts_with_unsent().await.unwrap();
        assert!(found.accounts().is_empty() && found.unreadable() == 0);
    }))
    .await;
}

#[tokio::test]
async fn an_account_that_is_no_contact_takes_no_unsent_text() {
    within(async {
        let handle = start(&Home::new(), &Script::new()).await;

        let answer = handle
            .store_unsent(&bob_id(), &network(b"public"), text("no"), None)
            .await;

        assert!(
            matches!(answer, Err(HandleError::Sdk(SdkError::ProfileNotAContact))),
            "{answer:?}"
        );
    })
    .await;
}

#[tokio::test]
async fn texts_are_stored_replaced_read_and_deleted_through_the_handle() {
    Box::pin(within(async {
        let home = home_with(|profile| {
            drop(added(profile, mothers::provisioning_b()));
            drop(added(profile, mothers::provisioning_c()));
        });
        let handle = start(&home, &Script::new()).await;
        let public = network(b"public");
        let store =
            |words, replaces| handle.store_unsent(&bob_id(), &public, text(words), replaces);
        let first = store("first", None).await.unwrap().history_row();
        let second = store("second", None).await.unwrap().history_row();
        let of_carol = handle.store_unsent(&carol_id(), &public, text("carol"), None);
        let of_carol = of_carol.await.unwrap().history_row();

        let edited = store("edited", Some(first)).await.unwrap().history_row();
        let expected = [(second, "second".to_owned()), (edited, "edited".to_owned())];
        assert_eq!(read_through(&handle).await, expected);
        let found = handle.accounts_with_unsent().await.unwrap();
        let mut both = [bob_id(), carol_id()];
        both.sort_by_key(|account| *account.as_bytes());
        assert_eq!(found.accounts(), both);
        assert_eq!(found.unreadable(), 0);

        let refused = store("other", Some(of_carol)).await;
        assert!(
            matches!(
                refused,
                Err(HandleError::Sdk(SdkError::UnsentRefused(
                    UnsentRefused::OtherAccount
                )))
            ),
            "{refused:?}"
        );
        for row in [first, HistoryRowId::from_bytes([9; 16])] {
            let refused = handle.delete_unsent(row).await;
            assert!(
                matches!(
                    refused,
                    Err(HandleError::Sdk(SdkError::UnsentRefused(
                        UnsentRefused::NotThere
                    )))
                ),
                "{refused:?}"
            );
        }
        assert_eq!(read_through(&handle).await, expected);

        handle.delete_unsent(second).await.unwrap();
        handle.delete_conversation(&carol_id()).await.unwrap();
        assert_eq!(read_through(&handle).await, expected[1..]);
        let found = handle.accounts_with_unsent().await.unwrap();
        assert_eq!(found.accounts(), [bob_id()]);
    }))
    .await;
}

#[test]
fn a_sent_message_is_not_replaced_and_a_full_outbox_names_its_cap() {
    let home = home_with_bob();
    let profile = home.open_here().unwrap();
    let account = bob_id();
    let sent = pigeon_store::history::SentRow::to_one_device();
    assert_eq!(
        profile.record_sent_text_to(account.as_crypto(), b"sent", &sent),
        None
    );
    let store = |profile: &Profile, replaces| {
        profile.store_unsent(account.as_crypto(), &network(b"public"), b"new", replaces)
    };
    let before = Scene::every_record(&profile);

    let refused = store(&profile, Some(&sent.id));

    assert!(
        matches!(
            refused,
            Err(SdkError::UnsentRefused(UnsentRefused::AlreadyStored))
        ),
        "{refused:?}"
    );
    assert!(
        Scene::every_record(&profile) == before,
        "nothing is written"
    );

    let lowest = OutboxValues {
        per_device: 16,
        per_account: 16,
        total: 32,
        ..OutboxValues::default()
    };
    profile.set_outbox_settings(OutboxSettings::new(lowest).unwrap());
    for _ in 0..8 {
        store(&profile, None).unwrap();
    }
    let refused = store(&profile, None);
    assert!(
        matches!(refused, Err(SdkError::OutboxFull(OutboxCap::Account))),
        "{refused:?}"
    );
    assert_eq!(stored_in(&profile).len(), 8);
}
