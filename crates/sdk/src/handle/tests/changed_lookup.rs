// SPDX-License-Identifier: AGPL-3.0-only
//! The way from a refused add to the number of the account it names, when no list of the handle
//! shows that account: the profile holds a contact that is marked changed, was never accepted and
//! has no message request. `Handle::held_account_of_claim` gives the account the profile holds for
//! the bytes of the card or of the entry; its number is compared and the same add goes on. The
//! profile, its records and the mark are the real ones; the node is the connector double.

use pigeon_crypto::{handle::name::HandleName, mothers};
use pigeon_proto::directory::RecordKind;
use pigeon_store::error::{ContactError, StoreError};

use super::{
    changed_request::{requests_and_contacts, wrong},
    contact_list::{added, change_keys, home_with, of, running},
    fixture::{Home, card_of, roles, within},
    message_requests::{FIRST_SEEN, requested},
    net::Script,
};
use crate::{
    Profile,
    error::{SdkError, StoreCause, TrustError},
    handle::{
        ContactListPageSize, ContactRow, Handle, HandleError, MessageRequestPageSize,
        MessageRequestRow, TypedSafetyNumber,
    },
    messenger::AddedContact,
    profile::username::AccountHandle,
    test_profile_net::Peer,
};

/// What names the account of an add.
#[derive(Clone, Copy, Debug)]
enum Claim {
    Card,
    Entry,
}

/// The entry of a username lookup that names the account of `peer`.
pub(super) fn entry_of(peer: &Peer) -> AccountHandle {
    AccountHandle {
        account_id: *peer.account_id().as_bytes(),
        name: HandleName::from_canonical(b"bobby").unwrap(),
        version: 1,
        published_at: 1,
    }
}

impl Claim {
    async fn add(self, handle: &Handle, peer: &Peer) -> Result<AddedContact, HandleError> {
        match self {
            Self::Card => {
                within(
                    handle.add_contact(&crate::NetworkId::public(), &card_of(&peer.account_id())),
                )
                .await
            }
            Self::Entry => {
                within(handle.add_contact_from_entry(
                    &crate::NetworkId::public(),
                    &entry_of(peer),
                    &roles(),
                ))
                .await
            }
        }
    }

    /// The bytes the card or the entry itself gives.
    fn bytes(self, peer: &Peer) -> [u8; 32] {
        match self {
            Self::Card => *card_of(&peer.account_id()).account_bytes(),
            Self::Entry => entry_of(peer).account_id,
        }
    }
}

/// The account of `seed` as a held contact that was never accepted and has no message request.
fn held(profile: &Profile, seed: &[u8; 64]) -> Peer {
    let peer = Peer::new(seed);
    let served = peer.served(1);
    profile
        .accept_contact_crypto(
            &peer.account_id(),
            &served.identity_doc,
            &served.device_list,
        )
        .unwrap();
    peer
}

fn is_the_refusal(result: &Result<AddedContact, HandleError>) -> bool {
    matches!(
        result,
        Err(HandleError::Sdk(SdkError::ChangedIdentityNotAccepted))
    )
}

async fn a_refused_add_reaches_the_number_and_then_goes_on(claim: Claim) {
    let mut marked = None;
    let home = home_with(|profile| {
        let bob = held(profile, mothers::provisioning_b());
        change_keys(profile, &bob, mothers::provisioning_c());
        let contact = profile.contact_crypto(&bob.account_id()).unwrap().unwrap();
        marked = Some((
            bob,
            contact.identity_doc_bytes().to_vec(),
            contact.device_list_bytes().to_vec(),
        ));
    });
    let (bob, doc, list) = marked.unwrap();
    let (handle, script) = running(&home).await;
    script.serve_names();
    let account = *bob.account_id().as_bytes();
    script.names.serve(account, RecordKind::IdentityDoc, doc);
    script.names.serve(account, RecordKind::DeviceList, list);
    let asked_before = Script::count(&script.directory_connects);

    let refused = claim.add(&handle, &bob).await;

    assert!(is_the_refusal(&refused), "{refused:?}");
    assert_eq!(Script::count(&script.directory_connects), asked_before);
    assert_eq!(
        requests_and_contacts(&handle).await,
        (0, 0),
        "no list names the account"
    );
    let id = within(handle.held_account_of_claim(&claim.bytes(&bob)))
        .await
        .unwrap()
        .expect("the profile holds the contact");
    assert_eq!(id, of(&bob));

    let number = within(handle.contact_safety_number(&id)).await.unwrap();
    let mistyped = within(handle.reconfirm_contact(&id, wrong(number.digits()))).await;
    assert!(matches!(
        mistyped,
        Err(HandleError::Trust(TrustError::NumberMismatch))
    ));
    assert!(within(handle.contact_trust(&id)).await.unwrap().changed());
    let still = claim.add(&handle, &bob).await;
    assert!(is_the_refusal(&still), "{still:?}");

    let typed = TypedSafetyNumber::new(number.digits()).unwrap();
    within(handle.reconfirm_contact(&id, typed)).await.unwrap();
    let added = claim.add(&handle, &bob).await.unwrap();

    assert_eq!(added.account_id(), id);
    assert!(added.trust().verified() && !added.trust().changed());
    let listed = within(handle.contact_list(None, ContactListPageSize::default()))
        .await
        .unwrap();
    let accounts: Vec<_> = listed.rows().iter().map(ContactRow::account_id).collect();
    assert_eq!(accounts, [id]);
    let trust = within(handle.contact_trust(&id)).await.unwrap();
    assert!(trust.verified() && !trust.changed());
}

#[tokio::test]
async fn the_refused_add_of_a_card_reaches_the_number_and_then_goes_on() {
    Box::pin(within(a_refused_add_reaches_the_number_and_then_goes_on(
        Claim::Card,
    )))
    .await;
}

#[tokio::test]
async fn the_refused_add_of_an_entry_reaches_the_number_and_then_goes_on() {
    Box::pin(within(a_refused_add_reaches_the_number_and_then_goes_on(
        Claim::Entry,
    )))
    .await;
}

#[tokio::test]
async fn the_row_of_a_waiting_request_names_the_account_that_the_claim_gives() {
    within(async {
        let mut asked = None;
        let home = home_with(|profile| {
            let bob = requested(profile, mothers::provisioning_b(), FIRST_SEEN);
            change_keys(profile, &bob, mothers::provisioning_c());
            asked = Some(bob);
        });
        let bob = asked.unwrap();
        let (handle, _script) = running(&home).await;

        let page = handle
            .message_requests(None, MessageRequestPageSize::new(10).unwrap())
            .await
            .unwrap();
        let rows: Vec<_> = page
            .rows()
            .iter()
            .map(MessageRequestRow::account_id)
            .collect();

        for claim in [Claim::Card, Claim::Entry] {
            let given = handle
                .held_account_of_claim(&claim.bytes(&bob))
                .await
                .unwrap();
            assert_eq!(rows, [given.expect("held")], "{claim:?}");
        }
    })
    .await;
}

/// Every row of the profile file of `home`, once no handle holds it.
async fn rows_of(home: &Home) -> Vec<(String, Vec<u8>)> {
    home.reopened().await.rows_for_a_test()
}

#[tokio::test]
async fn a_claim_gives_the_stored_account_or_none_asks_no_node_and_changes_no_row() {
    Box::pin(within(async {
        let mut expected = Vec::new();
        let home = home_with(|profile| {
            let accepted = added(profile, mothers::provisioning_b());
            let deleted = added(profile, mothers::provisioning_c());
            profile.delete_contact(&deleted.account_id()).unwrap();
            assert!(
                profile
                    .tombstone_for_a_test(&deleted.account_id())
                    .unwrap()
                    .is_some()
            );
            let refused = requested(profile, mothers::provisioning_d(), FIRST_SEEN);
            profile
                .delete_message_request(&refused.account_id())
                .unwrap();
            let never = Peer::new(mothers::provisioning_e());
            expected = vec![
                (
                    "accepted",
                    *accepted.account_id().as_bytes(),
                    Some(of(&accepted)),
                ),
                ("deleted contact", *deleted.account_id().as_bytes(), None),
                ("deleted request", *refused.account_id().as_bytes(), None),
                ("never held", *never.account_id().as_bytes(), None),
            ];
        });
        // What the start of a handle writes is there before the rows are compared.
        let (handle, _script) = running(&home).await;
        within(handle.close()).await.unwrap();
        drop(handle);
        let before = rows_of(&home).await;
        let (handle, script) = running(&home).await;

        for (case, claim, account) in &expected {
            let given = within(handle.held_account_of_claim(claim)).await.unwrap();
            assert_eq!(given, *account, "{case}");
        }

        assert_eq!(Script::count(&script.directory_connects), 0);
        within(handle.close()).await.unwrap();
        drop(handle);
        assert!(rows_of(&home).await == before, "a row changed");
    }))
    .await;
}

#[tokio::test]
async fn a_stored_contact_that_does_not_give_its_account_is_the_error_and_never_none() {
    within(async {
        let mut damaged = None;
        let home = home_with(|profile| {
            let bob = held(profile, mothers::provisioning_b());
            profile.damage_contact_record_for_tests(&bob.account_id());
            damaged = Some(bob);
        });
        let bob = damaged.unwrap();
        let (handle, _script) = running(&home).await;

        let read = handle
            .held_account_of_claim(bob.account_id().as_bytes())
            .await;

        assert!(
            matches!(
                read,
                Err(HandleError::Sdk(SdkError::Store(StoreCause(
                    StoreError::Contact(ContactError::ContactMalformed)
                ))))
            ),
            "{read:?}"
        );
    })
    .await;
}
