// SPDX-License-Identifier: AGPL-3.0-only
//! The way out of a refused acceptance through the owned handle: the writer of a message request
//! whose own keys are marked changed is refused by the accept, the first send and the add; its
//! safety number is read, a wrong number keeps the mark and the refusal, the right one clears it,
//! and then each of the three goes on. The profile, its records and the mark are the real ones.
//! The directory double serves the records of the account and no key bundle, so an accept or a send
//! that goes on ends at the bundle; the delivery is tested against the real node
//! (`tests/it/send/identity_change.rs` of `pigeon-libp2p-client`).

use pigeon_crypto::mothers;
use pigeon_proto::directory::RecordKind;

use super::{
    contact_list::{change_keys, home_with, of, running},
    fixture::{card_of, network, split_roles, within},
    message_requests::{FIRST_SEEN, requested},
    net::Script,
};
use crate::{
    error::{SdkError, TrustError},
    handle::{
        ContactListPageSize, Handle, HandleError, MessageRequestPageSize, OutgoingText, ReceiverId,
        TypedSafetyNumber,
    },
    identifiers::AccountId,
    test_profile_net::Peer,
};

/// The three actions of the user that accept an account.
#[derive(Clone, Copy, Debug)]
enum Action {
    Accept,
    FirstSend,
    Add,
}

impl Action {
    async fn run(
        self,
        handle: &Handle,
        receiver: ReceiverId,
        bob: &Peer,
    ) -> Result<(), HandleError> {
        let card = card_of(&bob.account_id());
        match self {
            Self::Accept => within(handle.accept(receiver, &card, &network(b"public")))
                .await
                .map(drop),
            Self::FirstSend => {
                let text = OutgoingText::new(b"hello".to_vec()).unwrap();
                within(handle.send(receiver, &card, &network(b"public"), text))
                    .await
                    .map(drop)
            }
            Self::Add => within(handle.add_contact(&card)).await.map(drop),
        }
    }
}

fn is_the_refusal(result: &Result<(), HandleError>) -> bool {
    matches!(
        result,
        Err(HandleError::Sdk(SdkError::ChangedIdentityNotAccepted))
    )
}

/// How many requests wait and how many contacts are listed.
async fn requests_and_contacts(handle: &Handle) -> (usize, usize) {
    let requests = within(handle.message_requests(None, MessageRequestPageSize::new(10).unwrap()))
        .await
        .unwrap();
    let contacts = within(handle.contact_list(None, ContactListPageSize::default()))
        .await
        .unwrap();
    (requests.rows().len(), contacts.rows().len())
}

/// The number `digits` with its last digit changed.
fn wrong(digits: &str) -> TypedSafetyNumber {
    let (head, last) = digits.split_at(digits.len() - 1);
    let last = if last == "0" { '1' } else { '0' };
    TypedSafetyNumber::new(&format!("{head}{last}")).unwrap()
}

#[tokio::test]
async fn a_refused_request_is_accepted_sent_to_or_added_once_its_number_was_reconfirmed() {
    for action in [Action::Accept, Action::FirstSend, Action::Add] {
        Box::pin(within(async move {
            let mut asked = None;
            let home = home_with(|profile| {
                let bob = requested(profile, mothers::provisioning_b(), FIRST_SEEN);
                change_keys(profile, &bob, mothers::provisioning_c());
                let held = profile.contact_crypto(&bob.account_id()).unwrap().unwrap();
                asked = Some((
                    bob,
                    held.identity_doc_bytes().to_vec(),
                    held.device_list_bytes().to_vec(),
                ));
            });
            let (bob, doc, list) = asked.unwrap();
            let (handle, script) = running(&home).await;
            script.serve_names();
            let account = *bob.account_id().as_bytes();
            script.names.serve(account, RecordKind::IdentityDoc, doc);
            script.names.serve(account, RecordKind::DeviceList, list);
            let receiver = within(handle.publish_inbox(&network(b"public"), &split_roles()))
                .await
                .unwrap();
            let asked_before = Script::count(&script.directory_connects);
            let bob_id: AccountId = of(&bob);

            let refused = action.run(&handle, receiver, &bob).await;
            assert!(is_the_refusal(&refused), "{action:?}: {refused:?}");
            assert_eq!(Script::count(&script.directory_connects), asked_before);
            assert_eq!(requests_and_contacts(&handle).await, (1, 0));

            let number = within(handle.contact_safety_number(&bob_id)).await.unwrap();
            let mistyped = within(handle.reconfirm_contact(&bob_id, wrong(number.digits()))).await;
            assert!(matches!(
                mistyped,
                Err(HandleError::Trust(TrustError::NumberMismatch))
            ));
            let still = action.run(&handle, receiver, &bob).await;
            assert!(is_the_refusal(&still), "{action:?}: {still:?}");

            let typed = TypedSafetyNumber::new(number.digits()).unwrap();
            within(handle.reconfirm_contact(&bob_id, typed))
                .await
                .unwrap();
            let goes_on = action.run(&handle, receiver, &bob).await;

            assert!(!is_the_refusal(&goes_on), "{action:?}: {goes_on:?}");
            assert_eq!(
                requests_and_contacts(&handle).await,
                (0, 1),
                "{action:?}: the request ended and the account is a contact: {goes_on:?}"
            );
            let trust = within(handle.contact_trust(&bob_id)).await.unwrap();
            assert!(trust.verified() && !trust.changed());
        }))
        .await;
    }
}
