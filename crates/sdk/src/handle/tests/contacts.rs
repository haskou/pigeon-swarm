// SPDX-License-Identifier: AGPL-3.0-only
//! The delete of a contact through the owned handle: a contact the handle added is gone (its safety
//! number is no longer computed), the account is unknown to a second delete, and an account that was never a
//! contact is the typed error. What the delete removes and what it keeps is checked at the
//! profile (`profile/sessions/first_message/tests/sessions/contact_deletion.rs`) and at the store.

use super::{
    fixture::{roles, within},
    usernames::{bob, found_bob, scene},
};
use crate::{
    error::{SdkError, TrustError},
    handle::HandleError,
    identifiers::AccountId,
};

#[tokio::test]
async fn a_contact_the_handle_added_is_deleted_and_is_unknown_afterwards() {
    Box::pin(within(async {
        let scene = scene().await;
        let bob = bob();
        let entry = found_bob(&scene, &bob).await;
        let id = AccountId::from_crypto(bob.account_id());
        within(
            scene
                .handle
                .add_contact_from_entry(&crate::NetworkId::public(), &entry, &roles()),
        )
        .await
        .unwrap();
        assert!(
            within(scene.handle.contact_safety_number(&id))
                .await
                .is_ok()
        );

        within(scene.handle.delete_contact(&id)).await.unwrap();

        let number = within(scene.handle.contact_safety_number(&id)).await;
        assert!(
            matches!(number, Err(HandleError::Trust(TrustError::NotAContact))),
            "{number:?}"
        );
        let again = within(scene.handle.delete_contact(&id)).await;
        assert!(
            matches!(again, Err(HandleError::Sdk(SdkError::UnknownContact))),
            "{again:?}"
        );
    }))
    .await;
}

#[tokio::test]
async fn an_account_that_was_never_a_contact_is_the_typed_error() {
    Box::pin(within(async {
        let scene = scene().await;
        let stranger = AccountId::from_crypto(bob().account_id());

        let refused = within(scene.handle.delete_contact(&stranger)).await;

        assert!(
            matches!(refused, Err(HandleError::Sdk(SdkError::UnknownContact))),
            "{refused:?}"
        );
    }))
    .await;
}
