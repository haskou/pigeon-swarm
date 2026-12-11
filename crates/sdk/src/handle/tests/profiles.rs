// SPDX-License-Identifier: AGPL-3.0-only
//! The profile commands of the handle reach the owner thread and give what the calls of the
//! messenger give. The rules themselves are checked on the messenger
//! (`messenger/own_profile/tests.rs`, `messenger/contact_profile/tests.rs`); here the node is the
//! connector double, which serves no profile, so what these tests prove is the way through the
//! queue and that a refusal opens no connection.

use super::{
    fixture::{Home, card_address, card_of, network, roles, split_roles, start, within},
    net::Script,
};
use crate::{
    ProfileEdit,
    error::{SdkError, TransportError},
    handle::HandleError,
    identifiers::AccountId,
};

fn edit(name: &str, bio: &str) -> ProfileEdit {
    ProfileEdit {
        display_name: name.to_owned(),
        bio: bio.to_owned(),
        ..ProfileEdit::default()
    }
}

#[tokio::test]
async fn a_profile_that_signed_nothing_reads_none_without_a_node() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let handle = start(&home, &script).await;

        assert!(matches!(within(handle.own_profile()).await, Ok(None)));
        assert_eq!(Script::count(&script.directory_connects), 0);
    })
    .await;
}

#[tokio::test]
async fn a_profile_that_reached_no_node_reads_no_stored_node() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let handle = start(&home, &script).await;

        assert!(matches!(within(handle.stored_node()).await, Ok(None)));
        assert_eq!(Script::count(&script.directory_connects), 0);
    })
    .await;
}

#[tokio::test]
async fn the_node_of_the_inbox_is_kept_and_read_through_the_handle() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let handle = start(&home, &script).await;
        within(handle.publish_inbox(&network(b"public"), &split_roles()))
            .await
            .unwrap();

        let stored = within(handle.stored_node()).await.unwrap().unwrap();

        assert_eq!(stored.address().to_string(), card_address());
    })
    .await;
}

#[tokio::test]
async fn a_refused_edit_comes_back_typed_and_opens_no_connection() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let handle = start(&home, &script).await;

        let published =
            within(handle.publish_own_profile(&roles(), edit("Alice", &"x".repeat(191)))).await;

        assert!(
            matches!(
                published,
                Err(HandleError::Sdk(SdkError::ProfileRefused(_)))
            ),
            "{:?}",
            published.err()
        );
        assert_eq!(Script::count(&script.directory_connects), 0);
        assert!(matches!(within(handle.own_profile()).await, Ok(None)));
    })
    .await;
}

#[tokio::test]
async fn an_edit_is_signed_and_kept_on_the_owner_thread_before_the_node_answers() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let handle = start(&home, &script).await;

        let published = within(handle.publish_own_profile(&roles(), edit("Alice", "kept"))).await;

        assert!(
            matches!(
                published,
                Err(HandleError::Sdk(SdkError::Transport(
                    TransportError::TimedOut
                )))
            ),
            "{:?}",
            published.err()
        );
        assert_eq!(Script::count(&script.directory_connects), 1);
        let kept = within(handle.own_profile()).await.unwrap().unwrap();
        assert_eq!(
            (
                kept.profile().version(),
                kept.profile().bio(),
                kept.is_published()
            ),
            (1, "kept", false)
        );
    })
    .await;
}

#[tokio::test]
async fn the_profile_of_an_account_that_is_no_contact_is_refused_without_a_node() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let handle = start(&home, &script).await;
        let stranger = *pigeon_crypto::mothers::account_keys_b()
            .unwrap()
            .account_id();

        let fetched = within(handle.fetch_contact_profile(&card_of(&stranger))).await;
        let held = within(handle.contact_profile(&AccountId::from_crypto(stranger))).await;

        assert!(
            matches!(fetched, Err(HandleError::Sdk(SdkError::ProfileNotAContact))),
            "{:?}",
            fetched.err()
        );
        assert!(
            matches!(held, Err(HandleError::Sdk(SdkError::ProfileNotAContact))),
            "{:?}",
            held.err()
        );
        assert_eq!(Script::count(&script.directory_connects), 0);
    })
    .await;
}
