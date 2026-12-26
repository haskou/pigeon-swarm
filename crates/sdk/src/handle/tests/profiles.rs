// SPDX-License-Identifier: AGPL-3.0-only
//! The profile commands of the handle reach the owner thread and give what the calls of the
//! messenger give. The rules themselves are checked on the messenger
//! (`messenger/own_profile/tests.rs`, `messenger/contact_profile/tests.rs`); here the node is the
//! connector double, which serves no profile, so what these tests prove is the way through the
//! queue and that a refusal opens no connection.

use pigeon_test_support::files;

use super::{
    fixture::{
        Home, card_address, card_of, known_node, network, roles, split_roles, start, within,
    },
    net::Script,
};
use crate::{
    NetworkAtNode, NetworkStanding, ProfileEdit,
    error::{SdkError, TransportError},
    handle::HandleError,
    identifiers::AccountId,
    port::AccessList,
    test_files::sibling,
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
async fn a_node_kept_by_call_is_read_back_after_a_reopen_and_dials_nothing() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let handle = start(&home, &script).await;

        within(handle.keep_node(known_node(9))).await.unwrap();
        handle.close().await.unwrap();

        let stored = home.reopened().await.stored_node().unwrap().unwrap();
        assert_eq!(stored.address().to_string(), known_node(9).address());
        for class in ["own", "outbound", "directory"] {
            assert_eq!(script.dialled_at(class), Vec::<String>::new(), "{class}");
        }
        assert_eq!(Script::count(&script.linking_connects), 0);
    })
    .await;
}

#[tokio::test]
async fn an_inbox_opened_on_another_node_leaves_the_node_the_person_chose() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let handle = start(&home, &script).await;
        within(handle.keep_node(known_node(9))).await.unwrap();

        within(handle.publish_inbox(&network(b"public"), &split_roles()))
            .await
            .unwrap();

        assert_eq!(script.dialled_at("own"), [card_address()]);
        let stored = within(handle.stored_node()).await.unwrap().unwrap();
        assert_eq!(stored.address().to_string(), known_node(9).address());
    })
    .await;
}

#[tokio::test]
async fn the_networks_at_a_node_come_from_one_proof_and_an_unanswered_one_says_nothing() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let handle = start(&home, &script).await;
        let public = network(b"public");
        let list = AccessList::new(vec![public.clone()], false);
        *script.access_list.lock().unwrap() = Some(list);

        let seen = within(handle.networks_at_node(known_node(9))).await;
        *script.access_list.lock().unwrap() = None;
        let unanswered = within(handle.networks_at_node(known_node(9))).await;

        let public_is = |standing| {
            let network = public.clone();
            vec![NetworkAtNode { network, standing }]
        };
        assert_eq!(seen.unwrap(), public_is(NetworkStanding::Available));
        assert_eq!(unanswered.unwrap(), public_is(NetworkStanding::NotKnown));
        let asked = known_node(9).address();
        assert_eq!(script.dialled_at("access"), [asked.clone(), asked]);
        assert_eq!(Script::count(&script.directory_connects), 0);
    })
    .await;
}

#[tokio::test]
async fn a_node_that_could_not_be_written_is_an_error_for_the_caller() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let handle = start(&home, &script).await;
        within(handle.keep_node(known_node(8))).await.unwrap();
        // A directory where the database makes the journal of a write refuses the write.
        let journal = sibling(&home.path(), "-journal");
        files::create_dir(&journal).unwrap();

        let refused = within(handle.keep_node(known_node(9))).await;

        assert!(
            matches!(refused, Err(HandleError::Sdk(SdkError::Store(_)))),
            "{refused:?}"
        );
        files::remove_dir(&journal).unwrap();
        handle.close().await.unwrap();
        let stored = home.reopened().await.stored_node().unwrap().unwrap();
        assert_eq!(stored.address().to_string(), known_node(8).address());
    })
    .await;
}

#[tokio::test]
async fn a_refused_edit_comes_back_typed_and_opens_no_connection() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let handle = start(&home, &script).await;

        let published = within(handle.publish_own_profile(
            &crate::NetworkId::public(),
            &roles(),
            edit("Alice", &"x".repeat(191)),
        ))
        .await;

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

        let published = within(handle.publish_own_profile(
            &crate::NetworkId::public(),
            &roles(),
            edit("Alice", "kept"),
        ))
        .await;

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

        let fetched =
            within(handle.fetch_contact_profile(&crate::NetworkId::public(), &card_of(&stranger)))
                .await;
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
