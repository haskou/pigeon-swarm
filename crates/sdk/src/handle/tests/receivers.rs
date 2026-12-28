// SPDX-License-Identifier: AGPL-3.0-only
//! One live receiver per network and at most `MAX_NETWORKS`, checked before any node is asked, and
//! ids that never name another receiver (ADR 0028 section 2.9, "Values").

use pigeon_proto::identity_records::MAX_NETWORKS;

use super::{
    fixture::{Home, network, roles, split_roles, start, within},
    net::Script,
};
use crate::handle::HandleError;

#[tokio::test]
async fn a_second_publish_for_a_network_is_refused_before_any_node_is_asked() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let handle = start(&home, &script).await;
        let public = network(b"public");
        handle.publish_inbox(&public, &roles()).await.unwrap();
        let asked = Script::count(&script.own_connects);

        let second = handle.publish_inbox(&public, &roles()).await;

        assert!(matches!(second, Err(HandleError::ReceiverExists)));
        assert_eq!(Script::count(&script.own_connects), asked, "no connection");
        assert!(
            handle
                .publish_inbox(&network(b"private"), &roles())
                .await
                .is_ok(),
            "another network is free"
        );
    })
    .await;
}

#[tokio::test]
async fn a_closed_receiver_is_unknown_and_its_network_is_free_with_a_new_id() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let handle = start(&home, &script).await;
        let public = network(b"public");
        let first = handle.publish_inbox(&public, &roles()).await.unwrap();

        handle.close_receiver(first).await.unwrap();

        assert!(matches!(
            handle.poll(first).await,
            Err(HandleError::UnknownReceiver)
        ));
        assert!(matches!(
            handle.close_receiver(first).await,
            Err(HandleError::UnknownReceiver)
        ));
        let second = handle.publish_inbox(&public, &roles()).await.unwrap();
        assert_ne!(first, second, "an id is never reused");
    })
    .await;
}

#[tokio::test]
async fn an_id_of_another_handle_names_nothing() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let (other_home, other_script) = (Home::new(), Script::new());
        let (handle, other) = (
            start(&home, &script).await,
            start(&other_home, &other_script).await,
        );
        let public = network(b"public");
        let mine = handle.publish_inbox(&public, &roles()).await.unwrap();
        let theirs = other.publish_inbox(&public, &roles()).await.unwrap();

        assert!(matches!(
            handle.poll(theirs).await,
            Err(HandleError::UnknownReceiver)
        ));
        assert!(matches!(
            other.poll(mine).await,
            Err(HandleError::UnknownReceiver)
        ));
        assert!(handle.poll(mine).await.is_ok(), "its own id still works");
    })
    .await;
}

#[tokio::test]
async fn the_65th_live_receiver_is_refused_before_any_node_is_asked() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let handle = start(&home, &script).await;
        for number in 0..MAX_NETWORKS {
            let name = format!("network-{number}");
            handle
                .publish_inbox(&network(name.as_bytes()), &roles())
                .await
                .unwrap();
        }
        let asked = Script::count(&script.own_connects);

        let beyond = handle
            .publish_inbox(&network(b"one too many"), &roles())
            .await;

        assert!(matches!(beyond, Err(HandleError::ReceiverLimit)));
        assert_eq!(Script::count(&script.own_connects), asked, "no connection");
    })
    .await;
}

/// ADR 0021 section 2.13: the own mailbox is class U and lives on the node `roles.own()`; the intro
/// queue and the directory are class N on the node `roles.named()`. With two nodes each class
/// reaches its own node, and the directory never reaches the node of the own mailbox.
#[tokio::test]
async fn publish_inbox_sends_each_class_to_its_own_node_when_the_roles_are_split() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let handle = start(&home, &script).await;
        let roles = split_roles();

        handle
            .publish_inbox(&network(b"public"), &roles)
            .await
            .unwrap();

        assert_eq!(script.dialled_at("own"), vec![roles.own().to_owned()]);
        assert_eq!(
            script.dialled_at("outbound"),
            vec![roles.named().to_owned()]
        );
        assert_eq!(
            script.dialled_at("directory"),
            vec![roles.named().to_owned()]
        );
    })
    .await;
}

#[tokio::test]
async fn contact_card_asks_only_the_named_node_for_the_intro_queue_when_the_roles_are_split() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let handle = start(&home, &script).await;
        let roles = split_roles();
        handle
            .publish_inbox(&network(b"public"), &roles)
            .await
            .unwrap();
        let before = script.dialled_at("outbound").len();

        handle
            .contact_card(&crate::NetworkId::public(), &roles)
            .await
            .unwrap();

        let after = script.dialled_at("outbound");
        assert_eq!(after[before..], [roles.named().to_owned()]);
        assert_eq!(script.dialled_at("own"), vec![roles.own().to_owned()]);
    })
    .await;
}
