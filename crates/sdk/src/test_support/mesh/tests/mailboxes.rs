// SPDX-License-Identifier: AGPL-3.0-only
//! What the mesh answers on its class U and class N connections, and what it remembers of the
//! `Put`s, the intro sends, the registrations and the connections.

use pigeon_crypto::{
    mailbox_key::MailboxKey, mailbox_registration::MailboxRegistration,
    mailbox_write_key::MailboxWriteKey,
};
use pigeon_proto::{mailbox_id::MailboxId, mailbox_v1::ErrorCode};

use super::super::{Mesh, MeshEvent};
use crate::{
    error::{IntroSendError, TransportError},
    port::{
        DirectoryConnector, DirectoryNode, IntroNode, LinkingConnector, LinkingNode, NodeConnector,
        OutboundNode, OwnMailboxNode, PutPermit, SendPermit,
    },
    test_support::account::TestAccount,
};

const MAILBOX: [u8; 32] = [3; 32];
const OTHER_MAILBOX: [u8; 32] = [4; 32];

const DENIED: TransportError = TransportError::Rejected(ErrorCode::Denied);

/// Puts `blob` into `mailbox` at the node `address`.
async fn put(
    mesh: &Mesh,
    address: &str,
    mailbox: [u8; 32],
    blob: &[u8],
) -> Result<(), TransportError> {
    let write_key = MailboxWriteKey::generate_for_tests().unwrap();
    let permit = PutPermit::from(SendPermit::for_test());
    let mut node = mesh
        .connect_outbound(crate::port::NetworkEntry::public(), address)
        .await?;
    node.put(
        &MailboxId::new(mailbox),
        blob.to_vec(),
        &write_key,
        0,
        permit,
    )
    .await
}

#[tokio::test]
async fn the_answers_of_one_mailbox_are_given_to_its_puts_alone_and_in_order() {
    let mesh: Mesh = Mesh::default();
    mesh.answer_puts_into(MAILBOX, [Err(DENIED), Err(TransportError::TimedOut)]);

    let answers = [
        put(&mesh, "a", OTHER_MAILBOX, &[1]).await,
        put(&mesh, "a", MAILBOX, &[2]).await,
        put(&mesh, "a", MAILBOX, &[3]).await,
        put(&mesh, "a", MAILBOX, &[4]).await,
    ];

    assert_eq!(
        answers,
        [Ok(()), Err(DENIED), Err(TransportError::TimedOut), Ok(())]
    );
}

#[tokio::test]
async fn a_put_takes_the_answer_of_its_mailbox_before_the_answer_of_any_put() {
    let mesh: Mesh = Mesh::default();
    mesh.answer_puts([Err(TransportError::TimedOut)]);
    mesh.answer_puts_into(MAILBOX, [Err(DENIED)]);

    assert_eq!(put(&mesh, "a", MAILBOX, &[1]).await, Err(DENIED));
    assert_eq!(
        put(&mesh, "a", OTHER_MAILBOX, &[2]).await,
        Err(TransportError::TimedOut)
    );
    assert_eq!(put(&mesh, "a", MAILBOX, &[3]).await, Ok(()));
}

#[tokio::test]
async fn every_put_is_remembered_and_only_a_stored_one_is_in_its_mailbox() {
    let mesh: Mesh = Mesh::default();
    mesh.answer_puts([Err(DENIED)]);
    let _ = put(&mesh, "a", MAILBOX, &[1]).await;
    put(&mesh, "b", MAILBOX, &[2]).await.unwrap();
    put(&mesh, "a", OTHER_MAILBOX, &[3]).await.unwrap();
    put(&mesh, "a", MAILBOX, &[4]).await.unwrap();

    assert_eq!(mesh.stored_in(MAILBOX), [vec![2], vec![4]]);
    assert_eq!(mesh.stored_in(OTHER_MAILBOX), [vec![3]]);
    assert_eq!(mesh.put_attempts(MAILBOX), 3, "the refused one included");
    assert_eq!(mesh.all_put_attempts(), 4);
    assert_eq!(
        mesh.put_mailboxes(),
        [MAILBOX, MAILBOX, OTHER_MAILBOX, MAILBOX].map(MailboxId::new)
    );
    assert_eq!(mesh.put_addresses(), ["a", "b", "a", "a"]);
}

#[tokio::test]
async fn every_intro_send_is_remembered_and_only_a_stored_one_has_a_recipient() {
    let mesh: Mesh = Mesh::default();
    let (first, second) = TestAccount::provisioning_a().two_devices();
    let account = *first.account_id().as_bytes();
    mesh.answer_intros([Err(IntroSendError::TicketRefused)]);

    let mut answers = Vec::new();
    for (address, device, blob) in [
        ("a", &first, vec![1]),
        ("b", &first, vec![2]),
        ("a", &second, vec![3]),
        ("a", &first, vec![4]),
        ("a", &second, vec![5]),
    ] {
        let mut node = mesh
            .connect_outbound(crate::port::NetworkEntry::public(), address)
            .await
            .unwrap();
        answers.push(node.send_intro(device, blob, SendPermit::for_test()).await);
    }

    assert_eq!(
        answers,
        [
            Err(IntroSendError::TicketRefused),
            Ok(()),
            Ok(()),
            Ok(()),
            Ok(())
        ]
    );
    assert_eq!(mesh.intro_attempts(), 5);
    assert_eq!(mesh.intro_addresses(), ["a", "b", "a", "a", "a"]);
    let stored: Vec<_> = mesh.stored_intros().into_iter().map(|i| i.blob).collect();
    assert_eq!(stored, [[2], [3], [4], [5]]);
    assert_eq!(
        mesh.intro_recipients(),
        [(account, 1), (account, 2), (account, 1), (account, 2)]
    );
    assert_eq!(mesh.intro_blob_for(account, 1), Some(vec![4]), "the last");
    assert_eq!(mesh.intro_blob_for(account, 2), Some(vec![5]));
    assert_eq!(mesh.intro_blob_for(account, 3), None);
    assert_eq!(mesh.intro_blob_for([0; 32], 1), None);
}

/// A registration of a new mailbox at `version`.
fn registration(version: u64) -> MailboxRegistration {
    let key = MailboxKey::generate_for_tests().unwrap();
    let write_key = MailboxWriteKey::generate_for_tests().unwrap();
    MailboxRegistration::sign(&key, version, &write_key.public_key().unwrap()).unwrap()
}

#[tokio::test]
async fn every_registration_is_remembered_and_only_an_accepted_one_is_registered() {
    let mesh: Mesh = Mesh::default();
    mesh.answer_registrations([Err(DENIED)]);
    let sent = [registration(3), registration(5), registration(6)];

    let mut answers = Vec::new();
    for (address, record) in ["a", "b", "c"].into_iter().zip(&sent) {
        let mut node = mesh
            .connect_own(&crate::NetworkId::public(), address)
            .await
            .unwrap();
        answers.push(node.register(record, SendPermit::for_test()).await);
    }

    assert_eq!(answers, [Err(DENIED), Ok(()), Ok(())]);
    assert_eq!(mesh.registrations_sent(), [3, 5, 6]);
    assert_eq!(
        mesh.registered_mailboxes(),
        sent.map(|record| record.mailbox_id()),
        "the mailbox of the refused one is listed too"
    );
    assert_eq!(mesh.registered_versions(), [5, 6]);
    let accepted: Vec<_> = mesh
        .registrations()
        .into_iter()
        .map(|(address, record)| (address, record.mailbox_id()))
        .collect();
    assert_eq!(
        accepted,
        [
            ("b".to_owned(), sent[1].mailbox_id()),
            ("c".to_owned(), sent[2].mailbox_id()),
        ]
    );
    assert_eq!(
        mesh.events(),
        [MeshEvent::Registered(5), MeshEvent::Registered(6)]
    );
}

#[tokio::test]
async fn a_connection_is_counted_in_its_class_also_when_the_node_does_not_answer() {
    let mesh: Mesh = Mesh::default();
    mesh.silence("b");
    for address in ["a", "b"] {
        let _ = mesh.connect_own(&crate::NetworkId::public(), address).await;
    }
    for address in ["b", "c"] {
        let _ = mesh
            .connect_outbound(crate::port::NetworkEntry::public(), address)
            .await;
    }
    for address in ["a", "b", "d"] {
        let _ = mesh
            .connect_directory(crate::port::NetworkEntry::public(), address)
            .await;
    }

    assert_eq!(mesh.own_connections(), ["a", "b"]);
    assert_eq!(mesh.node_connection_addresses(), ["a", "b", "b", "c"]);
    assert_eq!(mesh.node_connections(), 4);
    assert_eq!(mesh.directory_connections(), ["a", "b", "d"]);
    assert_eq!(mesh.connections(), 7);
}

#[tokio::test]
async fn a_silent_address_takes_no_class_n_and_no_directory_connection() {
    let mesh: Mesh = Mesh::default();
    mesh.silence("a");

    assert_eq!(
        mesh.connect_outbound(crate::port::NetworkEntry::public(), "a")
            .await
            .err(),
        Some(TransportError::TimedOut)
    );
    assert_eq!(
        mesh.connect_directory(crate::port::NetworkEntry::public(), "a")
            .await
            .err(),
        Some(TransportError::TimedOut)
    );
    assert!(
        mesh.connect_own(&crate::NetworkId::public(), "a")
            .await
            .is_ok(),
        "class U is not named"
    );
    assert!(
        mesh.connect_outbound(crate::port::NetworkEntry::public(), "b")
            .await
            .is_ok()
    );
    assert!(
        mesh.connect_directory(crate::port::NetworkEntry::public(), "b")
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn class_u_that_is_down_takes_no_connection_until_it_is_up_again() {
    let mesh: Mesh = Mesh::default();

    mesh.take_class_u_down();
    assert_eq!(
        mesh.connect_own(&crate::NetworkId::public(), "a")
            .await
            .err(),
        Some(TransportError::TimedOut)
    );
    assert!(
        mesh.connect_outbound(crate::port::NetworkEntry::public(), "a")
            .await
            .is_ok(),
        "class N works"
    );

    mesh.bring_class_u_up();
    assert!(
        mesh.connect_own(&crate::NetworkId::public(), "a")
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn a_node_has_one_peer_id_on_every_connection_and_refuses_the_linking_requests() {
    let mesh: Mesh = Mesh::default();
    let directory = mesh
        .connect_directory(crate::port::NetworkEntry::public(), "a")
        .await
        .unwrap();
    let mut outbound = mesh
        .connect_outbound(crate::port::NetworkEntry::public(), "a")
        .await
        .unwrap();

    assert_eq!(DirectoryNode::node_peer_id(&directory), b"mesh node");
    assert_eq!(LinkingNode::node_peer_id(&outbound), b"mesh node");
    assert_eq!(
        outbound.fetch_linking_bundle(&[1; 32]).await.err(),
        Some(DENIED)
    );
    assert_eq!(
        mesh.connect_linking(&crate::NetworkId::public(), "a")
            .await
            .err(),
        Some(DENIED)
    );
}
