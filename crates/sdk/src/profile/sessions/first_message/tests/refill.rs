// SPDX-License-Identifier: AGPL-3.0-only
//! A first message from a one-time prekey that a refill made (spec 3.2,
//! "Prekey refresh"; ADR 0014 section 2.6.1), on a real profile with real
//! libsignal sessions. The node of the refill is a double that stores what it is
//! sent; the profile, the keys, the sessions and the first messages are real.
//!
//! The inbox keeps the held set it read when it was built, so a key another
//! handle of the profile refilled or spent after that is only seen because the
//! inbox is built again for every blob that starts a session.

use std::future::Future;

use pigeon_proto::directory::PrekeyBatch;
use pigeon_proto::directory::{DirectoryRequest, DirectoryResponse};

use super::*;
use crate::{
    directory::DirectoryClient,
    error::TransportError,
    port::{DirectoryNode, ViaClient},
};

/// A node that stores every key it is sent and answers with its pool size.
/// Stays a hand double: it stores the batches it is sent and answers with the pool
/// size, which `Mesh` does not keep.
struct StoringNode {
    pool: u32,
    batches: Vec<PrekeyBatch>,
}

impl DirectoryNode for StoringNode {
    fn node_peer_id(&self) -> Vec<u8> {
        NODE_PEER_ID.to_vec()
    }

    fn request(
        &mut self,
        request: DirectoryRequest,
        _via: &ViaClient,
    ) -> impl Future<Output = Result<DirectoryResponse, TransportError>> + Send {
        let result = match request {
            DirectoryRequest::PublishPrekeys(batch) => {
                self.pool += u32::try_from(batch.one_time_prekeys.len()).unwrap();
                self.batches.push(*batch);
                Ok(DirectoryResponse::PublishPrekeys {
                    stored: self.pool,
                    rejected: 0,
                })
            }
            DirectoryRequest::PublishRecord { .. }
            | DirectoryRequest::FetchRecord { .. }
            | DirectoryRequest::PublishBundle(_)
            | DirectoryRequest::FetchBundle { .. }
            | DirectoryRequest::PublishHandle { .. }
            | DirectoryRequest::LookupHandle { .. }
            | DirectoryRequest::SearchHandles { .. }
            | DirectoryRequest::ProveAccess(_)
            | DirectoryRequest::OpenNetwork { .. }
            | DirectoryRequest::UnreadableOpenNetwork(_)
            | DirectoryRequest::Unreadable(_) => Err(TransportError::UnexpectedResponse),
        };
        std::future::ready(result)
    }
}

/// Refills the pool of `profile` at a node that already holds `pool` keys, and
/// returns the public halves of the new keys.
async fn refill(profile: &Profile, pool: u32) -> Vec<OneTimePrekey> {
    let mut directory = DirectoryClient::new(StoringNode {
        pool,
        batches: Vec::new(),
    });
    profile
        .refill_for_tests(&crate::test_network::network(b"public"), &mut directory)
        .await
        .result
        .unwrap();
    let mut batches = directory.into_node().batches;
    assert_eq!(batches.len(), 1, "one batch for one refill");
    batches.remove(0).one_time_prekeys
}

/// A first message from `from` that names `key`, a key the receiver published
/// after its first batch.
fn first_message_naming(
    receiver: &Receiver,
    from: &Sender,
    key: &OneTimePrekey,
    text: &[u8],
) -> Vec<u8> {
    let mut conversation = OutboundConversation::start_to_device(
        &from.device.account,
        &receiver.device.remote,
        &receiver.device.bundle,
        Some(key),
        clock(),
    )
    .unwrap();
    from.seal(&mut conversation, text)
}

/// Without the record a refill can draw an id that is held, and the merge refuses the batch.
#[test]
fn every_id_a_fresh_receiver_holds_is_recorded_as_used() {
    let bob = receiver(10);

    let used = bob.profile.used_prekey_ids().unwrap();

    let held = bob.held_ids();
    assert_eq!(held.len(), 10);
    assert!(held.iter().all(|id| used.contains(*id)));
    assert_eq!(used.len(), held.len());
}

#[tokio::test]
async fn a_first_message_from_a_refilled_key_opens_and_spends_that_key() {
    let bob = receiver(10);
    let alice = sender("alice");
    let refilled = refill(&bob.profile, 10).await;
    assert_eq!(refilled.len(), 90, "the room under the cap of 100");
    let first = first_message_naming(&bob, &alice, &refilled[0], b"to a refilled key");

    let plaintext = bob
        .profile
        .inbox(clock())
        .read(&bob.device.account, &first)
        .unwrap();

    assert_eq!(plaintext.as_slice(), b"to a refilled key");
    let held = sorted(bob.held_ids());
    assert_eq!(held.len(), 99, "only the key that was named is spent");
    assert!(!held.contains(&refilled[0].id));
    assert!(refilled[1..].iter().all(|key| held.contains(&key.id)));
    assert!(bob.published_ids().iter().all(|id| held.contains(id)));
}

#[tokio::test]
async fn an_inbox_built_before_the_refill_of_another_handle_opens_a_message_to_a_refilled_key() {
    let bob = receiver(10);
    let (alice, carol) = (sender("alice"), sender("carol"));
    let mut inbox = bob.profile.inbox(clock());
    let warm = bob.first_message_from(&alice, 0, b"builds the inbox");
    inbox.read(&bob.device.account, &warm).unwrap();
    // Another handle of the profile tops up the pool after the inbox was built.
    let other = bob.restarted();
    let refilled = refill(&other, 9).await;
    let from_carol = first_message_naming(&bob, &carol, &refilled[0], b"to a key it never saw");

    let plaintext = inbox.read(&bob.device.account, &from_carol).unwrap();

    assert_eq!(plaintext.as_slice(), b"to a key it never saw");
    let held = bob.held_ids();
    assert!(!held.contains(&refilled[0].id), "that key is spent");
    assert!(refilled[1..].iter().all(|key| held.contains(&key.id)));
}

#[tokio::test]
async fn a_key_another_handle_spent_is_refused_by_the_inbox_that_saw_it_held() {
    let bob = receiver(3);
    let (alice, carol) = (sender("alice"), sender("carol"));
    let published = bob.published_ids();
    let mut inbox = bob.profile.inbox(clock());
    let warm = bob.first_message_from(&alice, 0, b"builds the inbox");
    inbox.read(&bob.device.account, &warm).unwrap();
    // Another handle spends the key that the inbox still holds.
    let other = bob.restarted();
    let dave = sender("dave");
    let spend = bob.first_message_from(&dave, 1, b"spends the second key");
    other
        .inbox(clock())
        .read(&bob.device.account, &spend)
        .unwrap();
    let held_before = sorted(bob.held_ids());
    let from_carol = bob.first_message_from(&carol, 1, b"names a spent key");

    let refused = inbox.read(&bob.device.account, &from_carol);

    assert!(refused.is_err(), "a spent key opens nothing");
    assert_eq!(
        sorted(bob.held_ids()),
        held_before,
        "and burns no other key"
    );
    assert_eq!(held_before, vec![published[2]]);
    assert!(bob.contact_of(&carol).is_none());
}
