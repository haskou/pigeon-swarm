// SPDX-License-Identifier: AGPL-3.0-only
//! The actions of the revoked device, and of whoever holds its keys, at the nodes
//! after the revocation, and the facts about that device that the scene reads:
//! the write key it holds, its intro read, its prekey batch, its own mailbox, its
//! sends, its notice. A removed device signs nothing (D16), so the actions that
//! need a signature of its keys are the actions of the test with the keys it
//! read out of the profile of that device, with the permit of a sender that is no
//! profile (`TestSender`): the node sees the proof and nothing else.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used, dead_code)]
#![allow(
    clippy::large_futures,
    reason = "the messaging futures hold a libp2p connection and the sessions; the test awaits them once, on its own stack"
)]

use crate::support::bundle_wire::BundleDirectory;
use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use pigeon_core::registration::{
    PublicationRoom, draw_one_time_prekeys, sign_drawn_one_time_prekeys,
};
use pigeon_crypto::intro_queue_key::intro_queue_key;
use pigeon_platform::clock::SystemClock;
use pigeon_proto::directory::ErrorCode as DirectoryErrorCode;
use pigeon_proto::mailbox_v1::ErrorCode;
use pigeon_sdk::{
    Messenger,
    error::{SdkError, TransportError},
    port::{IntroNode as _, OutboundNode as _, OwnIntroQueue, OwnMailboxNode as _},
    profile::{InboxError, ReceiveError},
};

use super::{
    Answer, Opened, OwnDeviceNotice, Read, node_store,
    tap::Actor,
    world::{ACCOUNT_NODE, BUNDLE_NODE, PREKEYS, World, account_roles, contact_roles, network},
};
use crate::support;

/// The size of the blob the test puts: one bucket of a mailbox blob.
const BLOB_BYTES: usize = 4096;

/// The answer of a node to a write, as the scene reports it.
pub fn answer_of(result: Result<(), TransportError>) -> Answer {
    match result {
        Ok(()) => Answer::Accepted,
        Err(TransportError::Rejected(ErrorCode::Denied)) => Answer::Denied,
        Err(TransportError::DirectoryRefused {
            code: DirectoryErrorCode::DeviceNotActive,
            ..
        }) => Answer::DeviceNotActive,
        Err(other) => Answer::Other(other.to_string()),
    }
}

/// The answer of a node to a read, as the scene reports it.
fn read_of(result: Result<Vec<Vec<u8>>, TransportError>) -> Read {
    match result {
        Ok(blobs) => Read::Served { blobs: blobs.len() },
        Err(TransportError::Rejected(ErrorCode::Denied)) => Read::Denied,
        Err(other) => Read::Other(other.to_string()),
    }
}

/// What the product's inbox said about a blob it did not open.
pub fn opened_error(error: &InboxError) -> Opened {
    match error {
        // The held list names no active holder of the label: the blob is refused
        // for good (spec section 3.10.4).
        InboxError::Receive(ReceiveError::NoActiveHolder) => Opened::Refused,
        other => Opened::Other(format!("{other:?}")),
    }
}

impl World {
    /// A `Put` into the mailbox of the first device signed with the private write
    /// key the second device holds for it; a fresh blob each time.
    pub async fn put_with_held_key(&self) -> Answer {
        let target = World::mailbox_of(&self.first).mailbox_id();
        let granted = self.second.profile.received_grants_for_test().unwrap();
        let grant = granted
            .iter()
            .map(|(_, grant)| grant)
            .find(|grant| *grant.mailbox_id() == target)
            .expect("the second device holds a grant of the mailbox of the first");
        let mut blob = vec![0_u8; BLOB_BYTES];
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
            .to_be_bytes();
        blob[..stamp.len()].copy_from_slice(&stamp);
        let mut node = crate::support::connect_outbound(self.node(ACCOUNT_NODE))
            .await
            .unwrap();
        let result = node
            .put(
                &target,
                blob,
                grant.write_key(),
                support::now_ms(),
                self.sender.permit().into(),
            )
            .await;
        answer_of(result)
    }

    /// How many requests the second device puts on the wire when it tries to send
    /// a message to the contact, from the opening of its inbox to the answer.
    pub async fn requests_of_a_send(&self) -> usize {
        let actor = Actor::Second;
        self.wire.reset_requests(actor);
        let outcome = async {
            let messenger = Messenger::new(
                self.wire.tap(actor),
                &self.second.profile,
                Arc::new(SystemClock),
            )?;
            let mut inbox = messenger
                .publish_inbox(&network(), &account_roles(&self.addresses))
                .await?;
            let contact = Messenger::new(
                self.wire.tap(Actor::Contact),
                &self.contact.profile,
                Arc::new(SystemClock),
            )?;
            let card = contact
                .contact_card(&contact_roles(&self.addresses))
                .await?;
            messenger
                .send(
                    &mut inbox,
                    &card,
                    &network(),
                    b"F07 a send of the second device",
                )
                .await
        }
        .await;
        let _ = outcome;
        self.wire.requests(actor)
    }

    /// The blobs the first node holds in the intro queue of the second device.
    pub fn intro_blobs_of_second(&self) -> usize {
        let queue = intro_queue_key(
            self.second.account_id.as_bytes(),
            self.second.profile.device_id().get(),
        );
        node_store::intro_blobs(self.data_dir(BUNDLE_NODE), &queue)
    }

    /// The second device reads its intro queue at the bundle node.
    pub async fn second_reads_intro(&self) -> Read {
        let mut node = crate::support::connect_outbound(self.node(BUNDLE_NODE))
            .await
            .unwrap();
        let queue = OwnIntroQueue::of(&self.second.profile);
        let signer = match self.second.profile.intro_signer_for_test() {
            Ok(signer) => signer,
            Err(SdkError::OwnDeviceRemoved) => return Read::Withheld,
            Err(other) => return Read::Other(other.to_string()),
        };
        read_of(node.read_own_intro(&queue, signer).await)
    }

    /// The second device reads its own mailbox at the node that holds it.
    pub async fn second_reads_mailbox(&self) -> Read {
        let mailbox = World::mailbox_of(&self.second);
        let mut node = crate::support::connect_own(self.node(ACCOUNT_NODE))
            .await
            .unwrap();
        read_of(node.fetch(mailbox.mailbox_key()).await)
    }

    /// The second device publishes a fresh one-time prekey batch at the bundle
    /// node, signed by its device key.
    pub async fn second_publishes_prekeys(&mut self) -> Answer {
        let mut directory = BundleDirectory::at(self.node(BUNDLE_NODE)).await;
        self.prekey_sequence += 1;
        let room = PublicationRoom::check(self.second_prekeys.one_time_prekey_ids().len(), PREKEYS)
            .unwrap();
        let batch = sign_drawn_one_time_prekeys(
            &self
                .second_account
                .batch_signer(self.second.profile.device_key_for_test())
                .unwrap(),
            &mut self.second_prekeys,
            &directory.node_peer_id(),
            self.prekey_sequence,
            draw_one_time_prekeys(room, &[], &|_| false).unwrap(),
        )
        .expect("a prekey batch");
        match directory.publish_prekeys(batch, self.sender.permit()).await {
            Ok(_) => Answer::Accepted,
            Err(error) => answer_of(Err(error)),
        }
    }

    /// The notice the second device holds about itself, read from its profile.
    pub fn second_notice(&self) -> OwnDeviceNotice {
        let notices = self.second.profile.pending_own_device_notices().unwrap();
        match notices.as_slice() {
            [] => OwnDeviceNotice::None,
            [notice] => match notice.notice().kind() {
                pigeon_sdk::OwnDeviceNoticeKind::ThisDeviceRemoved => {
                    OwnDeviceNotice::ThisDeviceRemoved
                }
                other => OwnDeviceNotice::Other(format!("{other:?}")),
            },
            many => OwnDeviceNotice::Other(format!("{} notices", many.len())),
        }
    }
}
