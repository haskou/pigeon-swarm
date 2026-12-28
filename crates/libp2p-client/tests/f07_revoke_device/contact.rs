// SPDX-License-Identifier: AGPL-3.0-only
//! What the contact B does and holds in the flow: the grants it holds, its next
//! `Put` through the product's `Messenger`, its fetch of the `DeviceList`, the
//! late messages of the second device that it opens through the product's inbox,
//! and the removed devices it is shown.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used, dead_code)]
#![allow(
    clippy::large_futures,
    reason = "the messaging futures hold a libp2p connection and the sessions; the test awaits them once, on its own stack"
)]

use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use pigeon_platform::clock::SystemClock;
use pigeon_proto::mailbox_id::MailboxId;
use pigeon_sdk::{
    ContactDeviceChange, ContactDeviceChangeKind, InboxOutcome, Messenger,
    port::{OutboundNode as _, OwnMailboxNode as _},
};

use super::{
    Answer, Device, GrantView, Opened, attacks,
    tap::Actor,
    world::{CONTACT_NODE, Member, World, account_roles, contact_roles, network},
};

/// What B writes when the scene asks it to.
const NEXT_MESSAGE: &[u8] = b"F07 next message, contact to the account";

/// The grant `holder` keeps for `mailbox`, read from its grant store.
pub fn grant_view(holder: &Member, mailbox: &MailboxId) -> Option<GrantView> {
    let grants = holder.profile.received_grants_for_test().unwrap();
    grants
        .iter()
        .map(|(_, grant)| grant)
        .find(|grant| grant.mailbox_id() == mailbox)
        .map(|grant| GrantView {
            registration_version: grant.registration_version(),
            write_public_key: grant.write_key().public_key().unwrap().serialize().to_vec(),
        })
}

impl World {
    /// The grant for the mailbox of `of` that `holder` holds.
    pub fn grant_held_by(&self, holder: &Member, of: Device) -> Option<GrantView> {
        grant_view(holder, &World::mailbox_of(self.member(of)).mailbox_id())
    }

    /// The card of the account A: what B is given to write to it.
    async fn account_card(&self) -> pigeon_sdk::ContactCard {
        let messenger = Messenger::new(
            self.wire.tap(Actor::First),
            &self.first.profile,
            Arc::new(SystemClock),
        )
        .unwrap();
        messenger
            .contact_card(
                &pigeon_sdk::NetworkId::public(),
                &account_roles(&self.addresses),
            )
            .await
            .unwrap()
    }

    /// B writes its next message to the account through the product's
    /// `Messenger`; the answer is the node's answer to its `Put` into the mailbox
    /// of the first device, as the tap of B recorded it.
    pub async fn contact_puts(&self) -> Answer {
        let card = self.account_card().await;
        let first = World::mailbox_of(&self.first).mailbox_id();
        // Only the `Put`s of this send count: the ones before it are not its answer.
        let earlier = self.wire.answers_to_puts(Actor::Contact, &first).len();
        let messenger = Messenger::new(
            self.wire.tap(Actor::Contact),
            &self.contact.profile,
            Arc::new(SystemClock),
        )
        .unwrap();
        let mut inbox = messenger
            .publish_inbox(&network(), &contact_roles(&self.addresses))
            .await
            .unwrap();
        messenger
            .send(&mut inbox, &card, &network(), NEXT_MESSAGE)
            .await
            .unwrap();
        let mut answers = self
            .wire
            .answers_to_puts(Actor::Contact, &first)
            .into_iter()
            .skip(earlier);
        match (answers.next(), answers.next()) {
            (Some(result), None) => attacks::answer_of(result),
            (None, _) => Answer::Other("B put nothing into the mailbox of the first device".into()),
            (Some(_), Some(_)) => {
                Answer::Other("B put more than once into the mailbox of the first device".into())
            }
        }
    }

    /// B fetches the `DeviceList` of the account A from a node the way the first
    /// step of a send does, and stores it.
    pub async fn contact_fetches_the_list(&self) {
        let card = self.account_card().await;
        let messenger = Messenger::new(
            self.wire.tap(Actor::Contact),
            &self.contact.profile,
            Arc::new(SystemClock),
        )
        .unwrap();
        messenger
            .confirm_senders(&pigeon_sdk::NetworkId::public(), &card)
            .await
            .unwrap();
    }

    /// B opens late message `index` of the second device: the sealed blob goes to
    /// the node of B's mailbox now (with the write key the second device holds for
    /// it), B reads it there and the product's inbox opens it.
    pub async fn contact_opens_late(&self, index: usize) -> Opened {
        let held = self
            .wire
            .held_puts(Actor::Second)
            .get(index)
            .cloned()
            .expect("the second device sealed this late message");
        let mailbox = World::mailbox_of(&self.contact);
        let granted = self.second.profile.received_grants_for_test().unwrap();
        let grant = granted
            .iter()
            .map(|(_, grant)| grant)
            .find(|grant| *grant.mailbox_id() == held.mailbox)
            .expect("the second device holds the grant of the mailbox of B");
        let mut outbound = crate::support::connect_outbound(self.node(CONTACT_NODE))
            .await
            .unwrap();
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();
        outbound
            .put(
                &held.mailbox,
                held.blob.clone(),
                grant.write_key(),
                u64::try_from(now_ms).unwrap(),
                self.sender.permit().into(),
            )
            .await
            .expect("the node takes the late message");
        let blobs = crate::support::connect_own(self.node(CONTACT_NODE))
            .await
            .unwrap()
            .fetch(mailbox.mailbox_key())
            .await
            .unwrap();
        let blob = blobs
            .iter()
            .find(|blob| **blob == held.blob)
            .expect("the node holds the late message");
        let mut inbox = self.contact.profile.inbox(Arc::new(SystemClock));
        match inbox.open_or_link(&self.contact.handle, blob).await {
            Ok(
                InboxOutcome::Message(..)
                | InboxOutcome::UnconfirmedMessage(_)
                | InboxOutcome::MessageRequest { .. },
            ) => Opened::Accepted,
            Ok(InboxOutcome::Control) => Opened::Other("a control message".into()),
            Ok(InboxOutcome::Linking(_)) => Opened::Other("a linking event".into()),
            Err(error) => attacks::opened_error(&error),
        }
    }

    /// How many removed devices of the account A the lines of B count.
    pub fn removed_devices_shown(&self) -> u32 {
        self.contact
            .profile
            .contact_device_changes(self.first.account_id)
            .unwrap()
            .iter()
            .filter(|change| change.kind() == ContactDeviceChangeKind::Removed)
            .map(ContactDeviceChange::count)
            .sum()
    }
}
