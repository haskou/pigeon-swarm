// SPDX-License-Identifier: AGPL-3.0-only
//! The gate half of the grant-only answer to an accepted correspondent's
//! message from the intro queue (spec sections 4.5.5 and 4.5.8; state-table row
//! W10, which row G13 heals through): the token an open mints, the refusal of
//! row W10 for the answer and the port the answer is delivered on. The answer
//! itself (bound B1, the seals, the delivery) is `sessions/intro_answer.rs`,
//! above `devices`.
//!
//! [`IntroAnswer::minted`] is the token's one constructor. The profile inbox
//! calls it from `Profile::received_holding`, which only the two branches of a
//! contact's message run, with the device decrypt-then-bind bound: only for a
//! blob of the intro queue and only when the sender's account is an accepted
//! correspondent, so a stranger's message request hands none.
//! [`Profile::intro_answer_refusal`] is row W10 for the answer, its first step:
//! it loads the facts and asks `send_refusal` of `pigeon_core::grants::gate`;
//! no grant is built and no node asked before it passed.

use std::{future::Future, pin::Pin};

use pigeon_core::{
    grants::gate::{GrantRefusal, NetworkFacts, SendFacts, send_refusal},
    payload::BlobSource,
};
use pigeon_crypto::{identity_records::device_list::RemoteDevice, write_grant::ReceivedWriteGrant};
use pigeon_proto::identity_records::NetworkId;

use super::IntroAnswer;
use crate::{
    error::{IntroSendError, SdkError},
    grant_node::is_canonical,
    port::SendPermit,
    profile::Profile,
};

/// The class N connection an answer is delivered on: the one the receiver reads
/// its intro queue on (ADR 0021 section 2.13), never the class U connection of
/// the own mailbox. It only sends into an intro queue: the answer is never a
/// `Put` (ADR 0021 section 2.16). Object-safe, so the directory seam of the
/// receiver can take it.
pub(crate) trait AnswerNode {
    /// One `ReserveIntro` with `PutIntro` of `blob` into the intro queue of
    /// `device`.
    fn send_intro<'call>(
        &'call mut self,
        device: &'call RemoteDevice,
        blob: Vec<u8>,
        permit: SendPermit<'call>,
    ) -> Pin<Box<dyn Future<Output = Result<(), IntroSendError>> + 'call>>;
}

impl IntroAnswer {
    /// The token of the answer to the message `sender` sent, which an open of a
    /// contact's blob from `source` bound: `Some` only for a blob of the intro
    /// queue of an accepted correspondent's device that is not a `repeat`, a
    /// control message whose grant this device already held at its version
    /// ([`Profile::holds_grant_of`]). The one constructor of the token; the
    /// other checks of the answer are the answer's.
    ///
    /// Every answer is itself a control message in the other device's intro
    /// queue (ADR 0021 section 2.16), and bound B1 lives for one open only. A
    /// repeat brought nothing new, so it is not answered: each device answers
    /// a given version of the other's grant once, and the exchange ends across
    /// opens too (ADR 0021 section 2.7.1). A message with text is always
    /// answered, and so is a control message with a grant not held yet, the
    /// heal of a lost or stale grant.
    pub(in crate::profile) fn minted(
        profile: &Profile,
        sender: &RemoteDevice,
        source: BlobSource,
        repeat: bool,
    ) -> Option<Self> {
        match source {
            BlobSource::Mailbox => None,
            BlobSource::IntroQueue if repeat => None,
            BlobSource::IntroQueue => matches!(
                profile.is_accepted_correspondent(sender.account_id()),
                Ok(true)
            )
            .then_some(Self { sender: *sender }),
        }
    }
}

impl Profile {
    /// Whether this device holds a grant of `sender` in the network of `grant`
    /// at the version of `grant` or a higher one, or `grant` names a node that is
    /// not canonical: the grant brought nothing new, or nothing that can be kept,
    /// and no answer is minted for it.
    /// Reads the public header only, no key. `false` for no grant, and for a
    /// store that cannot be read (the answer stays, bound B1 limits it).
    pub(in crate::profile) fn holds_grant_of(
        &self,
        sender: &RemoteDevice,
        grant: Option<&ReceivedWriteGrant>,
    ) -> bool {
        grant.is_some_and(|grant| {
            !is_canonical(grant.node())
                || matches!(
                    self.held_grant_version(sender, grant.network_id()),
                    Ok(Some(held)) if held >= grant.registration_version()
                )
        })
    }

    /// Row W10 for the answer to the message `sender` left in the intro queue:
    /// `Ok(Ok(()))` when a grant for `network` may go to it, else why none may.
    /// The verdict refuses a device of the own account first; a peer whose
    /// contact is not held lists no network. Builds no grant, asks no node.
    /// Errors: `SdkError::Store`.
    pub(crate) fn intro_answer_refusal(
        &self,
        sender: &RemoteDevice,
        network: &NetworkId,
    ) -> Result<Result<(), GrantRefusal>, SdkError> {
        let held = self.read_contact(sender.account_id())?;
        let listed: &[NetworkId] = held
            .as_ref()
            .map_or(&[], |read| read.contact.identity_doc_crypto().network_ids());
        let accepted_correspondent = self.is_accepted_correspondent(sender.account_id())?;
        let own_mailboxes = self.own_mailbox_networks()?;
        let mailbox_nodes = self.mailbox_node_networks(network)?;
        Ok(send_refusal(&SendFacts::IntroAnswer {
            own_account: &self.account_id,
            sender,
            accepted_correspondent,
            networks: NetworkFacts {
                network,
                listed,
                own_mailboxes: &own_mailboxes,
            },
            mailbox_nodes: &mailbox_nodes,
        }))
    }
}
