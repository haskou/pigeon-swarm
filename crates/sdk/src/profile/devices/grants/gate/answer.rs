// SPDX-License-Identifier: AGPL-3.0-only
//! The gate half of the grant-only answer to an accepted correspondent's message
//! from the intro queue (spec section 4.5.5, way 2, third bullet; section 4.5.8,
//! "A contact that lost its grant"; state-table row W10, the trigger that row G13
//! heals through): the token an open mints, the refusal of row W10 for the
//! answer, and the port the answer is delivered on. The answer itself (bound B1,
//! the seals and the delivery) is `sessions/intro_answer.rs`: it seals on a stored
//! session, so it sits above `devices`, which cannot import `sessions`.
//!
//! **The token.** [`IntroAnswer::minted`] is its one constructor. The profile
//! inbox calls it from `Profile::received_holding`, which only the two branches
//! of a contact's message run, with the device decrypt-then-bind bound: it is
//! made only for a blob of the intro queue, and only when the sender's account is
//! an accepted correspondent, so a stranger's message request hands none.
//!
//! **The refusal.** [`Profile::intro_answer_refusal`] is row W10 for the answer,
//! and the first step of it: another account, an accepted correspondent, the
//! network listed by its held verified `IdentityDoc`, a mailbox of this device
//! there; no key is opened and no node is asked before it passed. It composes the
//! checks of `gate.rs`.

use std::{future::Future, pin::Pin};

use pigeon_core::payload::BlobSource;
use pigeon_crypto::{identity_records::device_list::RemoteDevice, mailbox_write_proof::PutSigner};
use pigeon_proto::{identity_records::NetworkId, mailbox_id::MailboxId};

use super::IntroAnswer;
use crate::{
    error::{GrantRefusal, IntroSendError, SdkError},
    port::{PutPermit, SendPermit},
    profile::Profile,
};

/// The class N connection an answer is delivered on: the one the receiver reads
/// its intro queue on (ADR 0021 section 2.13), never the class U connection of
/// the own mailbox. Object-safe, so the directory seam of the receiver can take
/// it.
pub(crate) trait AnswerNode {
    /// One `Put` of `blob` into `mailbox`, signed by `write_key`.
    fn put<'call>(
        &'call mut self,
        mailbox: &'call MailboxId,
        blob: Vec<u8>,
        write_key: &'call dyn PutSigner,
        permit: PutPermit<'call>,
    ) -> Pin<Box<dyn Future<Output = Result<(), SdkError>> + 'call>>;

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
    /// queue of an accepted correspondent's device. The one constructor of the
    /// token; the other checks of the answer are the answer's.
    pub(in crate::profile) fn minted(
        profile: &Profile,
        sender: &RemoteDevice,
        source: BlobSource,
    ) -> Option<Self> {
        match source {
            BlobSource::Mailbox => None,
            BlobSource::IntroQueue => matches!(
                profile.is_accepted_correspondent(sender.account_id()),
                Ok(true)
            )
            .then_some(Self { sender: *sender }),
        }
    }
}

impl Profile {
    /// Row W10 for the answer to the message `sender` left in the intro queue
    /// (`gate/answer.rs`, composed by `sessions/intro_answer.rs`): `Ok(Ok(()))`
    /// when a grant for `network` may go to it, else why none may. A device of
    /// the own account is refused first, as no accepted correspondent
    /// (`grant_refusal` alone would let it through); then the checks of
    /// [`Profile::grant_refusal`] against the verified `IdentityDoc` the
    /// profile holds, and a peer whose contact is not
    /// held lists no network. Reads no key and asks no node.
    ///
    /// # Errors
    /// [`SdkError::Store`] when the contact, the correspondents or the own
    /// mailboxes cannot be read.
    pub(crate) fn intro_answer_refusal(
        &self,
        sender: &RemoteDevice,
        network: &NetworkId,
    ) -> Result<Result<(), GrantRefusal>, SdkError> {
        if self.other_account(sender).is_err() {
            return Ok(Err(GrantRefusal::NotACorrespondent));
        }
        let Some(held) = self.read_contact(sender.account_id())? else {
            return Ok(Err(GrantRefusal::NetworkNotListed));
        };
        self.grant_refusal(
            sender.account_id(),
            Some(held.contact.identity_doc()),
            network,
        )
    }
}
