// SPDX-License-Identifier: AGPL-3.0-only
//! The invitation port: what the new device's linking needs from its published
//! invitation (ADR 0025 sections 2.6 and 2.8.3), without the libp2p types the
//! code carries.
//!
//! The SDK implements [`InvitationPort`] over its `Invitation`; the crate reads
//! the temporary queue through it, confirms what it judged and ends it.

use std::future::Future;

use pigeon_crypto::{
    clock::MaybeSend, identity_records::linking_bundle::temporary::TemporaryIdentity,
};
use pigeon_proto::mailbox_v1::IntroBlobName;

use crate::error::LinkingError;

/// What one read of the temporary queue found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PollOutcome {
    /// Blobs not handed out before, oldest first. They are untrusted: the
    /// checks N1 to N6 belong to the caller. `ReadIntro` does not remove a
    /// blob, so the invitation names each blob by the `SHA-256` of its bytes
    /// and hands each name out once (ADR 0025 section 2.8.3); a blob that
    /// comes back is not handed out again.
    Blobs(Vec<Vec<u8>>),
    /// Nothing new.
    Empty,
    /// The node answered `DENIED` while the invitation should be live: it lost
    /// the binding (a node restart deletes every linking row, ADR 0025 section
    /// 2.6.3). The old values are wiped and a new invitation with new values is
    /// published; the caller shows the code again and tells the user.
    Restarted,
    /// The grace is over; the invitation is wiped.
    Expired,
}

/// What one read found, whether the node's answer was full, and the names to
/// confirm once the blobs are judged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolledRound {
    /// What the read found.
    pub outcome: PollOutcome,
    /// The answer may have left blobs out (`MAX_GET_BLOBS` blobs or more than
    /// 768 KiB of them), so more may follow (N6).
    pub full: bool,
    /// The distinct names of every blob of the answer, ascending, which the
    /// caller confirms after it judged them ([`InvitationPort::confirm`]).
    pub names: Vec<IntroBlobName>,
}

/// One published invitation of the new device. It holds the secret temporary
/// identity in memory only and wipes it when it ends.
pub trait InvitationPort: Send {
    /// The code to show, as the implementation names it.
    type Code;

    /// The check code to show beside the code, as the implementation names it.
    type CheckCode;

    /// The code to show while the two minutes last.
    ///
    /// # Errors
    ///
    /// [`LinkingError::CodeExpired`] during the grace, when the code must not
    /// be shown any more; [`LinkingError::Ended`] after it.
    fn code(&self) -> Result<&Self::Code, LinkingError>;

    /// The check code to show beside the code, with the same phase gate as
    /// [`InvitationPort::code`].
    ///
    /// # Errors
    ///
    /// As [`InvitationPort::code`].
    fn check_code(&self) -> Result<Self::CheckCode, LinkingError>;

    /// The secret temporary identity, for the checks N1 to N6 and the reply
    /// envelope.
    ///
    /// # Errors
    ///
    /// [`LinkingError::Ended`] when the invitation is over.
    fn identity(&self) -> Result<&TemporaryIdentity, LinkingError>;

    /// Reads the temporary queue once, proven by the temporary device key (ADR
    /// 0025 section 2.8.3, "Reading"). A `DENIED` answer restarts the
    /// invitation with new values ([`PollOutcome::Restarted`]).
    ///
    /// # Errors
    ///
    /// [`LinkingError::Ended`] when the invitation is over;
    /// [`LinkingError::Transport`] when the read fails or the node refuses it
    /// with anything but `DENIED`; the error of a restart that finds no node,
    /// after which the invitation is over.
    fn poll_round(&mut self)
    -> impl Future<Output = Result<PolledRound, LinkingError>> + MaybeSend;

    /// Confirms `names`, the blobs a read returned and the caller has judged,
    /// so the node deletes them and the next read pages past them (ADR 0025
    /// section 2.8.3, "The confirm"). A refused or failed confirm leaves the
    /// invitation as it was.
    ///
    /// # Errors
    ///
    /// [`LinkingError::Ended`] when the invitation is over;
    /// [`LinkingError::Transport`] when the confirm fails or is refused.
    fn confirm(
        &mut self,
        names: &[IntroBlobName],
    ) -> impl Future<Output = Result<(), LinkingError>> + MaybeSend;

    /// Ends the invitation after a provisioning was accepted (N7): withdraws
    /// it at the node and wipes the values.
    ///
    /// # Errors
    ///
    /// [`LinkingError::Transport`] if the close fails; the values are wiped
    /// anyway and the node's own expiry removes the rest.
    fn complete(self) -> impl Future<Output = Result<(), LinkingError>> + MaybeSend
    where
        Self: Sized;

    /// Ends the invitation because the user gave up: the same close as
    /// [`InvitationPort::complete`].
    ///
    /// # Errors
    ///
    /// As [`InvitationPort::complete`].
    fn cancel(self) -> impl Future<Output = Result<(), LinkingError>> + MaybeSend
    where
        Self: Sized;
}
