// SPDX-License-Identifier: AGPL-3.0-only
//! What a message that carried a write grant hands out (ADR 0021 section 2.5;
//! spec section 4.5.5).
//!
//! The core inbox decrypts, binds, unpads and reads the payload envelope on
//! that one slice (a grant body that is not exactly one record refuses the
//! whole message there). It hands the text out as the plaintext and holds a
//! grant apart with the provenance of the record the message was opened on.
//! This module gives the grant to the gate (`gate.rs`, rows G1 and G2), which
//! decides whether it is kept, held or dropped, and strips it: what leaves the
//! profile inbox is [`Received`], the text (with its sender only when this open
//! confirmed it) or a control message, never a grant. A grant is judged by the
//! gate whatever the standing of the message: it is stored under the sender's
//! device address, and a send to that address runs the first-send fetch of the
//! open before it uses the grant. A grant that fails a check is dropped and
//! nothing is written: the text was already committed with the session, and the
//! next message or the intro path carries the grant again. No step logs
//! anything. The set of accepted correspondents is not touched here: a received
//! message never makes its sender one.
//!
//! A message of the own account's sibling carries no grant of this kind: the
//! sibling's batch has its own row (G5), and a write grant that comes with the
//! message is discarded here ([`Received::without_grant`]).

use std::{future::Future, pin::Pin, sync::Arc};

use pigeon_core::send::fetched_lists::ConfirmedSender;
use pigeon_core::{account::Account, inbox::OpenOutcome, payload::BlobSource};
use pigeon_crypto::clock::Clock;
use pigeon_proto::identity_records::NetworkId;
use zeroize::Zeroizing;

use super::gate::{AnswerNode, GrantSource, HeldGrant, IntroAnswer};
use crate::{
    device_account::DeviceAccount,
    profile::{
        Profile, VerifiedListFetch,
        pending_publication::{Attempt, RotationError},
    },
};

/// What one blob of the own mailbox came to once the normal handler opened it:
/// the text of a message, with its sender only when this open confirmed it, or
/// a control message, which no history, user interface, event or binding shows.
/// A write grant never leaves in it.
pub(crate) enum Received {
    /// A message whose sender a `DeviceList` served in this open confirmed
    /// (`pigeon_core::send::fetched_lists`, the receive side): its text, wiped on
    /// drop, and the confirmed device.
    Message(Zeroizing<Vec<u8>>, ConfirmedSender<VerifiedListFetch>),
    /// A message whose sender no list served in this open confirmed: its text,
    /// wiped on drop, and no sender. It is shown with no sender name (ADR 0002
    /// section 2.10, R7 receive side).
    Unconfirmed(Zeroizing<Vec<u8>>),
    /// A control message (grant-only): nothing to show.
    Control,
}

/// No content in a test failure message: the text is message content.
#[cfg(test)]
impl std::fmt::Debug for Received {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Message(..) => "Message(..)",
            Self::Unconfirmed(_) => "Unconfirmed(..)",
            Self::Control => "Control",
        })
    }
}

#[cfg(test)]
impl Received {
    /// The text of a message, confirmed or not, for the tests that expect one.
    pub(crate) fn as_slice(&self) -> &[u8] {
        match self {
            Self::Message(text, _) | Self::Unconfirmed(text) => text,
            Self::Control => panic!("a message was expected, a control message arrived"),
        }
    }

    /// The device that confirmed the sender, `None` for an unconfirmed message
    /// or a control message.
    pub(crate) fn confirmed_sender(
        &self,
    ) -> Option<&pigeon_crypto::identity_records::device_list::RemoteDevice> {
        match self {
            Self::Message(_, sender) => Some(sender.as_ref()),
            Self::Unconfirmed(_) | Self::Control => None,
        }
    }
}

/// The class N directory connection of a receiver, behind an object-safe seam so
/// that the receiver keeps its type parameters: the one thing a [`HeldGrant`] is
/// given to, and the directory of the answer an [`IntroAnswer`] stands for
/// (`device_send/grant_confirm.rs`).
pub(crate) trait HeldGrantConfirmer: crate::own_recheck::OwnListLearner {
    /// Keeps or drops `held` on this connection after the receive-side R3.
    /// Nothing is returned and nothing fails: a grant that is not kept is gone.
    fn confirm<'call>(
        &'call mut self,
        profile: &'call Profile,
        parts: (&'call Account, &'call Arc<dyn Clock>),
        held: HeldGrant,
    ) -> Pin<Box<dyn Future<Output = ()> + 'call>>;

    /// Runs the grant-only answer of `answer` for `network` with this
    /// connection as the directory of its seal and `node` as its class N
    /// connection (`Profile::answer_intro`, `sessions/intro_answer.rs`). Nothing is
    /// returned and nothing fails. A connection that cannot seal answers
    /// nothing: the token is dropped.
    fn answer_intro<'call>(
        &'call mut self,
        _profile: &'call Profile,
        _parts: (&'call DeviceAccount, &'call Arc<dyn Clock>),
        _answer: (IntroAnswer, &'call NetworkId),
        _node: &'call mut dyn AnswerNode,
    ) -> Pin<Box<dyn Future<Output = ()> + 'call>> {
        Box::pin(std::future::ready(()))
    }

    /// Refills the one-time prekeys of this connection's node for the open of
    /// `network` (`Profile::refill_one_time_prekeys`), the step of the receiver
    /// after its reads, and says whether a batch reached the node. No default
    /// body: a connection that does not refill must say so.
    fn refill_prekeys<'call>(
        &'call mut self,
        profile: &'call Profile,
        network: &'call NetworkId,
    ) -> Pin<Box<dyn Future<Output = Attempt> + 'call>>;

    /// Runs the static prekey step of the open on this connection's node
    /// (`Profile::keep_static_prekeys`, spec 3.2.1 rows P1 to P5), the step of
    /// the receiver after its reads and before the refill. No default body: a
    /// connection that does not keep the static prekeys must say so.
    fn keep_static_prekeys<'call>(
        &'call mut self,
        profile: &'call Profile,
    ) -> Pin<Box<dyn Future<Output = Result<(), RotationError>> + 'call>>;
}

impl Profile {
    /// Takes the grant out of `opened`, gives it to the gate (rows G1 and G2),
    /// and returns what is left to hand out: a message names its sender only
    /// with `standing`, the confirmation of this open (`ListsFetched::confirm`),
    /// the grant when the gate held it for the receive-side R3, and the token
    /// of the answer to an accepted correspondent's message read from the
    /// intro queue (`from`), minted for the device the open bound.
    pub(in crate::profile) fn received_holding(
        &self,
        mut opened: OpenOutcome,
        (source, from): (&GrantSource<'_>, BlobSource),
        standing: Option<ConfirmedSender<VerifiedListFetch>>,
    ) -> (Received, Option<HeldGrant>, Option<IntroAnswer>) {
        let held = opened
            .take_write_grant()
            .and_then(|grant| self.receive_grant(opened.provenance(), source, grant));
        let answer = IntroAnswer::minted(self, source.sender, from);
        (Received::of(opened, standing), held, answer)
    }
}

impl Received {
    /// What a message of the own account's sibling comes to: the same outcome
    /// as [`Profile::received_holding`] with no grant, because the grant of a
    /// sibling is the batch of row G5 and a write grant beside it is discarded
    /// here, not judged.
    pub(in crate::profile) fn without_grant(
        mut opened: OpenOutcome,
        standing: Option<ConfirmedSender<VerifiedListFetch>>,
    ) -> Self {
        drop(opened.take_write_grant());
        Self::of(opened, standing)
    }

    /// The outcome of the open `opened` once its grant was taken out: a control
    /// message, a message with its confirmed sender, or one with none.
    fn of(opened: OpenOutcome, standing: Option<ConfirmedSender<VerifiedListFetch>>) -> Self {
        match (opened.is_control(), standing) {
            (true, _) => Self::Control,
            (false, Some(sender)) => Self::Message(opened.plaintext, sender),
            (false, None) => Self::Unconfirmed(opened.plaintext),
        }
    }
}
