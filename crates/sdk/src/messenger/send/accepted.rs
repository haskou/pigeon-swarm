// SPDX-License-Identifier: AGPL-3.0-only
//! What a call answers once it made an account an accepted correspondent (ADR 0021 section 2.7):
//! the acceptance is committed before anything is sealed and nothing after it takes it back, so a
//! reply or a text that could not be made is told beside the acceptance, never in place of it.

use super::{Delivery, DeviceUnreachable, SendReport};
use crate::error::{AcceptedNotSent, SdkError};

/// Why no device has the reply of an accept and none will get it later: no node took a copy of it
/// and no copy is queued. It is the reason of the first device, in device-id order.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ReplyNotMade {
    /// The reply could not be sealed or stored: the device serves no key that can be used, the
    /// outbox is full, or a node stopped answering.
    #[error("the reply could not be made")]
    Failed(#[source] SdkError),
    /// The copy of the reply ended without a node taking it ([`Delivery::Unreachable`]).
    #[error(transparent)]
    Unreachable(#[from] DeviceUnreachable),
}

impl ReplyNotMade {
    /// The reason in `report`, `None` when a node took a copy or one is still queued.
    fn of(report: &SendReport) -> Option<Self> {
        let reasons: Option<Vec<Self>> = report
            .devices()
            .iter()
            .map(|(_, delivery)| match delivery {
                Delivery::Put | Delivery::Intro | Delivery::Queued => None,
                Delivery::Unreachable(device) => Some(Self::Unreachable(*device)),
                Delivery::Failed(error) => Some(Self::Failed(error.clone())),
            })
            .collect();
        reasons?.into_iter().next()
    }
}

/// What [`Messenger::accept`](crate::Messenger::accept) did. The account is an accepted
/// correspondent and the texts of its message request are in the chat history, whatever became
/// of the reply. Public data: a count and the report of the reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptReport {
    request_texts_deleted: usize,
    reply: Result<SendReport, ReplyNotMade>,
}

impl AcceptReport {
    /// How many texts of the message request were deleted, because the device that sent them is no
    /// longer in the device list of the account. They are not in the chat history and their sender
    /// is acknowledged nothing.
    #[must_use]
    pub const fn request_texts_deleted(&self) -> usize {
        self.request_texts_deleted
    }

    /// The reply, the grant-only message to each device of the account: a node took a copy of it,
    /// or a copy is queued and goes with the next resend.
    ///
    /// # Errors
    /// Why the reply was not made. The account is accepted all the same, and the next message to
    /// it can carry what the reply would have.
    pub const fn reply(&self) -> Result<&SendReport, &ReplyNotMade> {
        self.reply.as_ref()
    }

    /// [`AcceptReport::reply`], moved out.
    ///
    /// # Errors
    /// As [`AcceptReport::reply`].
    pub fn into_reply(self) -> Result<SendReport, ReplyNotMade> {
        self.reply
    }
}

/// What a delivery came to once the account it goes to was accepted.
pub(super) struct Delivered {
    /// How many texts of the message request the acceptance deleted; `None` when the account had
    /// no open request.
    pub(super) ended_request: Option<usize>,
    /// The report of the copies, or why none was committed.
    pub(super) sent: Result<SendReport, SdkError>,
}

impl Delivered {
    /// A report of a send that accepted nobody: its text waits for the keys of its contact.
    pub(super) const fn kept(report: SendReport) -> Self {
        Self {
            ended_request: None,
            sent: Ok(report),
        }
    }

    /// The answer of an accept.
    pub(super) fn into_accept(self) -> AcceptReport {
        let reply = match self.sent {
            Ok(report) => ReplyNotMade::of(&report).map_or(Ok(report), Err),
            Err(reason) => Err(ReplyNotMade::Failed(reason)),
        };
        AcceptReport {
            request_texts_deleted: self.ended_request.unwrap_or_default(),
            reply,
        }
    }

    /// The answer of a send.
    ///
    /// # Errors
    /// Why no copy was committed; [`SdkError::RequestAcceptedNotSent`] with that reason when the
    /// send accepted a message request.
    pub(super) fn into_send(self) -> Result<SendReport, SdkError> {
        match (self.sent, self.ended_request) {
            (Ok(report), ended) => Ok(report.with_request_texts_deleted(ended.unwrap_or_default())),
            (Err(reason), Some(request_texts_deleted)) => Err(SdkError::RequestAcceptedNotSent(
                Box::new(AcceptedNotSent {
                    request_texts_deleted,
                    reason,
                }),
            )),
            (Err(reason), None) => Err(reason),
        }
    }
}
