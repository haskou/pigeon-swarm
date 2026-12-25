// SPDX-License-Identifier: AGPL-3.0-only
//! The command that answers a change of the own device list: one run in the owner thread with no
//! await and no request, so it is never cut short half way.

use super::Session;
use crate::{
    AnswerError, NoticeAnswer,
    handle::{HandleError, OwnDeviceChangeId, command::Reply, wire::Slot},
    port::{DirectoryConnector, LinkingConnector, NodeConnector},
};

impl<C> Session<'_, '_, C>
where
    C: NodeConnector + DirectoryConnector + LinkingConnector + 'static,
{
    /// Stores the answer to one change. An id of another owner thread is an unknown change, which
    /// is decided before any record is read.
    pub(super) fn answer_own_device_change(
        &mut self,
        change: Slot<OwnDeviceChangeId>,
        answer: Slot<NoticeAnswer>,
        reply: Reply<()>,
    ) {
        let answered = match change.into_inner().change_in(self.owner) {
            Some(change) => self
                .profile
                .answer_own_device_list_change(change, answer.into_inner()),
            None => Err(AnswerError::UnknownChange),
        };
        reply.send(answered.map_err(|error| match error {
            AnswerError::Own(error) => HandleError::Sdk(error),
            refused @ (AnswerError::UnknownChange | AnswerError::AlreadyAnswered) => {
                HandleError::OwnDeviceAnswer(refused)
            }
        }));
    }
}
