// SPDX-License-Identifier: AGPL-3.0-only
//! The commands of the own account's devices that read the profile file and make no request: the
//! list of the devices, the list of the notices of the own device list and the answer to one of
//! its changes. Each is one run in the owner thread with no await, so it is never cut short half
//! way.

use super::Session;
use crate::{
    AnswerError, NoticeAnswer, OwnDeviceRow,
    handle::{HandleError, OwnDeviceChange, OwnDeviceChangeId, command::Reply, wire::Slot},
    port::{DirectoryConnector, LinkingConnector, NodeConnector},
};

impl<C> Session<'_, '_, C>
where
    C: NodeConnector + DirectoryConnector + LinkingConnector + 'static,
{
    /// Gives the rows that the profile builds from its held own list and its observed set.
    pub(super) fn own_devices(&mut self, reply: Reply<Vec<OwnDeviceRow>>) {
        reply.send_sdk(self.profile.own_device_rows());
    }

    /// Gives the pending notices of the own device list, grouped by change. A record that does
    /// not decode is an error, never an empty list.
    pub(super) fn own_device_notices(&mut self, reply: Reply<Vec<OwnDeviceChange>>) {
        let owner = self.owner;
        reply.send_sdk(
            self.profile
                .pending_own_device_notices()
                .map(|notices| OwnDeviceChange::group(owner, notices)),
        );
    }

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
