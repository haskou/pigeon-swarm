// SPDX-License-Identifier: AGPL-3.0-only
//! What a front end reads of a sent message by the id of its history row, and which contacts
//! still have something to send (ADR 0021 section 2.6.2, "The id of a sent message" and "What is
//! left"): both are read from the profile alone and ask no node.
//!
//! These are local data: none of them is sent, none carries a key, an address or a blob, and the
//! ids and states are the types of this crate. The rules and the rows are in
//! `pigeon_core::history`, `pigeon_store::history` and `pigeon_store::outbox`.

use pigeon_store::outbox::ToSendKinds as StoredKinds;
use pigeon_store::{
    error::{HistoryError, StoreError},
    history::{CopyOfRow as StoredCopy, RowDelivery as StoredDelivery},
};

use super::copies::{DeliveryState, HistoryRowId};
use crate::{
    error::SdkError,
    identifiers::{AccountId, DeviceId},
    messenger::Messenger,
    port::{DirectoryConnector, NodeConnector},
};

/// Where the copy of a message for one device is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "a copy is in the outbox or it ended and was pruned, which a chat screen words each its own way"
)]
pub enum CopyOfRow {
    /// The copy is in the outbox in this state, or ended with it and its record is still held.
    State(DeliveryState),
    /// The copy ended and its finished record was pruned: nothing is waiting, and what became of
    /// it is not known any more. It is never shown as waiting.
    Gone,
}

/// The copy of a message for one device of the recipient and where it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceDelivery {
    device: DeviceId,
    copy: CopyOfRow,
}

impl DeviceDelivery {
    /// The delivery of the copy for the device `device` (1 to 127) as it is, for a test.
    #[cfg(test)]
    pub(crate) fn for_tests(device: u8, copy: CopyOfRow) -> Self {
        Self {
            device: DeviceId::from_crypto(pigeon_crypto::device::DeviceId::new(device).unwrap()),
            copy,
        }
    }

    /// The device the copy is for.
    #[must_use]
    pub const fn device(&self) -> DeviceId {
        self.device
    }

    /// Where the copy is.
    #[must_use]
    pub const fn copy(&self) -> CopyOfRow {
        self.copy
    }
}

/// What the id of a history row answers.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "an id names a sent message that is still in the history or it names nothing"
)]
pub enum RowDelivery {
    /// No own row holds this id: it never existed, its conversation was deleted or pruned, or it
    /// is the id of a received row. It never answers for another message that took the index of
    /// a deleted row.
    Unknown,
    /// One entry for each device a copy of the message was committed for, by ascending device
    /// number, and the number of devices the send reaches. A device that could not be sealed has
    /// no entry, so the message is delivered only when every entry is and there are as many
    /// entries as `devices`.
    Copies {
        /// The number of devices the send reaches, 1 to 127.
        devices: u8,
        /// The entries, by ascending device number.
        copies: Vec<DeviceDelivery>,
    },
}

impl RowDelivery {
    pub(crate) fn of(stored: StoredDelivery) -> Result<Self, SdkError> {
        Ok(match stored {
            StoredDelivery::Unknown => Self::Unknown,
            StoredDelivery::Copies { devices, copies } => Self::Copies {
                devices,
                copies: copies
                    .into_iter()
                    .map(|copy| {
                        Ok(DeviceDelivery {
                            device: DeviceId::from_crypto(
                                pigeon_crypto::device::DeviceId::new(copy.device).map_err(
                                    |_| {
                                        SdkError::from(StoreError::from(
                                            HistoryError::HistoryMalformed,
                                        ))
                                    },
                                )?,
                            ),
                            copy: match copy.copy {
                                StoredCopy::State(state) => {
                                    CopyOfRow::State(DeliveryState::from_core(state))
                                }
                                StoredCopy::Gone => CopyOfRow::Gone,
                            },
                        })
                    })
                    .collect::<Result<_, SdkError>>()?,
            },
        })
    }
}

/// What an account still holds that has to go out: the three kinds of unfinished row of the
/// outbox. A contact with none is not listed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToSendKinds {
    queued: bool,
    kept: bool,
    awaiting_ack: bool,
}

impl ToSendKinds {
    /// Copies that no node took yet.
    #[must_use]
    pub const fn queued(&self) -> bool {
        self.queued
    }

    /// Texts kept until the keys of the contact arrive.
    #[must_use]
    pub const fn kept(&self) -> bool {
        self.kept
    }

    /// Copies a node took that no device acknowledged yet: a new seal may send them again once
    /// its time has come, which the resend decides.
    #[must_use]
    pub const fn awaiting_ack(&self) -> bool {
        self.awaiting_ack
    }

    pub(crate) const fn of(stored: StoredKinds) -> Self {
        Self {
            queued: stored.queued,
            kept: stored.kept,
            awaiting_ack: stored.awaiting,
        }
    }
}

impl<C: NodeConnector + DirectoryConnector> Messenger<'_, C> {
    /// Where the copies of each message of `ids` are, in the order asked: the delivery of a
    /// history page in one call, each id as [`RowDelivery`] says. An own row of an earlier run is
    /// read by its id alone, also with several devices. One batched read of the profile serves
    /// the whole call.
    ///
    /// At most 100 ids, the most a history page holds.
    ///
    /// # Errors
    /// [`SdkError::Store`] when the profile cannot read its records, and for more than 100 ids
    /// (nothing is read then). The error of one id is its own.
    pub fn delivery_of_rows(
        &self,
        ids: &[HistoryRowId],
    ) -> Result<Vec<Result<RowDelivery, SdkError>>, SdkError> {
        let core_ids: Vec<_> = ids.iter().copied().map(HistoryRowId::to_core).collect();
        Ok(self
            .profile
            .row_deliveries(&core_ids)?
            .into_iter()
            .map(|answer| answer.and_then(RowDelivery::of))
            .collect())
    }

    /// The contacts that still have something to send, by ascending account bytes, each with the
    /// kinds it holds: read from the names of the outbox and one contact row of each account that
    /// holds a name, so no outbox value is read and no node is asked. A contact with nothing queued, kept or awaiting an acknowledgement is not
    /// listed.
    ///
    /// # Errors
    /// [`SdkError::Store`] when the names of the profile cannot be read.
    pub(crate) fn contacts_to_send(&self) -> Result<Vec<(AccountId, ToSendKinds)>, SdkError> {
        Ok(self
            .profile
            .accounts_to_send()?
            .into_iter()
            .map(|(account, kinds)| (AccountId::from_crypto(account), ToSendKinds::of(kinds)))
            .collect())
    }
}
