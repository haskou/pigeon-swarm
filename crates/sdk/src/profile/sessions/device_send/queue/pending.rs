// SPDX-License-Identifier: AGPL-3.0-only
//! The text kept as a pending row (ADR 0021 section 2.6.2, "Pending"): the keep of a send that
//! sealed nothing or of a text that no send took, the reads the drain makes of those rows, and the
//! wipe of a removed device.
//!
//! A keep is one transaction on the contact it was decided on ([`Profile::keep_pending`]): the
//! removal of this device, the acceptance of the account and the send gate are read in it, the
//! history row of the text is written by it (or the row an earlier copy of the send wrote is
//! checked), and one pending row per device is stored under the caps of the outbox, or none. The
//! text stays in the history row alone: a pending row holds the index of that row and no text. A
//! pending row becomes a queued copy in the transaction of its device's session commit
//! ([`CopyLine::Kept`](super::copy::CopyLine::Kept)).

use pigeon_core::history::settings::HistorySettings;
use pigeon_core::outbox::MessageId;
use pigeon_crypto::{
    account::AccountId, device::DeviceId, identity_records::device_list::RemoteDevice,
    session::record::SessionRecordAddress,
};
use pigeon_store::{
    correspondents,
    database::Transaction,
    error::{ContactError, OutboxError, StoreError},
    history,
    outbox::{self, PendingCopy},
};

use super::{EnqueueError, SentRow, refusal_of};
use crate::{
    error::{NotKept, SdkError, StoreCause},
    profile::{
        Profile, UseOfNetwork,
        directory::{stored_contacts::ReadContact, trust::send_gate_in},
        transaction::SWAP_ROUNDS,
    },
};

/// The devices a keep is for.
pub(crate) enum Recipients<'a> {
    /// Every active device of the stored contact: the send failed before any device was routed.
    Every,
    /// One device whose route failed before its seal.
    One(&'a RemoteDevice),
}

/// What a keep stores: the text of the send, its history row and the use of the network it goes in.
pub(crate) struct Keep<'a> {
    /// The text, which the history row holds.
    pub(crate) text: &'a [u8],
    /// The history row of the send, shared by every copy of it.
    pub(crate) row: &'a SentRow,
    /// The use of the network the send goes in.
    pub(crate) used: &'a UseOfNetwork,
}

/// The pending text a keep stored for one device.
pub(crate) struct KeptCopy {
    /// The device the text is kept for.
    pub(crate) device: DeviceId,
    /// The identity of the copy it becomes.
    pub(crate) id: MessageId,
}

/// Why a contact may not have a text kept for it now. Nothing was written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeepRefusal {
    /// The profile holds no contact for the account.
    NoContact,
    /// The held list has no active device to keep the text for.
    NoActiveDevice,
    /// The account is no accepted correspondent.
    NotAccepted,
    /// The identity of the contact is marked changed and the user never verified it: a text kept
    /// now is sealed later with no report, so it must not carry a warning the user never saw.
    IdentityChanged,
    /// The contact is verified and its identity is marked changed.
    VerifiedIdentityChanged,
}

impl From<KeepRefusal> for SdkError {
    fn from(refusal: KeepRefusal) -> Self {
        match refusal {
            KeepRefusal::NoContact => Self::ProfileNotAContact,
            KeepRefusal::NoActiveDevice => Self::NoActiveDevice,
            KeepRefusal::NotAccepted => NotKept::NotAccepted.into(),
            KeepRefusal::IdentityChanged => NotKept::IdentityChanged.into(),
            KeepRefusal::VerifiedIdentityChanged => Self::VerifiedIdentityChanged,
        }
    }
}

/// What a keep came to when nothing failed.
type KeepAnswer = Result<Vec<KeptCopy>, KeepRefusal>;

impl Profile {
    /// Keeps the text of `keep` as one pending row for each device of `recipients` of the stored
    /// contact `peer`, in one transaction. This is the one place that says what may be kept: the
    /// inner error is why the contact may have no text kept for it, and nothing was written then.
    ///
    /// # Errors
    /// [`SdkError::OwnDeviceRemoved`] when this device was removed from its account, also while
    /// the send was under way (nothing is written);
    /// [`SdkError::NetworkNotInUse`] when the use of the network ended meanwhile (nothing is
    /// written);
    /// [`SdkError::OutboxFull`] for a keep that passes a cap (nothing is written);
    /// [`SdkError::HistoryWrite`] for a row that cannot be written; [`SdkError::UnsentRefused`]
    /// when the unsent text of the send is gone; [`SdkError::Store`] for the rest, and the contact
    /// that kept changing for [`SWAP_ROUNDS`] rounds.
    pub(crate) fn keep_pending(
        &self,
        peer: &AccountId,
        recipients: &Recipients<'_>,
        keep: &Keep<'_>,
    ) -> Result<KeepAnswer, SdkError> {
        for _ in 0..SWAP_ROUNDS {
            let Some(basis) = self.read_contact(peer)? else {
                return Ok(Err(KeepRefusal::NoContact));
            };
            let devices = match recipients {
                Recipients::Every => basis.contact.active_holders(),
                Recipients::One(device) => {
                    basis.contact.ensure_holder(device).into_iter().collect()
                }
            };
            if devices.is_empty() {
                return Ok(Err(KeepRefusal::NoActiveDevice));
            }
            if matches!(recipients, Recipients::Every) {
                // The pointer of the row lists every device of the keep in one transaction, so it
                // is charged at their number.
                keep.row.reaches(devices.len());
            }
            match self.keep_on(&basis, &devices, keep) {
                Err(SdkError::Store(StoreCause(StoreError::Contact(
                    ContactError::ContactChanged,
                )))) => {}
                done => return done,
            }
        }
        Err(StoreError::Contact(ContactError::ContactChanged).into())
    }

    /// One round of [`Profile::keep_pending`] on the contact `basis` was read from.
    fn keep_on(
        &self,
        basis: &ReadContact,
        devices: &[RemoteDevice],
        keep: &Keep<'_>,
    ) -> Result<KeepAnswer, SdkError> {
        let settings = self.outbox_settings();
        let history = self.history_settings();
        let peer = basis.contact.account_id_crypto();
        let own_key = self.signer().public_key()?;
        let copies = devices
            .iter()
            .map(|device| {
                Ok((
                    SessionRecordAddress::of(device)?,
                    MessageId::fresh(),
                    device.device_id(),
                ))
            })
            .collect::<Result<Vec<_>, SdkError>>()?;
        let mut removed = false;
        let mut refusal = None;
        let mut written = None;
        let mut history_failed = None;
        let committed = self.commit_on_unchanged_contact(basis, |transaction| {
            // The removal may have been stored since the send began, and its drop is over: a text
            // kept now would wait for ever.
            removed = self.own_device_is_removed_in(transaction, &own_key)?;
            if removed {
                return Ok(());
            }
            // The end of the use of the network ended the kept texts there already.
            self.in_use_in(transaction, keep.used)?;
            refusal = keep_refusal_in(transaction, peer)?;
            if refusal.is_some() {
                return Ok(());
            }
            let listed: Vec<(u8, MessageId)> = copies
                .iter()
                .map(|(_, id, device)| (device.get(), *id))
                .collect();
            let account = devices[0].account_id();
            let (index, wrote) =
                Self::row_of_keep(transaction, &history, account, keep.row, keep.text, &listed)
                    .map_err(|error| {
                        history_failed = error.history();
                        error.into_store()
                    })?;
            if wrote {
                written = Some(index);
            }
            let network = keep.used.as_proto().as_bytes().to_vec();
            let pending = copies
                .iter()
                .map(|(address, id, _)| {
                    PendingCopy::new(*id, keep.row.enqueued_at(), index, network.clone())
                        .map(|copy| (address.clone(), copy))
                })
                .collect::<Result<Vec<_>, StoreError>>()?;
            outbox::keep_pending_in(transaction, &settings, &pending)
        });
        // The write of the row is final only now: a row of a transaction that rolled back is not.
        if let Some(error) = history_failed {
            return Err(SdkError::HistoryWrite(error));
        }
        committed.map_err(refusal_of)?;
        if let Some(index) = written {
            keep.row.written(index);
        }
        if removed {
            return Err(SdkError::OwnDeviceRemoved);
        }
        if let Some(refusal) = refusal {
            return Ok(Err(refusal));
        }
        Ok(Ok(copies
            .into_iter()
            .map(|(_, id, device)| KeptCopy { device, id })
            .collect()))
    }

    /// The history row of the text of a send: the row an earlier copy of the send wrote, given an
    /// entry in its pointer for each of `copies` (a device and the id of its copy), or a new one
    /// written here with all of them. Returns its index and whether this call wrote it.
    ///
    /// The cached index names the row of the send only while the pointer of the send's row
    /// still lists it at that index: a conversation delete that replaced the row removed the
    /// pointer with it, so the entry is refused (`HistoryDamaged`) and the copy is not queued,
    /// even when a new message took the index.
    ///
    /// The write of a new row ends the unsent text of the send first, so the text is in one place
    /// at a time and its room is free for the copies counted after it. A text that is not there
    /// any more was deleted or replaced while the send ran: the send is refused, and nothing of it
    /// leaves.
    pub(super) fn row_of_keep(
        transaction: &Transaction<'_>,
        settings: &HistorySettings,
        account: &AccountId,
        row: &SentRow,
        text: &[u8],
        copies: &[(u8, MessageId)],
    ) -> Result<(u64, bool), EnqueueError> {
        if let Some(index) = row.index() {
            for (device, copy) in copies {
                history::add_sent_copy_in(transaction, account, index, row.id(), *device, *copy)
                    .map_err(EnqueueError::HistoryRow)?;
            }
            return Ok((index, false));
        }
        let send = history::SentRow {
            id: *row.id(),
            devices: row.devices(),
            copies: copies.to_vec(),
        };
        if let Some(id) = row.unsent() {
            outbox::end_unsent_in(transaction, account, id).map_err(|error| match error {
                StoreError::Outbox(OutboxError::UnsentNotThere) => EnqueueError::UnsentNotThere,
                other => EnqueueError::Store(other),
            })?;
        }
        let index =
            Self::write_sent_row(transaction, settings, account, row.time_ms(), text, &send)
                .map_err(EnqueueError::HistoryRow)?;
        Ok((index, true))
    }

    /// The pending texts of exactly `address`, lowest sequence first. A row that is not canonical
    /// is deleted by the read.
    pub(crate) fn pending_copies(
        &self,
        address: &SessionRecordAddress,
    ) -> Result<Vec<PendingCopy>, SdkError> {
        self.sweep_contact_of(address)?;
        Ok(outbox::pending_of_address(&self.database, address)?.copies)
    }

    /// Ends every pending text, queued copy and copy awaiting its acknowledgement of the profile
    /// as what this device knows of it, in one transaction: this device was removed from its
    /// account, so none of them can ever be sent. The history rows stay. Returns how many rows it
    /// removed.
    pub(crate) fn drop_every_copy_of_removed_device(&self) -> Result<usize, SdkError> {
        let settings = self.outbox_settings();
        let now = self.stamp_seconds();
        Ok(self
            .database
            .transaction(|transaction| outbox::drop_every_copy_in(transaction, &settings, now))?)
    }
}

/// Why no text is kept for the stored contact `peer`, read inside `transaction`, the one that would
/// keep it: the user never accepted the account, or its identity is marked changed, verified or not.
fn keep_refusal_in(
    transaction: &Transaction<'_>,
    peer: &AccountId,
) -> Result<Option<KeepRefusal>, StoreError> {
    if !correspondents::contains_in(transaction, peer)? {
        return Ok(Some(KeepRefusal::NotAccepted));
    }
    Ok(match send_gate_in(transaction, peer)? {
        Ok(gate) if gate.warns() => Some(KeepRefusal::IdentityChanged),
        Ok(_) => None,
        // The only refusal of the gate.
        Err(_) => Some(KeepRefusal::VerifiedIdentityChanged),
    })
}
