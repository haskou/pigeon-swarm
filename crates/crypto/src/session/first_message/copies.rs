// SPDX-License-Identifier: AGPL-3.0-only
//! The copies a first message is opened on (ADR 0011 section 2.6, decrypt-then-bind list, step 3): a
//! fresh [`Session`] built from the borrowed prekeys that receives a copy of
//! what the caller holds, so the held sessions are only read, and a fresh
//! [`CheckedKyberPreKeys`] that asks the receiver's seen-base-key port
//! (`session::seen_base_key`). Also the addresses and the held record the
//! first open uses, the claimed-device check of `bind` and the record `bind`
//! opens the message on.

use std::sync::Arc;

use zeroize::Zeroizing;

use super::{HeldSessions, ProvisionalSender, ReceiverDevice, UnboundFirstMessage};
use crate::address::{protocol_address, temporary_protocol_address};
use crate::clock::Clock;
use crate::error::{CryptoError, internal, keys_error};
use crate::framing;
use crate::identity::IdentityPublicKey;
use crate::session::Session;
use crate::session::binding::{BindingError, PartyId};
use crate::session::peer::SessionPeer;
use crate::session::provenance::Provenance;
use crate::session::seen_base_key::{SeenBaseKey, checked_kyber_pre_keys};
use pigeon_keys::decrypt::decrypt_first_message;
use pigeon_keys::session_record::SignalSessionRecord;
use pigeon_keys::session_store::SignalAddress;

/// What one open on copies yields.
pub(super) struct OpenedCopy {
    pub(super) session: Session,
    pub(super) plaintext: Zeroizing<Vec<u8>>,
    /// The base key libsignal marked on the copy of the Kyber store: `Some`
    /// exactly when this open started a new state.
    pub(super) fresh_state: Option<SeenBaseKey>,
}

/// Opens the framed first message `ciphertext` at `address` on copies (a
/// message that does not start a session is [`CryptoError::MalformedMessage`]):
/// a session built from the borrowed
/// prekeys with a copy of `held`'s state, decrypted once with a Kyber store
/// that asks the receiver's seen-base-key port. The session trusts only
/// `expected` at `address` (`keys::store`): libsignal refuses a message whose
/// identity key is another.
///
/// `held` comes from a caller's [`super::HeldSessions`], which this module does
/// not trust to answer for the right device: a session that is not the one at
/// `address` is refused with [`CryptoError::Internal`], so a lookup that returns
/// another device's session cannot seed the copy.
///
/// A refused base key is [`CryptoError::DuplicateMessage`], and a port that
/// cannot answer fails the open with its own error.
pub(super) fn open_on_copies(
    receiver: ReceiverDevice<'_>,
    address: SignalAddress,
    expected: IdentityPublicKey,
    held: Option<&Session>,
    ciphertext: &[u8],
    clock: &Arc<dyn Clock>,
) -> Result<OpenedCopy, CryptoError> {
    // A ciphertext already under `MAX_CIPHERTEXT_BYTES`, parsed once more, and
    // refused before any work unless it starts a session, so no caller can open
    // a ratchet message on the copy with the checked Kyber store.
    let message = framing::unframe(ciphertext)?;
    if !message.starts_session() {
        return Err(CryptoError::MalformedMessage);
    }
    let mut session = Session::accept_at(
        receiver.identity,
        receiver.prekeys,
        receiver.local_address()?,
        address,
        expected,
        Arc::clone(clock),
    )?;
    if let Some(held) = held {
        if held.remote != session.remote {
            return Err(CryptoError::Internal);
        }
        session.copy_state_from(held)?;
    }
    let mut kyber = checked_kyber_pre_keys(receiver.prekeys, receiver.seen_base_keys)?;
    let plaintext =
        decrypt_first_message(&message, &mut session.stores(), &mut kyber).map_err(|error| {
            kyber
                .check_mut()
                .take_refusal()
                .unwrap_or_else(|| keys_error(error))
        })?;
    Ok(OpenedCopy {
        session,
        plaintext,
        fresh_state: kyber.check().marked(),
    })
}

impl<'a> UnboundFirstMessage<'a> {
    /// The opened copy to release for `remote`: the first open when it ran on
    /// the right record, else the message opened again on `remote`'s, with the
    /// same seen-base-key check (case table at [`UnboundFirstMessage::bind`]).
    pub(super) fn opened_for(
        self,
        remote: &SessionPeer,
        address: SignalAddress,
    ) -> Result<OpenedCopy, BindingError> {
        let RecordChoice::ReopenOn(held_for_remote) = self.record_choice(remote)? else {
            return Ok(OpenedCopy {
                session: self.opened,
                plaintext: self.plaintext,
                fresh_state: self.fresh_state,
            });
        };
        let reopened = open_on_copies(
            self.receiver,
            address,
            *remote.identity_key(),
            held_for_remote,
            &self.ciphertext,
            &self.clock,
        )?;
        // The same bytes under the same keys: the binding that was checked was
        // read from this plaintext. Both buffers come from one ciphertext and
        // nothing an observer chooses is compared, so a plain `==` is enough;
        // they differ only through a bug, and then the result is refused.
        if reopened.plaintext.as_slice() != self.plaintext.as_slice() {
            return Err(CryptoError::Internal.into());
        }
        Ok(reopened)
    }

    /// `remote` is the account and device id the envelope claimed, and the
    /// message's authenticated identity key is `remote`'s verified key (V3).
    /// The account half confirms the claim: the claimed account, computed from
    /// the envelope's key and claim, equals the verified account.
    pub(super) fn check_claimed_device(&self, remote: &SessionPeer) -> Result<(), BindingError> {
        let device = remote.device();
        // The identity half repeats what the open and the account half already
        // give (the store held libsignal to the envelope's key, and an equal
        // account means an equal key): defence in depth, no test can fail it
        // on its own.
        if *device.account_id() != self.sender.account_id
            || device.device_id() != self.sender.device_id
            || self.sender_identity != *remote.identity_key()
        {
            return Err(BindingError::DeviceMismatch);
        }
        Ok(())
    }

    /// Whether the first open stands or the message is opened again, and on
    /// which record (case table at [`UnboundFirstMessage::bind`]). Reads the
    /// lookup only when the provisional holder is not `remote`.
    fn record_choice(&self, remote: &SessionPeer) -> Result<RecordChoice<'a>, CryptoError> {
        if self
            .sender
            .holder
            .as_ref()
            .is_some_and(|holder| holder.device().key() == remote.device().key())
        {
            return Ok(RecordChoice::FirstOpenStands);
        }
        let held_for_remote = self.held.held_session(remote)?;
        if held_for_remote.is_none() && !self.opened_on_held_record {
            return Ok(RecordChoice::FirstOpenStands);
        }
        Ok(RecordChoice::ReopenOn(held_for_remote))
    }
}

impl ReceiverDevice<'_> {
    /// The local address of the receiver's sessions.
    pub(super) fn local_address(&self) -> Result<SignalAddress, CryptoError> {
        match &self.party {
            PartyId::Account(account) => protocol_address(account, self.prekeys.device_id),
            PartyId::LinkingTemporary(temporary) => {
                temporary_protocol_address(temporary, self.prekeys.device_id)
            }
        }
    }
}

impl ProvisionalSender {
    /// The libsignal address the first open uses.
    pub(super) fn address(&self) -> Result<SignalAddress, CryptoError> {
        match &self.holder {
            Some(holder) => holder.address(),
            None => protocol_address(&self.account_id, self.device_id),
        }
    }

    /// The held session this provisional sender opens on: none when no device
    /// list names a holder yet.
    pub(super) fn held_session<'s>(
        &self,
        held: &'s dyn HeldSessions,
    ) -> Result<Option<&'s Session>, CryptoError> {
        match &self.holder {
            Some(holder) => held.held_session(holder),
            None => Ok(None),
        }
    }
}

/// Which record the message that `bind` releases was opened on.
enum RecordChoice<'s> {
    /// The first open ran on the right record.
    FirstOpenStands,
    /// Open again on a copy of this held session, or on an empty record for
    /// `None`.
    ReopenOn(Option<&'s Session>),
}

impl Session {
    /// Whether opening a message left the one-time prekey `id` out of this
    /// session's copy of the prekey store: libsignal removes a one-time prekey
    /// exactly when the open started a state with it, so this is what the open
    /// really spent. A state the held record already had uses none.
    pub(super) fn has_spent_one_time_prekey(&self, id: u32) -> Result<bool, CryptoError> {
        Ok(!self.pre_keys.holds(id).map_err(keys_error)?)
    }

    /// Copies what `held` knows about the remote device into this fresh session:
    /// the record (through its own export, so nothing is shared), the expected
    /// identity (refused when this session expects another key there), the facts of a session started here, its provenance and the
    /// stored record it descends from, which is the snapshot the commit compares
    /// against.
    fn copy_state_from(&mut self, held: &Self) -> Result<(), CryptoError> {
        if let Some(record) = held
            .sessions
            .load_record(&held.remote)
            .map_err(keys_error)?
        {
            let copy =
                SignalSessionRecord::from_serialized(&record.serialize().map_err(keys_error)?)
                    .map_err(internal)?;
            self.sessions
                .store_record(&self.remote, &copy)
                .map_err(keys_error)?;
        }
        self.identity
            .copy_identity_from(&held.identity, &held.remote, &self.remote)
            .map_err(keys_error)?;
        self.initiation.clone_from(&held.initiation);
        self.provenance = Provenance::of_state_bound_into(&held.provenance);
        self.stored_snapshot = held.stored_snapshot.duplicate();
        Ok(())
    }

    /// Moves the session to the address of the bound device: the record and the
    /// expected identity are stored under `address`, which becomes the remote.
    /// The identity moves only to an address of the same account
    /// (`keys::store`).
    pub(super) fn rebind_to(&mut self, address: SignalAddress) -> Result<(), CryptoError> {
        if address == self.remote {
            return Ok(());
        }
        let record = self
            .sessions
            .load_record(&self.remote)
            .map_err(keys_error)?
            .ok_or(CryptoError::Internal)?;
        self.sessions
            .store_record(&address, &record)
            .map_err(keys_error)?;
        self.identity
            .move_identity(&self.remote, &address)
            .map_err(keys_error)?;
        self.remote = address;
        Ok(())
    }
}
