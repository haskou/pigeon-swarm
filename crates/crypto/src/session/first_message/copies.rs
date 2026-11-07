// SPDX-License-Identifier: AGPL-3.0-only
//! The copies a first message is opened on (ADR 0011 section 2.6, decrypt-then-bind list, step 3): a
//! fresh [`Session`] built from the borrowed prekeys that receives a copy of
//! what the caller holds, so the held sessions are only read.

use std::sync::Arc;

use libsignal_protocol::{
    CiphertextMessage, PreKeySignalMessage, PreKeyStore, ProtocolAddress, SessionRecord,
    SessionStore, SignalProtocolError,
};
use zeroize::Zeroizing;

use super::ReceiverDevice;
use crate::clock::Clock;
use crate::error::{CryptoError, internal, map_protocol_error};
use crate::random::AbortingRng;
use crate::ready::run_ready;
use crate::session::provenance::Provenance;
use crate::session::{Session, decrypt_wrapped};

/// Opens `message` at `address` on copies: a session built from the borrowed
/// prekeys with a copy of `held`'s state, decrypted once.
///
/// `held` comes from a caller's [`super::HeldSessions`], which this module does
/// not trust to answer for the right device: a session that is not the one at
/// `address` is refused with [`CryptoError::Internal`], so a lookup that returns
/// another device's session cannot seed the copy.
pub(super) fn open_on_copies(
    receiver: ReceiverDevice<'_>,
    address: ProtocolAddress,
    held: Option<&Session>,
    message: &PreKeySignalMessage,
    clock: &Arc<dyn Clock>,
) -> Result<(Session, Zeroizing<Vec<u8>>), CryptoError> {
    let mut session = Session::accept_at(
        receiver.identity,
        receiver.prekeys,
        address,
        Arc::clone(clock),
    )?;
    if let Some(held) = held {
        if held.remote != session.remote {
            return Err(CryptoError::Internal);
        }
        session.copy_state_from(held)?;
    }
    let mut rng = AbortingRng;
    let ciphertext = CiphertextMessage::PreKeySignalMessage(message.clone());
    let plaintext = run_ready(decrypt_wrapped(&ciphertext, &mut session, &mut rng))?
        .map_err(|error| map_protocol_error(&error))?;
    Ok((session, plaintext))
}

impl Session {
    /// Whether opening a message left the one-time prekey `id` out of this
    /// session's copy of the prekey store: libsignal removes a one-time prekey
    /// exactly when the open started a state with it, so this is what the open
    /// really spent (PS-455). A state the held record already had uses none.
    pub(super) fn has_spent_one_time_prekey(&self, id: u32) -> Result<bool, CryptoError> {
        match run_ready(self.pre_keys.get_pre_key(id.into()))? {
            Ok(_) => Ok(false),
            Err(SignalProtocolError::InvalidPreKeyId) => Ok(true),
            Err(other) => Err(map_protocol_error(&other)),
        }
    }

    /// Copies what `held` knows about the remote device into this fresh session:
    /// the record (through its own export, so nothing is shared), the pinned
    /// identity, the facts of a session started here, its provenance and the
    /// stored record it descends from, which is the snapshot the commit compares
    /// against.
    fn copy_state_from(&mut self, held: &Self) -> Result<(), CryptoError> {
        if let Some(record) =
            run_ready(held.sessions.load_session(&held.remote))?.map_err(internal)?
        {
            let serialized = Zeroizing::new(record.serialize().map_err(internal)?);
            let copy = SessionRecord::deserialize(&serialized).map_err(internal)?;
            run_ready(self.sessions.store_session(&self.remote, &copy))?.map_err(internal)?;
        }
        self.identity
            .copy_identity_from(&held.identity, &held.remote, &self.remote)?;
        self.initiation.clone_from(&held.initiation);
        self.provenance = Provenance::of_state_bound_into(&held.provenance);
        self.stored_snapshot = held.stored_snapshot.duplicate();
        Ok(())
    }

    /// Moves the session to the address of the bound device: the record and the
    /// pinned identity are stored under `address`, which becomes the remote.
    pub(super) fn rebind_to(&mut self, address: ProtocolAddress) -> Result<(), CryptoError> {
        if address == self.remote {
            return Ok(());
        }
        let record = run_ready(self.sessions.load_session(&self.remote))?
            .map_err(internal)?
            .ok_or(CryptoError::Internal)?;
        run_ready(self.sessions.store_session(&address, &record))?.map_err(internal)?;
        self.identity.move_identity(&self.remote, &address)?;
        self.remote = address;
        Ok(())
    }
}
