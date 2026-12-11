// SPDX-License-Identifier: AGPL-3.0-only
//! The one-call wrappers of libsignal's session cipher that the session module
//! runs: the initiator step from a bundle and the encrypt. Which session, which
//! bundle and which checks come first is the session module's choice. Both
//! take the gated session store only, so no record skips the session module's
//! gate on the way in.

use std::time::SystemTime;

use libsignal_protocol::{message_encrypt, process_prekey_bundle};

use super::message::SignalCiphertext;
use super::session_store::{GuardedSessionStore, RecordGate, SignalAddress};
use super::signal_error::map_protocol_error;
use super::store::LocalIdentityStore;
use crate::error::CryptoError;
use crate::prekeys::PublicBundle;
use crate::random::AbortingRng;
use crate::ready::run_ready;

/// libsignal's initiator step (PQXDH) for `remote` from `bundle`: a new state,
/// current from now on, with the old current state archived in the record.
///
/// # Errors
///
/// The mapped libsignal error; the identity store refuses a bundle whose
/// identity key is not the one it expects at `remote`.
pub(crate) fn start_from_bundle<G: RecordGate>(
    remote: &SignalAddress,
    local: &SignalAddress,
    sessions: &mut GuardedSessionStore<G>,
    identity: &mut LocalIdentityStore,
    bundle: &PublicBundle,
    now: SystemTime,
) -> Result<(), CryptoError> {
    run_ready(process_prekey_bundle(
        remote,
        local,
        sessions,
        identity,
        &bundle.bundle.0,
        now,
        &mut AbortingRng,
    ))?
    .map_err(|error| map_protocol_error(&error))
}

/// libsignal's encrypt of `plaintext` for `remote` on the current state that
/// `sessions` holds.
///
/// # Errors
///
/// The mapped libsignal error.
pub(crate) fn encrypt<G: RecordGate>(
    plaintext: &[u8],
    remote: &SignalAddress,
    local: &SignalAddress,
    sessions: &mut GuardedSessionStore<G>,
    identity: &mut LocalIdentityStore,
    now: SystemTime,
) -> Result<SignalCiphertext, CryptoError> {
    run_ready(message_encrypt(
        plaintext,
        remote,
        local,
        sessions,
        identity,
        now,
        &mut AbortingRng,
    ))?
    .map(SignalCiphertext)
    .map_err(|error| map_protocol_error(&error))
}
