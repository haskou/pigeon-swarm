// SPDX-License-Identifier: AGPL-3.0-only
//! The one-call wrappers of libsignal's session cipher that `pigeon-crypto`'s
//! session module runs: the initiator step from a bundle and the encrypt.
//! Which session, which bundle and which checks come first is the session
//! module's choice. Both take the [`SessionStores`] of a session, whose
//! session store is floor-gated, so no record skips the floor on the way in.

use std::time::SystemTime;

use libsignal_protocol::{message_encrypt, process_prekey_bundle};

use crate::bundle::SignalPreKeyBundle;
use crate::error::KeysError;
use crate::message::SignalCiphertext;
use crate::ready::run_ready;
use crate::session_store::SessionStores;
use crate::signal_error::map_protocol_error;

/// libsignal's initiator step (PQXDH) for the remote device of `stores` from
/// `bundle`: a new state, current from now on, with the old current state
/// archived in the record.
///
/// # Errors
///
/// The mapped libsignal error; the identity store refuses a bundle whose
/// identity key is not the one it expects at the remote address.
pub fn start_from_bundle(
    stores: &mut SessionStores<'_>,
    bundle: &SignalPreKeyBundle,
    now: SystemTime,
) -> Result<(), KeysError> {
    run_ready(process_prekey_bundle(
        stores.remote.as_libsignal(),
        stores.local.as_libsignal(),
        stores.sessions.as_libsignal(),
        stores.identity.as_libsignal(),
        &bundle.0,
        now,
        &mut stores.rng,
    ))?
    .map_err(|error| map_protocol_error(&error))
}

/// libsignal's encrypt of `plaintext` for the remote device of `stores` on
/// the current state its session store holds.
///
/// # Errors
///
/// The mapped libsignal error.
pub fn encrypt(
    plaintext: &[u8],
    stores: &mut SessionStores<'_>,
    now: SystemTime,
) -> Result<SignalCiphertext, KeysError> {
    run_ready(message_encrypt(
        plaintext,
        stores.remote.as_libsignal(),
        stores.local.as_libsignal(),
        stores.sessions.as_libsignal(),
        stores.identity.as_libsignal(),
        now,
        &mut stores.rng,
    ))?
    .map(SignalCiphertext)
    .map_err(|error| map_protocol_error(&error))
}
