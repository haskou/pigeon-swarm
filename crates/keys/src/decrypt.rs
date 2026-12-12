// SPDX-License-Identifier: AGPL-3.0-only
//! The one decrypt of the crate: libsignal's `message_decrypt` on the stores
//! of one session, with the plaintext wrapped in `Zeroizing` in the same
//! expression (ADR 0001 section 2.7 rule 5).
//!
//! `message_decrypt` sends a prekey message and a ratchet message to
//! libsignal's two inner decrypts itself, so those two have no call here. The
//! records are read and written through the [`GuardedSessionStore`] of
//! [`SessionStores`], which refuses a state below the PQXDH and SPQR floor on
//! every route that reaches this module (`session_record`).
//!
//! [`GuardedSessionStore`]: crate::session_store::GuardedSessionStore

use libsignal_protocol::{KyberPreKeyStore, message_decrypt};
use zeroize::Zeroizing;

use crate::error::KeysError;
use crate::kyber_store::{HeldKyberPreKeys, MarkCheck};
use crate::message::SignalCiphertext;
use crate::ready::run_ready;
use crate::session_store::SessionStores;
use crate::signal_error::map_protocol_error;

/// Decrypts `message` on the session that `stores` holds, marking a used Kyber
/// prekey in the session's own Kyber store.
///
/// # Errors
///
/// The mapped libsignal error.
pub fn decrypt(
    message: &SignalCiphertext,
    stores: &mut SessionStores<'_>,
) -> Result<Zeroizing<Vec<u8>>, KeysError> {
    decrypt_on(message, stores, None)
}

/// Decrypts the first message `message` on the copies of a first-message open
/// that `stores` holds, with `kyber`, whose check sees the base key libsignal
/// marks used, in place of the session's own Kyber store.
///
/// # Errors
///
/// The mapped libsignal error; a refusal of the check is one.
pub fn decrypt_first_message<C: MarkCheck>(
    message: &SignalCiphertext,
    stores: &mut SessionStores<'_>,
    kyber: &mut HeldKyberPreKeys<C>,
) -> Result<Zeroizing<Vec<u8>>, KeysError> {
    decrypt_on(message, stores, Some(kyber.as_libsignal()))
}

/// The one `message_decrypt` call: on the session's own Kyber store unless
/// `checked` names another.
fn decrypt_on(
    message: &SignalCiphertext,
    stores: &mut SessionStores<'_>,
    checked: Option<&mut dyn KyberPreKeyStore>,
) -> Result<Zeroizing<Vec<u8>>, KeysError> {
    let kyber: &mut dyn KyberPreKeyStore = match checked {
        Some(kyber) => kyber,
        None => stores.kyber_pre_keys.as_libsignal(),
    };
    run_ready(message_decrypt(
        &message.0,
        stores.remote.as_libsignal(),
        stores.local.as_libsignal(),
        stores.sessions.as_libsignal(),
        stores.identity.as_libsignal(),
        stores.pre_keys.as_libsignal(),
        stores.signed_pre_keys.as_libsignal(),
        kyber,
        &mut stores.rng,
    ))?
    .map(Zeroizing::new)
    .map_err(|error| map_protocol_error(&error))
}
