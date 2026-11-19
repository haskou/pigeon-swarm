// SPDX-License-Identifier: AGPL-3.0-only
//! The one call that decrypts, shared by `Session::decrypt` and the copies a
//! first message is opened on.

use libsignal_protocol::{
    CiphertextMessage, KyberPreKeyStore, SignalProtocolError, message_decrypt,
};
use zeroize::Zeroizing;

use super::Session;
use super::seen_base_key::CheckedKyberPreKeys;
use crate::random::AbortingRng;

/// The Kyber prekey store one decrypt marks a used prekey in.
pub(super) enum KyberPreKeys<'a, 'k> {
    /// The store of the session itself.
    Own,
    /// The device's one Kyber prekey with the seen-base-key check of the copy a
    /// first message is opened on (`first_message::copies`).
    Checked(&'a mut CheckedKyberPreKeys<'k>),
}

/// The one product call of a libsignal decrypt: runs `message_decrypt` on
/// `session` and wraps the plaintext in `Zeroizing` in the same expression
/// (ADR 0001 section 2.7 rule 5).
///
/// `message_decrypt` sends a `PreKeySignalMessage` and a `SignalMessage` to
/// `message_decrypt_prekey` and `message_decrypt_signal` itself, so those two
/// have no call here. The records are read and written through
/// `session.sessions`, whose floor gate (`session::floor`) refuses a state
/// below the PQXDH and SPQR floor on every route that reaches this function.
///
/// The `expect` below is a pinned row of
/// `tools/guards/keylint/suppression-sites.txt` (PS-757): an edit of that
/// statement fails `just guards` until the row is reviewed again.
///
/// # Errors
///
/// The `SignalProtocolError` of libsignal; the caller maps it.
pub(super) async fn decrypt_wrapped(
    message: &CiphertextMessage,
    session: &mut Session,
    kyber: KyberPreKeys<'_, '_>,
) -> Result<Zeroizing<Vec<u8>>, SignalProtocolError> {
    let kyber_pre_keys: &mut dyn KyberPreKeyStore = match kyber {
        KyberPreKeys::Own => &mut session.kyber_pre_keys,
        KyberPreKeys::Checked(checked) => checked,
    };
    #[expect(
        clippy::disallowed_methods,
        reason = "the one wrapped decrypt of the crate (ADR 0001 section 2.7 rule 5, PS-757)"
    )]
    let plaintext = Zeroizing::new(
        message_decrypt(
            message,
            &session.remote,
            &session.local,
            &mut session.sessions,
            &mut session.identity,
            &mut session.pre_keys,
            &session.signed_pre_keys,
            kyber_pre_keys,
            &mut AbortingRng,
        )
        .await?,
    );
    Ok(plaintext)
}
