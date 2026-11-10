// SPDX-License-Identifier: AGPL-3.0-only
//! The one call that decrypts, shared by `Session::decrypt` and the copies a
//! first message is opened on.

use libsignal_protocol::{CiphertextMessage, SignalProtocolError, message_decrypt};
use rand09::{CryptoRng, Rng};
use zeroize::Zeroizing;

use super::Session;

/// Runs libsignal's decrypt and wraps the plaintext in `Zeroizing` in the same
/// expression (ADR 0001 section 2.7 rule 5).
///
/// `rustfmt` is skipped on purpose: it would move `message_decrypt(` to its own
/// line, and `tests/it/source_rules.rs` checks that `Zeroizing::new(` is on the
/// same line as every call.
#[rustfmt::skip]
pub(super) async fn decrypt_wrapped(
    message: &CiphertextMessage,
    session: &mut Session,
    rng: &mut (impl Rng + CryptoRng),
) -> Result<Zeroizing<Vec<u8>>, SignalProtocolError> {
    Ok(Zeroizing::new(message_decrypt(
        message,
        &session.remote,
        &session.local,
        &mut session.sessions,
        &mut session.identity,
        &mut session.pre_keys,
        &session.signed_pre_keys,
        &mut session.kyber_pre_keys,
        rng,
    ).await?))
}
