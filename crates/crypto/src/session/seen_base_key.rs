// SPDX-License-Identifier: AGPL-3.0-only
//! The seen-base-key rule of a first message (ADR 0011 section 2.6, "Replay and
//! delivery order"): a first message that starts a new state is refused when
//! its base key was already accepted with the same signed and Kyber prekey.
//!
//! libsignal asks for this check itself: when a first message starts a new
//! state, `message_decrypt` calls `KyberPreKeyStore::mark_kyber_pre_key_used`
//! with the prekey pair and the base key, and its store contract says a
//! last-resort Kyber prekey must refuse a base key it has seen before. Every
//! Pigeon device has one Kyber prekey for the life of its prekey pair, so every
//! first message goes through that check. libsignal's own in-memory store
//! remembers only what one value of it saw; a fresh copy per open, and every
//! restart, forgets it, so a replay whose state left the 40 archived states of
//! the record (or whose record was lost) would open again.
//!
//! The check here is `SeenCheck`, run by `CheckedKyberPreKeys`, the Kyber
//! store every open of a first message hands to libsignal (also the second
//! open of `bind`; the store itself is the key adapter's, since libsignal's
//! trait names its `PublicKey`). It asks
//! the caller's [`SeenBaseKeys`] port, which reads what the caller committed,
//! and records the key libsignal marked on the copy. The caller stores that key
//! ([`super::first_message::BoundFirstMessage::fresh_state`]) in the same
//! transaction that stores the session. A message that continues a state the
//! record already holds starts nothing, so libsignal marks nothing and the port
//! is not asked (no false refusal of message 2 before the first reply).

use crate::error::{CryptoError, IdentityKeyError};
use crate::keys::kyber_store::{MarkCheck, OneKyberPreKey};
use crate::keys::{CurvePublicKey, PUBLIC_KEY_LEN};
use crate::prekeys::PrivatePrekeys;

/// Length of [`SeenBaseKey::base_key`]: the 33-byte serialized Curve25519 key,
/// `0x05` followed by the X25519 `u` (ADR 0001 section 2.9).
pub const BASE_KEY_BYTES: usize = PUBLIC_KEY_LEN;

/// The base key of a first message that started a new state, with the signed
/// and the Kyber prekey id it was accepted with: the value a [`SeenBaseKeys`]
/// port looks up and the caller stores.
///
/// Public data: the base key travels in clear in the message. It is built
/// only by this crate, from the key libsignal marked, never from the wire
/// bytes of a message, and only after the canonical check of ADR 0001 section
/// 2.9 (exact length, type byte `0x05`, canonical point, re-serialization
/// equal): one key has one encoding, so a re-encoded replay cannot look new.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeenBaseKey {
    signed_prekey_id: u32,
    kyber_prekey_id: u32,
    base_key: [u8; BASE_KEY_BYTES],
}

impl SeenBaseKey {
    /// The key libsignal marked, once it passed the canonical parser.
    const fn of_marked(
        signed_prekey_id: u32,
        kyber_prekey_id: u32,
        base_key: &CurvePublicKey,
    ) -> Self {
        Self {
            signed_prekey_id,
            kyber_prekey_id,
            base_key: base_key.serialize(),
        }
    }

    /// The id of the signed prekey the first message was accepted with.
    #[must_use]
    pub const fn signed_prekey_id(&self) -> u32 {
        self.signed_prekey_id
    }

    /// The id of the Kyber prekey the first message was accepted with.
    #[must_use]
    pub const fn kyber_prekey_id(&self) -> u32 {
        self.kyber_prekey_id
    }

    /// The base key, in its one canonical 33-byte encoding.
    #[must_use]
    pub const fn base_key(&self) -> &[u8; BASE_KEY_BYTES] {
        &self.base_key
    }
}

/// The base keys this device already accepted, as the caller committed them:
/// the read port of the seen-base-key rule. There is no default
/// implementation; the receiver brings the one over its own store.
pub trait SeenBaseKeys {
    /// Whether `base_key` was accepted before with the same prekey pair.
    ///
    /// Any failure to read (I/O, a busy or locked database, a stored value
    /// that is not the expected one) is `Err`, never `Ok(false)`: a "not seen"
    /// that is not known lets a replay open again (the rule of
    /// `HeldSessions::held_session`).
    ///
    /// # Errors
    ///
    /// [`CryptoError`] if the seen base keys cannot be read; the open that
    /// asked fails with that error.
    fn contains(&self, base_key: &SeenBaseKey) -> Result<bool, CryptoError>;
}

/// The Kyber prekey store of one open of a first message: the device's one
/// Kyber prekey record (the adapter's `keys::kyber_store`) with the
/// seen-base-key check of its `mark` call.
pub(super) type CheckedKyberPreKeys<'a> = OneKyberPreKey<SeenCheck<'a>>;

/// The store of one open: the Kyber prekey of `prekeys` (borrowed, copied into
/// a libsignal record), checked against `seen`.
pub(super) fn checked_kyber_pre_keys<'a>(
    prekeys: &PrivatePrekeys,
    seen: &'a dyn SeenBaseKeys,
) -> Result<CheckedKyberPreKeys<'a>, CryptoError> {
    let check = SeenCheck {
        seen,
        marked: None,
        refusal: None,
    };
    Ok(OneKyberPreKey::new(
        prekeys.kyber.id(),
        prekeys.kyber.to_record()?,
        check,
    ))
}

/// The seen-base-key check of one open. After libsignal returns,
/// [`SeenCheck::marked`] is the key this open accepted (a new state), and
/// [`SeenCheck::take_refusal`] the reason of a refused `mark`, which the
/// libsignal error does not carry.
pub(super) struct SeenCheck<'a> {
    seen: &'a dyn SeenBaseKeys,
    marked: Option<SeenBaseKey>,
    refusal: Option<CryptoError>,
}

impl SeenCheck<'_> {
    /// The base key libsignal marked as used: `Some` exactly when the open
    /// started a new state and the port had not seen the key.
    pub(super) const fn marked(&self) -> Option<SeenBaseKey> {
        self.marked
    }

    /// Why `mark` was refused, once: [`CryptoError::DuplicateMessage`] for a
    /// seen key, [`CryptoError::MalformedMessage`] for a base key that is not
    /// canonical, the port's error for a lookup that failed. `None` when
    /// nothing was refused.
    pub(super) const fn take_refusal(&mut self) -> Option<CryptoError> {
        self.refusal.take()
    }

    /// The marked key, refused when it is not canonical, when the port has
    /// seen it or when the port cannot answer.
    fn checked(
        &self,
        signed_prekey_id: u32,
        kyber_prekey_id: u32,
        base_key: Result<CurvePublicKey, IdentityKeyError>,
    ) -> Result<SeenBaseKey, CryptoError> {
        let base_key = base_key.map_err(|_| CryptoError::MalformedMessage)?;
        let key = SeenBaseKey::of_marked(signed_prekey_id, kyber_prekey_id, &base_key);
        if self.seen.contains(&key)? {
            return Err(CryptoError::DuplicateMessage);
        }
        Ok(key)
    }
}

/// libsignal calls this after it decrypted a first message on a new state and
/// before it stores that state; a refusal stores nothing.
impl MarkCheck for SeenCheck<'_> {
    fn accept(
        &mut self,
        signed_prekey_id: u32,
        kyber_prekey_id: u32,
        base_key: Result<CurvePublicKey, IdentityKeyError>,
    ) -> bool {
        match self.checked(signed_prekey_id, kyber_prekey_id, base_key) {
            Ok(key) => {
                self.marked = Some(key);
                true
            }
            Err(refusal) => {
                self.refusal = Some(refusal);
                false
            }
        }
    }
}

#[cfg(test)]
mod tests;
