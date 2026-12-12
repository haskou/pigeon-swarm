// SPDX-License-Identifier: AGPL-3.0-only
//! The Kyber prekey store of one first-message open.
//!
//! It holds the device's Kyber prekey records: the current one and, during
//! its grace period, the retired one (ADR 0014 section 2.6.1). When libsignal
//! marks a prekey used for a new state (after it decrypted the message, before
//! it stores the state), the base key goes through the canonical parser (ADR
//! 0001 section 2.9) and then to the [`MarkCheck`] of `pigeon-crypto`'s
//! session module (its seen-base-key rule), which may refuse it. A refusal
//! makes libsignal's decrypt fail and store nothing.
//!
//! The public [`HeldKyberPreKeys`] wraps a private type that implements
//! libsignal's `KyberPreKeyStore`, so no public type names the trait.

use async_trait::async_trait;
use libsignal_protocol::{
    CiphertextMessageType, KyberPreKeyId, KyberPreKeyRecord, KyberPreKeyStore, PublicKey,
    SignalProtocolError, SignedPreKeyId,
};

use crate::curve::{CurvePublicKey, SIGNATURE_LEN};
use crate::error::{KeysError, PublicKeyError};
use crate::ids::{KyberPrekeyId, PrekeyTimestamp};
use crate::kem::{KemPublicKey, KemSecretKey};
use crate::records::kyber_pre_key_record;

/// The check a first-message open runs when libsignal marks its Kyber prekey
/// used. The rule it applies (which base keys were already seen) is
/// `pigeon-crypto`'s; it can only refuse a first message libsignal accepted,
/// never accept one libsignal refused.
pub trait MarkCheck {
    /// libsignal marked the Kyber prekey `kyber_prekey_id` used with the signed
    /// prekey `signed_prekey_id` for `base_key`, the result of the canonical
    /// parser. `false` refuses the first message; the check keeps its reason.
    fn accept(
        &mut self,
        signed_prekey_id: u32,
        kyber_prekey_id: u32,
        base_key: Result<CurvePublicKey, PublicKeyError>,
    ) -> bool;
}

/// A Kyber prekey store with the records it holds, whose mark call asks `C`.
/// The records keep the secret key in a plain `Vec<u8>`, so they are built
/// here and never leave the adapter.
pub struct HeldKyberPreKeys<C>(Held<C>);

/// The libsignal side of [`HeldKyberPreKeys`].
struct Held<C> {
    records: Vec<(KyberPreKeyId, KyberPreKeyRecord)>,
    check: C,
}

impl<C> HeldKyberPreKeys<C> {
    /// An empty store, checked by `check`.
    pub const fn new(check: C) -> Self {
        Self(Held {
            records: Vec::new(),
            check,
        })
    }

    /// Holds the Kyber prekey `id`, created at `created`, with the pair
    /// `public`/`secret` and the identity key's `signature` over `public`.
    ///
    /// # Errors
    ///
    /// [`KeysError::Internal`] if libsignal refuses a key.
    pub fn hold(
        &mut self,
        id: KyberPrekeyId,
        created: PrekeyTimestamp,
        public: &KemPublicKey,
        secret: &KemSecretKey,
        signature: &[u8; SIGNATURE_LEN],
    ) -> Result<(), KeysError> {
        let record = kyber_pre_key_record(id, created, public, secret, signature)?;
        self.0.records.push((id.to_libsignal(), record));
        Ok(())
    }

    /// The check, to read what it accepted.
    pub const fn check(&self) -> &C {
        &self.0.check
    }

    /// The check, to take the reason of a refusal.
    pub const fn check_mut(&mut self) -> &mut C {
        &mut self.0.check
    }

    /// The record held under `id`, for tests.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn record(&self, id: u32) -> Option<KyberPreKeyRecord> {
        let id = KyberPreKeyId::from(id);
        self.0
            .records
            .iter()
            .find(|(held, _)| *held == id)
            .map(|(_, record)| record.clone())
    }
}

impl<C: MarkCheck> HeldKyberPreKeys<C> {
    /// libsignal's store, for the libsignal calls of the adapter.
    pub(crate) fn as_libsignal(&mut self) -> &mut dyn KyberPreKeyStore {
        &mut self.0
    }
}

#[async_trait(?Send)]
impl<C: MarkCheck> KyberPreKeyStore for Held<C> {
    async fn get_kyber_pre_key(
        &self,
        kyber_prekey_id: KyberPreKeyId,
    ) -> Result<KyberPreKeyRecord, SignalProtocolError> {
        self.records
            .iter()
            .find(|(id, _)| *id == kyber_prekey_id)
            .map(|(_, record)| record.clone())
            .ok_or(SignalProtocolError::InvalidKyberPreKeyId)
    }

    /// Refused: the store holds the records it was built with, and opening a
    /// first message never adds a Kyber prekey.
    async fn save_kyber_pre_key(
        &mut self,
        _kyber_prekey_id: KyberPreKeyId,
        _record: &KyberPreKeyRecord,
    ) -> Result<(), SignalProtocolError> {
        Err(SignalProtocolError::InvalidState(
            "save_kyber_pre_key",
            "a first-message Kyber store holds the records it was built with".to_owned(),
        ))
    }

    async fn mark_kyber_pre_key_used(
        &mut self,
        kyber_prekey_id: KyberPreKeyId,
        signed_prekey_id: SignedPreKeyId,
        base_key: &PublicKey,
    ) -> Result<(), SignalProtocolError> {
        let base_key = CurvePublicKey::from_libsignal_key(base_key);
        if self
            .check
            .accept(signed_prekey_id.into(), kyber_prekey_id.into(), base_key)
        {
            return Ok(());
        }
        Err(SignalProtocolError::InvalidMessage(
            CiphertextMessageType::PreKey,
            "base key refused by the first-message check".to_owned(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use libsignal_protocol::{GenericSignedPreKey as _, KeyPair};

    use rand09::CryptoRng;

    use super::*;
    use crate::curve::generate_pair;
    use crate::ready::run_ready;
    use pigeon_crypto_primitives::random::AbortingRng;

    type Handed = (u32, u32, Result<CurvePublicKey, PublicKeyError>);

    /// A check that records what it is handed and answers `answer`.
    struct Recorder {
        answer: bool,
        handed: Vec<Handed>,
    }

    impl MarkCheck for Recorder {
        fn accept(
            &mut self,
            signed_prekey_id: u32,
            kyber_prekey_id: u32,
            base_key: Result<CurvePublicKey, PublicKeyError>,
        ) -> bool {
            self.handed
                .push((signed_prekey_id, kyber_prekey_id, base_key));
            self.answer
        }
    }

    /// Holds a real Kyber prekey `id` signed by a real identity key.
    fn hold_real(store: &mut HeldKyberPreKeys<Recorder>, id: u32, rng: &mut impl CryptoRng) {
        let (_, identity) = generate_pair(rng).expect("identity");
        let (public, secret) = crate::kem::generate_pair(rng).expect("kem pair");
        let signature = identity.sign(public.as_bytes(), rng).expect("signed");
        store
            .hold(
                KyberPrekeyId::from(id),
                PrekeyTimestamp::from_epoch_millis(1_700_000_000_000),
                &public,
                &secret,
                &signature,
            )
            .expect("held");
    }

    /// The store of one real Kyber prekey with id 5, checked by a recorder.
    fn store(answer: bool) -> HeldKyberPreKeys<Recorder> {
        let mut store = HeldKyberPreKeys::new(Recorder {
            answer,
            handed: Vec::new(),
        });
        hold_real(&mut store, 5, &mut AbortingRng);
        store
    }

    fn mark(
        store: &mut HeldKyberPreKeys<Recorder>,
        base_key: &PublicKey,
    ) -> Result<(), SignalProtocolError> {
        let kyber = store.0.records[0].0;
        let inner = store.as_libsignal();
        run_ready(inner.mark_kyber_pre_key_used(kyber, SignedPreKeyId::from(7), base_key))
            .expect("ready")
    }

    fn get(
        store: &mut HeldKyberPreKeys<Recorder>,
        id: u32,
    ) -> Result<KyberPreKeyRecord, SignalProtocolError> {
        run_ready(store.as_libsignal().get_kyber_pre_key(id.into())).expect("ready")
    }

    #[test]
    fn a_store_of_one_record_hands_out_only_that_id() {
        let mut store = store(true);
        let own = get(&mut store, 5).expect("held");
        assert_eq!(own.id().expect("id"), KyberPreKeyId::from(5));
        assert!(matches!(
            get(&mut store, 4),
            Err(SignalProtocolError::InvalidKyberPreKeyId)
        ));
    }

    /// A rotated set: the current and the retired Kyber prekey are both
    /// handed out under their own ids, and no third id is.
    #[test]
    fn the_store_hands_out_the_current_and_the_retired_record_and_no_other_id() {
        let mut rng = AbortingRng;
        let mut store = HeldKyberPreKeys::new(Recorder {
            answer: true,
            handed: Vec::new(),
        });
        hold_real(&mut store, 1, &mut rng);
        hold_real(&mut store, 2, &mut rng);
        for id in [1, 2] {
            let held = get(&mut store, id).expect("held");
            assert_eq!(held.id().expect("id"), KyberPreKeyId::from(id));
        }
        assert!(matches!(
            get(&mut store, 3),
            Err(SignalProtocolError::InvalidKyberPreKeyId)
        ));
    }

    #[test]
    fn the_store_saves_no_record() {
        let mut store = store(true);
        let record = store.0.records[0].1.clone();
        let saved =
            run_ready(store.as_libsignal().save_kyber_pre_key(4.into(), &record)).expect("ready");
        assert!(saved.is_err());
        assert!(get(&mut store, 4).is_err());
    }

    #[test]
    fn a_marked_base_key_reaches_the_check_parsed_with_the_prekey_ids() {
        let mut store = store(true);
        let base_key = KeyPair::generate(&mut AbortingRng).public_key;
        assert!(mark(&mut store, &base_key).is_ok());
        assert_eq!(
            store.check().handed,
            vec![(7, 5, CurvePublicKey::from_libsignal_key(&base_key))]
        );
        assert!(store.check().handed[0].2.is_ok());
    }

    #[test]
    fn a_refusal_of_the_check_fails_the_mark() {
        let mut store = store(false);
        let base_key = KeyPair::generate(&mut AbortingRng).public_key;
        assert!(mark(&mut store, &base_key).is_err());
        assert_eq!(store.check_mut().handed.len(), 1);
    }

    #[test]
    fn an_aliased_base_key_reaches_the_check_as_not_canonical() {
        let mut store = store(true);
        let mut aliased = KeyPair::generate(&mut AbortingRng)
            .public_key
            .serialize()
            .to_vec();
        aliased[32] |= 0x80;
        let base_key = PublicKey::deserialize(&aliased).expect("libsignal reads the alias");
        mark(&mut store, &base_key).ok();
        assert_eq!(store.check().handed[0].2, Err(PublicKeyError::NotCanonical));
    }
}
