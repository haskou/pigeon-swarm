// SPDX-License-Identifier: AGPL-3.0-only
//! The libsignal `KyberPreKeyStore` of one first-message open (crate-private,
//! adapter file: the trait signature of `mark_kyber_pre_key_used` spells
//! `PublicKey`).
//!
//! It holds the device's Kyber prekey records: the current one and, during
//! its grace period, the retired one (ADR 0014 section 2.6.1). When libsignal
//! marks a prekey used for a new state (after it decrypted the message, before it
//! stores the state), the base key goes through the canonical parser
//! ([`CurvePublicKey::from_libsignal_key`], ADR 0001 section 2.9) and then to
//! the [`MarkCheck`] of the session module (`session::seen_base_key`), which
//! may refuse it. A refusal makes libsignal's decrypt fail and store nothing.

use async_trait::async_trait;
use libsignal_protocol::{
    CiphertextMessageType, KyberPreKeyId, KyberPreKeyRecord, KyberPreKeyStore, PublicKey,
    SignalProtocolError, SignedPreKeyId,
};

use super::ids::{KyberPrekeyId, PrekeyTimestamp};
use super::records::kyber_pre_key_record;
use super::{CurvePublicKey, KemPublicKey, KemSecretKey, SIGNATURE_LEN};
use crate::error::{CryptoError, IdentityKeyError};

/// The check a first-message open runs when libsignal marks its Kyber prekey
/// used.
pub(crate) trait MarkCheck {
    /// libsignal marked the Kyber prekey `kyber_prekey_id` used with the signed
    /// prekey `signed_prekey_id` for `base_key`, the result of the canonical
    /// parser. `false` refuses the first message; the check keeps its reason.
    fn accept(
        &mut self,
        signed_prekey_id: u32,
        kyber_prekey_id: u32,
        base_key: Result<CurvePublicKey, IdentityKeyError>,
    ) -> bool;
}

/// A Kyber prekey store with the records it holds, whose `mark` call asks
/// `C`. The records keep the secret key in a plain `Vec<u8>`, so they are
/// built here and never leave the adapter.
pub(crate) struct HeldKyberPreKeys<C> {
    records: Vec<(KyberPreKeyId, KyberPreKeyRecord)>,
    check: C,
}

impl<C> HeldKyberPreKeys<C> {
    /// An empty store, checked by `check`.
    pub(crate) const fn new(check: C) -> Self {
        Self {
            records: Vec::new(),
            check,
        }
    }

    /// Holds the Kyber prekey `id`, created at `created`, with the pair
    /// `public`/`secret` and the identity key's `signature` over `public`.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if libsignal refuses a key.
    pub(crate) fn hold(
        &mut self,
        id: KyberPrekeyId,
        created: PrekeyTimestamp,
        public: &KemPublicKey,
        secret: &KemSecretKey,
        signature: &[u8; SIGNATURE_LEN],
    ) -> Result<(), CryptoError> {
        let record = kyber_pre_key_record(id, created, public, secret, signature)?;
        self.records.push((id.to_libsignal(), record));
        Ok(())
    }

    /// The check, to read what it accepted.
    pub(crate) const fn check(&self) -> &C {
        &self.check
    }

    /// The check, to take the reason of a refusal.
    pub(crate) const fn check_mut(&mut self) -> &mut C {
        &mut self.check
    }
}

#[async_trait(?Send)]
impl<C: MarkCheck> KyberPreKeyStore for HeldKyberPreKeys<C> {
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

    use super::*;
    use crate::clock::tests::clock_at_millis;
    use crate::random::AbortingRng;
    use crate::ready::run_ready;
    use crate::registration_id::RegistrationId;
    use crate::test_directory::{SEED_V1, TestAccount, device, offer_holding};

    type Handed = (u32, u32, Result<CurvePublicKey, IdentityKeyError>);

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
            base_key: Result<CurvePublicKey, IdentityKeyError>,
        ) -> bool {
            self.handed
                .push((signed_prekey_id, kyber_prekey_id, base_key));
            self.answer
        }
    }

    /// The store of a real published Kyber prekey, checked by a recorder.
    fn store(answer: bool) -> HeldKyberPreKeys<Recorder> {
        let account = TestAccount::of(SEED_V1);
        let clock = clock_at_millis(1_700_000_000_000);
        let (_, private) = offer_holding(
            &account.identity,
            device(1),
            RegistrationId::generate(),
            &clock,
            0,
        );
        let mut store = HeldKyberPreKeys::new(Recorder {
            answer,
            handed: Vec::new(),
        });
        private.kyber.hold_in(&mut store).expect("held");
        store
    }

    fn mark(
        store: &mut HeldKyberPreKeys<Recorder>,
        base_key: &PublicKey,
    ) -> Result<(), SignalProtocolError> {
        let kyber = store.records[0].0;
        run_ready(store.mark_kyber_pre_key_used(kyber, SignedPreKeyId::from(7), base_key))
            .expect("ready")
    }

    #[test]
    fn a_store_of_one_record_hands_out_only_that_id() {
        let store = store(true);
        let own = run_ready(store.get_kyber_pre_key(store.records[0].0)).expect("ready");
        assert_eq!(own.expect("held").id().expect("id"), store.records[0].0);
        let other = KyberPreKeyId::from(u32::from(store.records[0].0) ^ 1);
        assert!(matches!(
            run_ready(store.get_kyber_pre_key(other)).expect("ready"),
            Err(SignalProtocolError::InvalidKyberPreKeyId)
        ));
    }

    /// A rotated set: the current and the retired Kyber prekey are both
    /// handed out under their own ids, and no third id is.
    #[test]
    fn the_store_hands_out_the_current_and_the_retired_record_and_no_other_id() {
        let account = TestAccount::of(SEED_V1);
        let (_, mut private) = offer_holding(
            &account.identity,
            device(1),
            RegistrationId::generate(),
            &clock_at_millis(1_700_000_000_000),
            0,
        );
        let retired = private.kyber.id().to_libsignal();
        private
            .rotate_static_prekeys(&account.identity, &clock_at_millis(1_700_000_000_001))
            .expect("rotated");
        let current = private.kyber.id().to_libsignal();
        let mut store = HeldKyberPreKeys::new(Recorder {
            answer: true,
            handed: Vec::new(),
        });
        for (_, kyber) in private.held_static_pairs() {
            kyber.hold_in(&mut store).expect("held");
        }
        for id in [current, retired] {
            let held = run_ready(store.get_kyber_pre_key(id)).expect("ready");
            assert_eq!(held.expect("held").id().expect("id"), id);
        }
        let other = (1..=3)
            .map(KyberPreKeyId::from)
            .find(|id| *id != current && *id != retired)
            .expect("one of three ids is free");
        assert!(matches!(
            run_ready(store.get_kyber_pre_key(other)).expect("ready"),
            Err(SignalProtocolError::InvalidKyberPreKeyId)
        ));
    }

    #[test]
    fn the_store_saves_no_record() {
        let mut store = store(true);
        let record = store.records[0].1.clone();
        let other = KyberPreKeyId::from(u32::from(store.records[0].0) ^ 1);
        assert!(
            run_ready(store.save_kyber_pre_key(other, &record))
                .expect("ready")
                .is_err()
        );
        assert!(
            run_ready(store.get_kyber_pre_key(other))
                .expect("ready")
                .is_err()
        );
    }

    #[test]
    fn a_marked_base_key_reaches_the_check_parsed_with_the_prekey_ids() {
        let mut store = store(true);
        let base_key = KeyPair::generate(&mut AbortingRng).public_key;
        assert!(mark(&mut store, &base_key).is_ok());
        let kyber = u32::from(store.records[0].0);
        assert_eq!(
            store.check().handed,
            vec![(7, kyber, CurvePublicKey::from_libsignal_key(&base_key))]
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
        assert_eq!(
            store.check().handed[0].2,
            Err(IdentityKeyError::NotCanonical)
        );
    }
}
