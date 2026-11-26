// SPDX-License-Identifier: AGPL-3.0-only
//! The plaintext of the sealed private prekeys: the one canonical byte form of
//! a [`PrivatePrekeys`].
//!
//! ```text
//! signed prekey (141) ‖ Kyber prekey (4814) ‖ count (1) ‖ count × one-time prekey (69)
//! ```
//!
//! The field layouts are in `secrets::codec`. The count is at most
//! [`MAX_HELD_ONE_TIME_PREKEYS`] (100: the per-device cap of spec section 4.5
//! and ADR 0014 section 2.8, the same value as one batch), so the plaintext is
//! at most 11 856 bytes and its length alone says how many one-time prekeys it
//! holds: [`one_time_count_for_len`]. The registration id and the device id are
//! not in the plaintext: they are in the AAD of the seal and the caller of
//! `open` supplies the ones it expects, so the value read back always carries
//! the pair that the tag verified.
//!
//! Not a public format: only the sealed form (`crate::local_protection::prekey_wrap`)
//! leaves the crate.

use std::collections::HashSet;

use zeroize::Zeroizing;

use super::secrets::codec::{
    KYBER_ENCODED_LEN, NotCanonical, ONE_TIME_ENCODED_LEN, Reader, SIGNED_ENCODED_LEN,
};
use super::{
    KyberPrekeySecret, MAX_HELD_ONE_TIME_PREKEYS, OneTimePrekeySecret, PrivatePrekeys,
    SignedPrekeySecret,
};
use crate::device::DeviceId;
use crate::error::CryptoError;

/// The plaintext with no one-time prekey: signed, Kyber and the count byte.
pub(crate) const FIXED_PLAINTEXT_LEN: usize = SIGNED_ENCODED_LEN + KYBER_ENCODED_LEN + 1;
/// The longest plaintext: the fixed part and the most one-time prekeys.
pub(crate) const MAX_PLAINTEXT_LEN: usize =
    FIXED_PLAINTEXT_LEN + MAX_HELD_ONE_TIME_PREKEYS * ONE_TIME_ENCODED_LEN;
const _: () = assert!(MAX_HELD_ONE_TIME_PREKEYS <= u8::MAX as usize);

/// How many one-time prekeys a plaintext of `len` bytes holds, or `None` for a
/// length the encoder cannot produce (too short, too long, or not a whole
/// number of one-time prekeys after the fixed part).
pub(crate) const fn one_time_count_for_len(len: usize) -> Option<usize> {
    let Some(extra) = len.checked_sub(FIXED_PLAINTEXT_LEN) else {
        return None;
    };
    if extra % ONE_TIME_ENCODED_LEN != 0 || extra / ONE_TIME_ENCODED_LEN > MAX_HELD_ONE_TIME_PREKEYS
    {
        return None;
    }
    Some(extra / ONE_TIME_ENCODED_LEN)
}

/// Why a [`PrivatePrekeys`] cannot be encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NotEncodable {
    /// More than [`MAX_HELD_ONE_TIME_PREKEYS`] one-time prekeys.
    TooManyOneTimePrekeys,
    /// Two one-time prekeys with the same id.
    DuplicateOneTimePrekeyId,
}

impl NotEncodable {
    /// The public error of a merge refused for this reason.
    pub(super) const fn crypto_error(self) -> CryptoError {
        match self {
            Self::TooManyOneTimePrekeys => CryptoError::TooManyOneTimePrekeys,
            Self::DuplicateOneTimePrekeyId => CryptoError::DuplicateOneTimePrekeyId,
        }
    }
}

/// The one rule of a set of one-time prekeys that can be held: at most
/// [`MAX_HELD_ONE_TIME_PREKEYS`] keys and no id twice, the cap checked first.
/// [`PrivatePrekeys::encode`] and the merge of a new batch both call it, so a
/// merged set is always one that seals.
pub(super) fn check_holdable<'a>(
    mut one_time: impl Iterator<Item = &'a OneTimePrekeySecret> + Clone,
) -> Result<(), NotEncodable> {
    if one_time.clone().count() > MAX_HELD_ONE_TIME_PREKEYS {
        return Err(NotEncodable::TooManyOneTimePrekeys);
    }
    let mut ids = HashSet::with_capacity(MAX_HELD_ONE_TIME_PREKEYS);
    if one_time.all(|secret| ids.insert(u32::from(secret.id()))) {
        Ok(())
    } else {
        Err(NotEncodable::DuplicateOneTimePrekeyId)
    }
}

impl PrivatePrekeys {
    /// The canonical plaintext, in a wiped buffer reserved at the exact size
    /// so that no reallocation leaves a copy behind.
    pub(crate) fn encode(&self) -> Result<Zeroizing<Vec<u8>>, NotEncodable> {
        check_holdable(self.one_time.iter())?;
        // The cap is at most `u8::MAX` (the assertion above), so this holds.
        let count =
            u8::try_from(self.one_time.len()).map_err(|_| NotEncodable::TooManyOneTimePrekeys)?;
        let mut out = Zeroizing::new(Vec::with_capacity(
            FIXED_PLAINTEXT_LEN + self.one_time.len() * ONE_TIME_ENCODED_LEN,
        ));
        self.signed.encode_into(&mut out);
        self.kyber.encode_into(&mut out);
        out.push(count);
        for secret in &self.one_time {
            secret.encode_into(&mut out);
        }
        Ok(out)
    }

    /// Reads the canonical plaintext for the device with `registration_id`
    /// and `device_id`. Refuses anything [`PrivatePrekeys::encode`] does not
    /// write: a short or long input, a count above the cap or that
    /// disagrees with the length, an id out of range, a repeated one-time id,
    /// a key that is not in canonical form.
    pub(crate) fn decode(
        plaintext: &[u8],
        registration_id: u32,
        device_id: DeviceId,
    ) -> Result<Self, NotCanonical> {
        let mut reader = Reader::new(plaintext);
        let signed = SignedPrekeySecret::decode(&mut reader)?;
        let kyber = KyberPrekeySecret::decode(&mut reader)?;
        let count = usize::from(reader.byte()?);
        if one_time_count_for_len(plaintext.len()) != Some(count) {
            return Err(NotCanonical);
        }
        let mut one_time: Vec<OneTimePrekeySecret> = Vec::with_capacity(count);
        for _ in 0..count {
            one_time.push(OneTimePrekeySecret::decode(&mut reader)?);
        }
        check_holdable(one_time.iter()).map_err(|_| NotCanonical)?;
        if !reader.is_empty() {
            return Err(NotCanonical);
        }
        Ok(Self {
            registration_id,
            device_id,
            one_time,
            signed,
            kyber,
        })
    }
}

#[cfg(test)]
mod tests {
    use libsignal_protocol::PreKeyId;

    use super::*;
    use crate::clock::tests::clock_at_millis;
    use crate::prekey_batch::generate_one_time_prekeys;
    use crate::prekeys::{
        generate_prekeys_with_registration_id, generate_static_prekeys_with_registration_id,
    };
    use crate::registration_id::RegistrationId;
    use crate::seed::Seed;

    fn device() -> DeviceId {
        DeviceId::new(1).expect("valid")
    }

    fn real_prekeys(extra_one_time: usize) -> PrivatePrekeys {
        let identity = Seed::from_provisioning(
            b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01",
        )
        .expect("seed")
        .identity()
        .expect("identity");
        let (_, mut prekeys) = generate_static_prekeys_with_registration_id(
            &identity,
            device(),
            RegistrationId::generate(),
            &clock_at_millis(1_700_000_000_000),
        )
        .expect("prekeys");
        let (_, more) = generate_one_time_prekeys(extra_one_time, &|_| false).expect("batch");
        prekeys.add_one_time_prekeys(more).expect("merged");
        prekeys
    }

    /// The layout of the module comment through the real encoder: 4956 bytes
    /// with no one-time prekey, 11 856 with the 100 of the per-device cap
    /// (spec section 4.5), and a 101st one-time prekey is not encodable.
    #[test]
    fn the_sealed_prekey_plaintext_is_4956_bytes_and_11_856_with_the_most_one_time_keys() {
        assert_eq!(real_prekeys(0).encode().expect("encodes").len(), 4956);
        let mut most = real_prekeys(100);
        assert_eq!(most.encode().expect("encodes").len(), 11_856);
        let held = most.one_time_prekey_ids();
        let (_, one_more) = generate_one_time_prekeys(1, &|id| held.contains(&id)).expect("batch");
        // Written past the merge, which refuses it, so the encoder's own
        // refusal is the one under test.
        most.one_time.extend(one_more.0);
        assert_eq!(
            most.encode().err(),
            Some(NotEncodable::TooManyOneTimePrekeys)
        );
    }

    #[test]
    fn only_a_whole_number_of_one_time_prekeys_up_to_the_cap_is_a_length() {
        let at = |count: usize| FIXED_PLAINTEXT_LEN + count * ONE_TIME_ENCODED_LEN;
        assert_eq!(one_time_count_for_len(at(0)), Some(0));
        assert_eq!(one_time_count_for_len(at(1)), Some(1));
        assert_eq!(one_time_count_for_len(at(100)), Some(100));
        assert_eq!(one_time_count_for_len(at(101)), None);
        assert_eq!(one_time_count_for_len(at(3) + 1), None);
        assert_eq!(one_time_count_for_len(at(3) - 1), None);
        assert_eq!(one_time_count_for_len(FIXED_PLAINTEXT_LEN - 1), None);
        assert_eq!(one_time_count_for_len(0), None);
        assert_eq!(one_time_count_for_len(usize::MAX), None);
    }

    #[test]
    fn generated_prekeys_encode_to_the_documented_length() {
        for count in [0, 1, 7] {
            let encoded = real_prekeys(count).encode().expect("encodes");
            assert_eq!(
                encoded.len(),
                FIXED_PLAINTEXT_LEN + count * ONE_TIME_ENCODED_LEN,
                "{count} one-time prekeys"
            );
        }
    }

    #[test]
    fn the_encoding_decodes_and_encodes_again_to_the_same_bytes() {
        let prekeys = real_prekeys(5);
        let encoded = prekeys.encode().expect("encodes");
        let decoded =
            PrivatePrekeys::decode(&encoded, prekeys.registration_id, device()).expect("decodes");
        assert_eq!(
            decoded.encode().expect("encodes").as_slice(),
            encoded.as_slice()
        );
    }

    #[test]
    fn every_truncation_and_an_extra_byte_are_refused() {
        let prekeys = real_prekeys(2);
        let encoded = prekeys.encode().expect("encodes");
        for length in (0..encoded.len()).step_by(7).chain([encoded.len() - 1]) {
            assert!(
                PrivatePrekeys::decode(&encoded[..length], 1, device()).is_err(),
                "length {length}"
            );
        }
        let mut longer = encoded.to_vec();
        longer.push(0);
        assert!(PrivatePrekeys::decode(&longer, 1, device()).is_err());
    }

    #[test]
    fn a_set_with_one_time_prekeys_added_twice_is_not_encodable() {
        let mut prekeys = real_prekeys(1);
        let held = prekeys.one_time_prekey_ids();
        let (_, again) = generate_prekeys_with_registration_id(
            &Seed::from_provisioning(
                b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01",
            )
            .expect("seed")
            .identity()
            .expect("identity"),
            device(),
            RegistrationId::generate(),
            &clock_at_millis(1),
        )
        .expect("prekeys");
        // The generated set holds one random id; force it to collide.
        let mut colliding = again;
        let (public, private) = crate::keys::generate_pair().expect("pair");
        colliding.one_time[0] = OneTimePrekeySecret::new(PreKeyId::from(held[0]), public, private);
        // Written past the merge, which refuses it, so the encoder's own
        // refusal is the one under test.
        prekeys.one_time.append(&mut colliding.one_time);
        assert_eq!(
            prekeys.encode().err(),
            Some(NotEncodable::DuplicateOneTimePrekeyId)
        );
    }
}
