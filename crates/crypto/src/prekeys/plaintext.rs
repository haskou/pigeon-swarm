// SPDX-License-Identifier: AGPL-3.0-only
//! The plaintext of the sealed private prekeys: the one canonical byte form of
//! a [`PrivatePrekeys`].
//!
//! ```text
//! signed prekey (141) ‖ Kyber prekey (4814) ‖ retired (1) ‖ [retired pair (4963)]
//!   ‖ count (1) ‖ count × one-time prekey (69)
//! retired pair = signed prekey (141) ‖ Kyber prekey (4814) ‖ stamp (8, BE ms, 0 = unstamped)
//! ```
//!
//! The field layouts are in `secrets::codec`. The retired byte is 0 or 1 and
//! says whether the retired pair follows (ADR 0014 section 2.6.1); its ids
//! differ from the current ones. The count is at most
//! [`MAX_HELD_ONE_TIME_PREKEYS`] (100: spec section 4.5, ADR 0014 section 2.8),
//! so the plaintext is at most 16 820 bytes, and its length alone says whether
//! a retired pair is held and how many one-time prekeys: [`plaintext_shape`].
//! The registration id and the device id are in the AAD of the seal, not here:
//! the caller of `open` supplies the ones it expects. Not a public format: only
//! the sealed form (`crate::local_protection::prekey_wrap`) leaves the crate.

use std::collections::HashSet;
use std::num::NonZeroU64;

use zeroize::Zeroizing;

use super::retired::RetiredPrekeys;
use super::secrets::codec::{
    KYBER_ENCODED_LEN, NotCanonical, ONE_TIME_ENCODED_LEN, Reader, SIGNED_ENCODED_LEN,
};
use super::{
    KyberPrekeySecret, MAX_HELD_ONE_TIME_PREKEYS, OneTimePrekeySecret, PrivatePrekeys,
    SignedPrekeySecret,
};
use crate::device::DeviceId;
use crate::error::CryptoError;

/// Length of the stamp of the retired pair.
const STAMP_LEN: usize = 8;
/// Length of the encoded retired pair: its signed and Kyber prekey and stamp.
const RETIRED_ENCODED_LEN: usize = SIGNED_ENCODED_LEN + KYBER_ENCODED_LEN + STAMP_LEN;
/// The plaintext with no retired pair and no one-time prekey: signed, Kyber,
/// the retired byte and the count byte.
pub(crate) const FIXED_PLAINTEXT_LEN: usize = SIGNED_ENCODED_LEN + KYBER_ENCODED_LEN + 1 + 1;
/// The longest plaintext: the fixed part, a retired pair and the most one-time
/// prekeys.
pub(crate) const MAX_PLAINTEXT_LEN: usize =
    FIXED_PLAINTEXT_LEN + RETIRED_ENCODED_LEN + MAX_HELD_ONE_TIME_PREKEYS * ONE_TIME_ENCODED_LEN;
const _: () = assert!(MAX_HELD_ONE_TIME_PREKEYS <= u8::MAX as usize);
// A retired pair is not a whole number of one-time prekeys, so no length has
// two shapes.
const _: () = assert!(!RETIRED_ENCODED_LEN.is_multiple_of(ONE_TIME_ENCODED_LEN));

/// The retired byte without and with the retired pair.
const NO_RETIRED_PAIR: u8 = 0;
const RETIRED_PAIR: u8 = 1;

/// What a plaintext of a given length holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PlaintextShape {
    /// Whether the retired pair is in it.
    pub(crate) retired: bool,
    /// How many one-time prekeys it holds.
    pub(crate) one_time: usize,
}

/// The shape of a plaintext of `len` bytes, or `None` for a length the encoder
/// cannot produce (too short, too long, or not a whole number of one-time
/// prekeys after the fixed part, with or without the retired pair).
pub(crate) const fn plaintext_shape(len: usize) -> Option<PlaintextShape> {
    let Some(extra) = len.checked_sub(FIXED_PLAINTEXT_LEN) else {
        return None;
    };
    if let Some(one_time) = whole_one_time_prekeys(extra) {
        return Some(PlaintextShape {
            retired: false,
            one_time,
        });
    }
    let Some(after_retired) = extra.checked_sub(RETIRED_ENCODED_LEN) else {
        return None;
    };
    match whole_one_time_prekeys(after_retired) {
        Some(one_time) => Some(PlaintextShape {
            retired: true,
            one_time,
        }),
        None => None,
    }
}

/// How many one-time prekeys `bytes` bytes hold, up to the cap.
const fn whole_one_time_prekeys(bytes: usize) -> Option<usize> {
    if !bytes.is_multiple_of(ONE_TIME_ENCODED_LEN)
        || bytes / ONE_TIME_ENCODED_LEN > MAX_HELD_ONE_TIME_PREKEYS
    {
        return None;
    }
    Some(bytes / ONE_TIME_ENCODED_LEN)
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
/// [`PrivatePrekeys::encode`], [`PrivatePrekeys::decode`] and the merge of a
/// new batch all call it, so a merged set is always one that seals.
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
        let retired_len = if self.retired.is_some() {
            RETIRED_ENCODED_LEN
        } else {
            0
        };
        let mut out = Zeroizing::new(Vec::with_capacity(
            FIXED_PLAINTEXT_LEN + retired_len + self.one_time.len() * ONE_TIME_ENCODED_LEN,
        ));
        self.signed.encode_into(&mut out);
        self.kyber.encode_into(&mut out);
        match &self.retired {
            Some(retired) => {
                out.push(RETIRED_PAIR);
                retired.signed.encode_into(&mut out);
                retired.kyber.encode_into(&mut out);
                let stamp = retired.stamp.map_or(0, NonZeroU64::get);
                out.extend_from_slice(&stamp.to_be_bytes());
            }
            None => out.push(NO_RETIRED_PAIR),
        }
        out.push(count);
        for secret in &self.one_time {
            secret.encode_into(&mut out);
        }
        Ok(out)
    }

    /// Reads the canonical plaintext for the device with `registration_id`
    /// and `device_id`. Refuses anything [`PrivatePrekeys::encode`] does not
    /// write: a short or long input, a retired byte other than 0 or 1, a
    /// retired id equal to a current one, a count above the cap or that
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
        let retired = decode_retired(&mut reader)?;
        let count = usize::from(reader.byte()?);
        let shape = PlaintextShape {
            retired: retired.is_some(),
            one_time: count,
        };
        if plaintext_shape(plaintext.len()) != Some(shape) {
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
        let prekeys = Self {
            registration_id,
            device_id,
            one_time,
            signed,
            kyber,
            retired,
        };
        if prekeys.retired_shares_an_id() {
            return Err(NotCanonical);
        }
        Ok(prekeys)
    }

    /// Whether the retired pair has the signed or the Kyber id of the current
    /// pair, which no rotation produces.
    fn retired_shares_an_id(&self) -> bool {
        let current = self.static_prekey_ids();
        self.retired_prekey_ids().is_some_and(|retired| {
            retired.signed_prekey_id() == current.signed_prekey_id()
                || retired.kyber_prekey_id() == current.kyber_prekey_id()
        })
    }
}

/// The retired byte and, after a 1, the retired pair and its stamp.
fn decode_retired(reader: &mut Reader<'_>) -> Result<Option<Box<RetiredPrekeys>>, NotCanonical> {
    match reader.byte()? {
        NO_RETIRED_PAIR => Ok(None),
        RETIRED_PAIR => {
            let signed = SignedPrekeySecret::decode(reader)?;
            let kyber = KyberPrekeySecret::decode(reader)?;
            let stamp = NonZeroU64::new(u64::from_be_bytes(*reader.array::<STAMP_LEN>()?));
            Ok(Some(Box::new(RetiredPrekeys {
                signed,
                kyber,
                stamp,
            })))
        }
        _ => Err(NotCanonical),
    }
}

#[cfg(test)]
mod tests {
    use libsignal_protocol::PreKeyId;

    use super::*;
    use crate::clock::tests::clock_at_millis;
    use crate::identity::IdentityPrivateKey;
    use crate::prekey_batch::generate_one_time_prekeys;
    use crate::prekeys::{
        generate_prekeys_with_registration_id, generate_static_prekeys_with_registration_id,
    };
    use crate::registration_id::RegistrationId;
    use crate::seed::Seed;
    use crate::test_directory::SEED_V1;

    fn device() -> DeviceId {
        DeviceId::new(1).expect("valid")
    }

    fn identity() -> IdentityPrivateKey {
        Seed::from_provisioning(SEED_V1)
            .expect("seed")
            .identity()
            .expect("identity")
    }

    fn real_prekeys(extra_one_time: usize) -> PrivatePrekeys {
        let (_, mut prekeys) = generate_static_prekeys_with_registration_id(
            &identity(),
            device(),
            RegistrationId::generate(),
            &clock_at_millis(1_700_000_000_000),
        )
        .expect("prekeys");
        let (_, more) = generate_one_time_prekeys(extra_one_time, &|_| false).expect("batch");
        prekeys.add_one_time_prekeys(more).expect("merged");
        prekeys
    }

    /// The layout of the module comment through the real encoder: 4957 bytes
    /// with no retired pair and no one-time prekey, 16 820 with a retired pair
    /// and the 100 one-time prekeys of the per-device cap (spec section 4.5),
    /// and a 101st one-time prekey is not encodable.
    #[test]
    fn the_plaintext_is_4957_bytes_and_at_most_16_820_with_a_retired_pair() {
        assert_eq!(real_prekeys(0).encode().expect("encodes").len(), 4957);
        let mut most = real_prekeys(100);
        most.rotate_static_prekeys(&identity(), &clock_at_millis(1_700_000_000_001))
            .expect("rotated");
        let longest = most.encode().expect("encodes").len();
        assert_eq!(longest, 16_820);
        // The bound that the opener checks a sealed body against is the
        // longest plaintext that the encoder writes.
        assert_eq!(MAX_PLAINTEXT_LEN, longest);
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
    fn a_length_is_whole_one_time_prekeys_up_to_the_cap_with_or_without_a_retired_pair() {
        let at = |count: usize| FIXED_PLAINTEXT_LEN + count * ONE_TIME_ENCODED_LEN;
        let with_retired = |count: usize| at(count) + RETIRED_ENCODED_LEN;
        let shape = |retired: bool, one_time: usize| Some(PlaintextShape { retired, one_time });
        assert_eq!(plaintext_shape(at(0)), shape(false, 0));
        assert_eq!(plaintext_shape(at(1)), shape(false, 1));
        assert_eq!(plaintext_shape(at(100)), shape(false, 100));
        assert_eq!(plaintext_shape(with_retired(0)), shape(true, 0));
        assert_eq!(plaintext_shape(with_retired(1)), shape(true, 1));
        assert_eq!(plaintext_shape(with_retired(100)), shape(true, 100));
        for length in [
            at(101),
            with_retired(101),
            at(3) + 1,
            at(3) - 1,
            with_retired(3) + 1,
            with_retired(3) - 1,
            at(0) + RETIRED_ENCODED_LEN - 1,
            FIXED_PLAINTEXT_LEN - 1,
            0,
            usize::MAX,
        ] {
            assert_eq!(plaintext_shape(length), None, "length {length}");
        }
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
            &identity(),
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
