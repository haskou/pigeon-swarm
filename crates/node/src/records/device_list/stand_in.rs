// SPDX-License-Identifier: AGPL-3.0-only
//! The stored-list read that a custodian lookup repeats for an account it has
//! no list for (ADR 0021 sections 2.4 and 2.14, equal work).
//!
//! A lookup that finds the account reads the stored row (`record`, `format`,
//! `join_state`), copies the `record` out of the database and decodes its header
//! (`peek`) next to decoding the join. `StandInDeviceJoin` of `pigeon-crypto`
//! mirrors the decode of the join; this type mirrors the other half, the copy of
//! a list-sized record and its canonical decode, so a miss costs what a hit
//! costs and the response time of a `ReadIntro` does not tell a custodian from
//! a stranger.
//!
//! The record belongs to nobody: its account is all zeros, its keys are made-up
//! bytes and its signatures are zeros. It is never stored, never served and
//! never verified; the only operation is [`StandInListRecord::read_and_check`],
//! which returns nothing.

use std::hint::black_box;

use pigeon_proto::identity_records::{
    ACCOUNT_ID_BYTES, CLASSICAL_SIGNATURE_BYTES, DEVICE_AUTH_PUBLIC_KEY_BYTES, DeviceEntry,
    DeviceList, DeviceState, POST_QUANTUM_SIGNATURE_BYTES, RecordEncodingError, RecordExtras,
    RecordSignature, Signed,
};

use super::decision::peek;

/// The type byte of a curve public key (ADR 0001 section 2.9).
const CURVE_KEY_TYPE: u8 = 0x05;

/// An encoded `DeviceList` of made-up devices, copied and decoded again for
/// every lookup of an account the node holds no list for. See the module
/// documentation.
#[derive(Clone, Debug)]
pub(in crate::records) struct StandInListRecord {
    encoded: Vec<u8>,
}

impl StandInListRecord {
    /// A list of `device_count` entries (ids `1..=device_count`, ascending
    /// keys), the number of entries of the stand-in join, so both halves of the
    /// miss do the work of the same account.
    ///
    /// # Errors
    /// [`RecordEncodingError`] when `device_count` is above the cap of a list or
    /// the id range; the node's own count never is.
    pub(in crate::records) fn new(device_count: usize) -> Result<Self, RecordEncodingError> {
        let devices = (1..=device_count)
            .map(|index| {
                let device_id = u8::try_from(index).map_err(|_| {
                    RecordEncodingError::InvalidDeviceId(u32::try_from(index).unwrap_or(u32::MAX))
                })?;
                let mut auth_public_key = [0_u8; DEVICE_AUTH_PUBLIC_KEY_BYTES];
                auth_public_key[0] = CURVE_KEY_TYPE;
                auth_public_key[1] = device_id;
                Ok(DeviceEntry {
                    auth_public_key,
                    device_id,
                    state: DeviceState::Listed,
                    added_at: 1,
                })
            })
            .collect::<Result<Vec<_>, RecordEncodingError>>()?;
        let fields = DeviceList {
            account_id: [0; ACCOUNT_ID_BYTES],
            version: 1,
            floor: 0,
            compacted_count: 0,
            devices,
            extras: RecordExtras::empty(),
        };
        let signature = RecordSignature::from_slices(
            &[0; CLASSICAL_SIGNATURE_BYTES],
            &[0; POST_QUANTUM_SIGNATURE_BYTES],
        )?;
        Ok(Self {
            encoded: Signed { fields, signature }.encode()?,
        })
    }

    /// Does the copy and the decode of a stored list that a hit does, then
    /// drops both. The compiler is told the results are used so the work stays.
    pub(in crate::records) fn read_and_check(&self) {
        let record = black_box(self.encoded.clone());
        black_box(peek(black_box(&record)).ok());
    }

    /// Whether the stand-in decodes, for the tests: a stand-in that did not
    /// decode would make the miss cheaper than the hit it stands for.
    #[cfg(test)]
    fn decodes(&self) -> bool {
        peek(&self.encoded).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use pigeon_crypto::device::DeviceId;
    use pigeon_crypto::device_auth::DeviceAuthKey;
    use pigeon_crypto::identity_records::RecordSigner;
    use pigeon_crypto::identity_records::device_join::stand_in::StandInDeviceJoin;
    use pigeon_crypto::identity_records::device_list::DeviceSet;
    use pigeon_crypto::mothers;

    use super::*;

    /// A real `DeviceList` of test account A, version 1, listing `device_count`
    /// devices with real keys, dual-signed (`XEdDSA` and ML-DSA-87).
    fn real_list(device_count: usize) -> Vec<u8> {
        let seed = mothers::seed_a().unwrap();
        let (identity, identity_pq) = (seed.identity().unwrap(), seed.identity_pq().unwrap());
        let mut devices = DeviceSet::new();
        for index in 1..=device_count {
            let device_id = DeviceId::new(u8::try_from(index).unwrap()).unwrap();
            let key = DeviceAuthKey::generate_for_tests()
                .unwrap()
                .public_key()
                .unwrap();
            devices.add(device_id, key).unwrap();
        }
        RecordSigner::new(&identity, &identity_pq)
            .unwrap()
            .device_list_for_tests(1, &devices)
            .unwrap()
    }

    /// Equal work (ADR 0021 section 2.14): the miss copies and decodes as many
    /// bytes as the hit, so the stand-in carries an ML-DSA-87 signature of the
    /// real length.
    #[test]
    fn the_stand_in_list_has_the_encoded_length_of_a_real_ml_dsa_87_list() {
        let device_count = StandInDeviceJoin::TYPICAL_DEVICE_COUNT;

        let stand_in = StandInListRecord::new(device_count).unwrap();

        assert_eq!(stand_in.encoded.len(), real_list(device_count).len());
    }

    #[test]
    fn the_stand_in_record_decodes_with_the_entries_of_the_typical_account() {
        let record = StandInListRecord::new(StandInDeviceJoin::TYPICAL_DEVICE_COUNT).unwrap();
        assert!(record.decodes());
        let decoded = Signed::<DeviceList>::decode(&record.encoded).unwrap();
        assert_eq!(
            decoded.fields.devices.len(),
            StandInDeviceJoin::TYPICAL_DEVICE_COUNT
        );
    }

    #[test]
    fn a_stand_in_record_with_more_devices_than_ids_is_refused() {
        assert!(StandInListRecord::new(usize::from(u8::MAX) + 1).is_err());
    }
}
