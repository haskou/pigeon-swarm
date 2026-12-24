// SPDX-License-Identifier: AGPL-3.0-only
//! Test only: damage to the stored contact of a grantee that the listing of the
//! contacts still reads, but that is refused when the contact itself is loaded:
//! a signature that no longer verifies (`SdkError::PeerRecord`), or a revoked key
//! that is not canonical (`ContactMalformed`).

use std::fmt::Write as _;

use pigeon_crypto::{account::AccountId, device_auth::DeviceAuthPublicKey};

use crate::profile::Profile;

impl Profile {
    /// Test only: flips the last byte of the stored contact record of `peer`.
    /// That byte lies inside the signature of its `DeviceList`, so the record
    /// still names its account while the contact no longer verifies.
    pub(crate) fn break_contact_list_signature_for_tests(&self, peer: &AccountId) {
        let name = peer
            .as_bytes()
            .iter()
            .fold(String::from("contact.v1."), |mut name, byte| {
                write!(name, "{byte:02x}").unwrap();
                name
            });
        let mut record = self
            .database
            .get(&name)
            .unwrap()
            .expect("a stored contact")
            .to_vec();
        *record.last_mut().expect("a record is never empty") ^= 1;
        pigeon_store::contacts::plant_bytes_for_a_test(&self.database, &name, &record).unwrap();
    }

    /// Test only: flips the last byte of the `DeviceList` inside the stored
    /// contact record of `peer`, wherever the record keeps it. That byte lies
    /// inside the signature of the list, so the record still decodes and names
    /// its account while the contact no longer verifies.
    pub(crate) fn break_stored_list_signature_for_tests(&self, peer: &AccountId) {
        let name = pigeon_store::correspondents::record_name(peer).replacen(
            "correspondent.v1.",
            "contact.v1.",
            1,
        );
        let list = pigeon_store::contacts::load(&self.database, peer)
            .unwrap()
            .expect("a stored contact")
            .device_list()
            .bytes()
            .to_vec();
        let mut record = self.database.get(&name).unwrap().unwrap().to_vec();
        let start = record
            .windows(list.len())
            .position(|window| window == list)
            .expect("the record holds the bytes of its list");
        record[start + list.len() - 1] ^= 1;
        pigeon_store::contacts::plant_bytes_for_a_test(&self.database, &name, &record).unwrap();
    }

    /// Test only: sets the high bit of the revoked key `key` in the stored sets of the contact
    /// `peer`, outside its signed list. No canonical key has that bit, and it is the last byte, so
    /// the order of the set stays: the one fault of the record is a bad device key.
    pub(crate) fn make_revoked_key_bad_for_tests(
        &self,
        peer: &AccountId,
        key: &DeviceAuthPublicKey,
    ) {
        let name = pigeon_store::correspondents::record_name(peer).replacen(
            "correspondent.v1.",
            "contact.v1.",
            1,
        );
        let list = pigeon_store::contacts::load(&self.database, peer)
            .unwrap()
            .expect("a stored contact")
            .device_list()
            .bytes()
            .to_vec();
        let mut record = self.database.get(&name).unwrap().unwrap().to_vec();
        let list_at = record
            .windows(list.len())
            .position(|window| window == list)
            .expect("the record holds the bytes of its list");
        let key = key.serialize();
        let key_at = record
            .windows(key.len())
            .enumerate()
            .position(|(at, window)| {
                window == key && !(list_at..list_at + list.len()).contains(&at)
            })
            .expect("the record holds the key as revoked");
        record[key_at + key.len() - 1] |= 0x80;
        pigeon_store::contacts::plant_bytes_for_a_test(&self.database, &name, &record).unwrap();
    }
}
