// SPDX-License-Identifier: AGPL-3.0-only
//! The signer of the tests of other crates: a `DeviceList` of a test account,
//! with or without the lists it replaces or the change of a gated operation.
//! Each function is one call of the product method, so the refusals of the
//! product writer (a set that holds a pin, an intent the list does not make)
//! hold here too, and no second signing body exists. `RecordSigner::device_list`
//! and `device_list_with_intent` are private to `pigeon-crypto`, and
//! [`RecordSigner::own_device_list`] needs a unit of a listing grant; their
//! tests call these instead. The module exists only for tests and the
//! `test-support` feature, which a dev-dependency turns on (`Rule::TestSupport`;
//! `PAC_MARKERS` of `tools/dev/product-artifact-check.sh`).

use super::RecordSigner;
use super::device_list::observation::intended::{IntendedDeviceList, ListIntent};
use super::device_list::{DeviceSet, VerifiedDeviceList};
use crate::error::RecordError;

impl RecordSigner<'_> {
    /// Signs `DeviceList` `version` with `devices`, as a test plays a device that
    /// holds the keys of its account; no list is replaced, so no extras are
    /// carried. Test-only.
    ///
    /// # Errors
    ///
    /// [`RecordError::Internal`] if a library refuses to sign or `devices`
    /// holds a pin.
    pub fn device_list_for_tests(
        &self,
        version: u64,
        devices: &DeviceSet,
    ) -> Result<Vec<u8>, RecordError> {
        self.device_list(version, devices, &[])
    }

    /// Signs `DeviceList` `version` with `devices` and the extras carried from
    /// `replaces`, as a test plays a device that merges lists of its account.
    /// Test-only.
    ///
    /// # Errors
    ///
    /// [`RecordError::WrongAccount`] when an input of `replaces` is another
    /// account's list; [`RecordError::Internal`] if a library refuses to sign
    /// or `devices` holds a pin.
    pub fn device_list_replacing_for_tests(
        &self,
        version: u64,
        devices: &DeviceSet,
        replaces: &[&VerifiedDeviceList],
    ) -> Result<Vec<u8>, RecordError> {
        self.device_list(version, devices, replaces)
    }

    /// Signs `DeviceList` `version` with `devices` and `intent`, as a test plays
    /// a gated operation; no list is replaced, so no extras are carried.
    /// Test-only.
    ///
    /// # Errors
    ///
    /// As `RecordSigner::device_list_with_intent`, which no other crate calls.
    pub fn device_list_with_intent_for_tests(
        &self,
        version: u64,
        devices: &DeviceSet,
        intent: &ListIntent<'_>,
    ) -> Result<IntendedDeviceList, RecordError> {
        self.device_list_with_intent(version, devices, intent, &[])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device_auth::DeviceAuthKey;
    use crate::test_directory::{SEED_V1, SEED_V2, TestAccount, device, public, set_of};

    /// The list of the test signer verifies as the account's list at the version
    /// asked, with exactly the devices given.
    #[test]
    fn the_test_signer_signs_a_list_that_verifies_at_its_version_with_its_devices() {
        let account = TestAccount::of(SEED_V1);
        let key = DeviceAuthKey::generate_for_tests().unwrap();
        let devices = set_of(&[(3, &key)]);
        let bytes = account
            .signer()
            .device_list_for_tests(7, &devices)
            .expect("signed");
        let list = VerifiedDeviceList::verify(&bytes, &account.keys(), None).expect("verifies");
        assert_eq!(list.version(), 7);
        assert!(list.active_device(device(3)).is_some());
        assert!(list.active_device(device(4)).is_none());
    }

    /// The replacing signer signs the same list as the plain one when nothing is
    /// replaced, and refuses a replaced list of another account before it signs.
    #[test]
    fn the_replacing_test_signer_refuses_a_list_of_another_account() {
        let account = TestAccount::of(SEED_V1);
        let stranger = TestAccount::of(SEED_V2);
        let key = DeviceAuthKey::generate_for_tests().unwrap();
        let devices = set_of(&[(3, &key)]);
        let foreign_bytes = stranger
            .signer()
            .device_list_for_tests(5, &devices)
            .expect("signed");
        let foreign =
            VerifiedDeviceList::verify(&foreign_bytes, &stranger.keys(), None).expect("verifies");
        let refused = account
            .signer()
            .device_list_replacing_for_tests(6, &devices, &[&foreign]);
        assert!(matches!(refused, Err(RecordError::WrongAccount)));
        let own = account
            .signer()
            .device_list_replacing_for_tests(6, &devices, &[])
            .expect("signed");
        let list = VerifiedDeviceList::verify(&own, &account.keys(), None).expect("verifies");
        assert_eq!(list.version(), 6);
    }

    /// The signer with an intent keeps the intended list's bytes the same list
    /// the plain signer writes for the same inputs, and refuses an intent the
    /// list does not make.
    #[test]
    fn the_test_signer_with_an_intent_signs_the_list_and_refuses_an_intent_it_does_not_make() {
        let account = TestAccount::of(SEED_V1);
        let key = DeviceAuthKey::generate_for_tests().unwrap();
        let other = DeviceAuthKey::generate_for_tests().unwrap();
        let devices = set_of(&[(3, &key)]);
        let listed = public(&key);
        let intended = account
            .signer()
            .device_list_with_intent_for_tests(
                2,
                &devices,
                &ListIntent {
                    listed: Some(&listed),
                    revoked: &[],
                },
            )
            .expect("signed");
        assert_eq!(intended.version(), 2);
        let kept = intended.without_exemption();
        let list =
            VerifiedDeviceList::verify(kept.bytes(), &account.keys(), None).expect("verifies");
        assert_eq!(list.version(), 2);
        let not_listed = public(&other);
        let refused = account.signer().device_list_with_intent_for_tests(
            2,
            &devices,
            &ListIntent {
                listed: Some(&not_listed),
                revoked: &[],
            },
        );
        assert!(matches!(refused, Err(RecordError::UnknownDevice)));
    }
}
