// SPDX-License-Identifier: AGPL-3.0-only
//! The conversions of the device ids: a lower value round-trips and a refused
//! number stays refused with the cause of the lower error. The id rules
//! themselves are tested in `pigeon-crypto`.

use super::*;
use crate::error::CryptoCause;

#[test]
fn a_device_id_of_the_lower_crate_comes_back_unchanged() {
    for number in [1, 2, 64, 127] {
        let lower = CryptoDeviceId::new(number).unwrap();
        let id = DeviceId::from_crypto(lower);
        assert_eq!(id.to_crypto(), lower);
        assert_eq!(id.get(), number);
        assert_eq!(DeviceId::new(number).unwrap(), id);
    }
}

#[test]
fn a_device_number_the_lower_crate_refuses_is_refused_with_the_same_cause() {
    for number in [0, 128, 255] {
        assert_eq!(
            DeviceId::new(number).unwrap_err(),
            CryptoCause(CryptoDeviceId::new(number).unwrap_err().into())
        );
    }
}

#[test]
fn device_ids_are_ordered_by_number_and_print_as_the_lower_id() {
    let low = DeviceId::new(3).unwrap();
    let high = DeviceId::new(5).unwrap();
    assert!(low < high);
    assert_eq!(
        format!("{low:?}"),
        format!("{:?}", CryptoDeviceId::new(3).unwrap())
    );
}

#[test]
fn a_registration_id_of_the_lower_crate_comes_back_unchanged() {
    for value in [1, 0x2000, 0x3FFC] {
        let lower = CryptoRegistrationId::new(value).unwrap();
        let id = RegistrationId::from_crypto(lower);
        assert_eq!(id.to_crypto(), lower);
        assert_eq!(id.get(), value);
        assert_eq!(RegistrationId::new(value).unwrap(), id);
    }
}

#[test]
fn a_registration_value_the_lower_crate_refuses_is_refused_with_the_same_cause() {
    for value in [0, 0x3FFD, u32::MAX] {
        assert_eq!(
            RegistrationId::new(value).unwrap_err(),
            CryptoCause(CryptoRegistrationId::new(value).unwrap_err())
        );
    }
}

#[test]
fn a_generated_registration_id_is_in_the_range_the_lower_crate_accepts() {
    let id = RegistrationId::generate();
    assert_eq!(RegistrationId::new(id.get()).unwrap(), id);
    assert_eq!(
        format!("{id:?}"),
        format!("{:?}", CryptoRegistrationId::new(id.get()).unwrap())
    );
}
