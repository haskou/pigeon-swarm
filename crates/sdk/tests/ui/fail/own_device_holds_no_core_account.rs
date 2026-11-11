// SPDX-License-Identifier: AGPL-3.0-only
//! `OwnDevice` holds the handle, not a core account (E0308). The probe names a
//! core account on purpose.
use pigeon_core::account::Account;
use pigeon_crypto::{
    device_auth::DeviceAuthKey, identity_records::device_list::VerifiedDeviceList,
};
use pigeon_sdk::linking::OwnDevice;

fn probe<'a>(
    account: &'a Account,
    device_key: &'a DeviceAuthKey,
    records: (&'a [u8], &'a [u8]),
    verified_device_list: &'a VerifiedDeviceList,
) -> OwnDevice<'a> {
    OwnDevice {
        account,
        device_key,
        identity_doc: records.0,
        device_list: records.1,
        verified_device_list,
    }
}

fn main() {}
