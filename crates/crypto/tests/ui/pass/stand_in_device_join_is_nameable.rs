// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control for `stand_in_device_join_is_not_a_verified_join`: the
//! stand-in is nameable and usable with the same imports and calls, so the fail
//! test cannot pass because of a typo.
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::error::RecordError;
use pigeon_crypto::identity_records::device_join::stand_in::StandInDeviceJoin;

fn main() {
    let stand_in: Result<StandInDeviceJoin, RecordError> = StandInDeviceJoin::typical();
    let sized: Result<StandInDeviceJoin, RecordError> = StandInDeviceJoin::new(4);
    let _: usize = StandInDeviceJoin::TYPICAL_DEVICE_COUNT;
    if let (Ok(stand_in), Ok(device_id)) = (stand_in, DeviceId::new(1)) {
        let _: Result<(), RecordError> = stand_in.decode_and_look_up(device_id);
        let _ = sized;
    }
}
