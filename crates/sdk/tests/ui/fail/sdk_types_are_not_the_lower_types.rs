// SPDX-License-Identifier: AGPL-3.0-only
//! Every type of a lower crate that the SDK replaces by a type of its own is a different type: a
//! value of the SDK type does not stand for the lower one (E0308). A re-export, a rename, a glob,
//! an alias or a hidden re-export of the lower type would make its function compile (ADR 0004
//! section 3, rows `pigeon-sdk` -> `pigeon-crypto` and `pigeon-sdk` -> `pigeon-proto`). The device
//! state of `pigeon-store` is not here: the SDK does not export it
//! (`device_state_is_not_exported_by_the_sdk`).

fn _t1(
    v: pigeon_sdk::ContactDeviceNotice,
) -> pigeon_store::contact_device_notices::ContactDeviceNotice {
    v
}

fn _t2(
    v: pigeon_sdk::ContactDevicesRemoved,
) -> pigeon_store::contact_device_notices::ContactDevicesRemoved {
    v
}

fn _t3(v: pigeon_sdk::StoredNotice) -> pigeon_store::own_device_notices::StoredNotice {
    v
}

fn _t4(v: pigeon_sdk::NoticeId) -> pigeon_store::own_device_notices::NoticeId {
    v
}

fn _t5(v: pigeon_sdk::ChangeId) -> pigeon_store::own_device_notices::ChangeId {
    v
}

fn _t6(
    v: pigeon_sdk::NoticeAnswer,
) -> pigeon_crypto::identity_records::device_list::observation::notice::NoticeAnswer {
    v
}

fn _t7(
    v: pigeon_sdk::NoticeAnswerState,
) -> pigeon_crypto::identity_records::device_list::observation::notice::NoticeAnswerState {
    v
}

fn _t8(
    v: pigeon_sdk::OwnDeviceNoticeKind,
) -> pigeon_crypto::identity_records::device_list::observation::notice::OwnDeviceNoticeKind {
    v
}

fn _t9(v: pigeon_sdk::DeviceId) -> pigeon_crypto::device::DeviceId {
    v
}

fn _t10(v: pigeon_sdk::RegistrationId) -> pigeon_crypto::registration_id::RegistrationId {
    v
}

fn _t11(v: pigeon_sdk::DeviceFingerprint) -> pigeon_crypto::device_fingerprint::DeviceFingerprint {
    v
}

fn _t12(v: pigeon_sdk::SafetyNumber) -> pigeon_crypto::safety_number::SafetyNumber {
    v
}

fn _t13(v: pigeon_sdk::DeviceAuthPublicKey) -> pigeon_crypto::device_auth::DeviceAuthPublicKey {
    v
}

fn _t14(v: pigeon_sdk::UnlockBudget) -> pigeon_crypto::kdf::UnlockBudget {
    v
}

fn _t15(v: pigeon_sdk::NetworkId) -> pigeon_proto::identity_records::NetworkId {
    v
}

fn _t16(v: pigeon_sdk::VerifiedOwnList) -> pigeon_core::own_list::VerifiedOwnList {
    v
}

fn _t17(v: pigeon_sdk::SizeClass) -> pigeon_core::payload::SizeClass {
    v
}

fn _t18(v: pigeon_sdk::RotationDelay) -> pigeon_core::rotation::RotationDelay {
    v
}

fn _t19(v: pigeon_sdk::RotationDelayError) -> pigeon_core::rotation::RotationDelayError {
    v
}

fn _t20(v: pigeon_sdk::error::GrantRefusal) -> pigeon_core::grants::gate::GrantRefusal {
    v
}

fn main() {}
