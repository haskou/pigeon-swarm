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

fn _t21(v: pigeon_sdk::error::AlreadyDisplayedCause) -> pigeon_crypto::error::AlreadyDisplayed {
    v
}

fn _t22(v: pigeon_sdk::error::ConfirmCause) -> pigeon_crypto::error::ConfirmError {
    v
}

fn _t23(v: pigeon_sdk::error::CoreCause) -> pigeon_core::error::CoreError {
    v
}

fn _t24(v: pigeon_sdk::error::CryptoCause) -> pigeon_crypto::error::CryptoError {
    v
}

fn _t25(
    v: pigeon_sdk::error::LinkingBundleCause,
) -> pigeon_crypto::identity_records::linking_bundle::error::LinkingBundleError {
    v
}

fn _t26(v: pigeon_sdk::error::PasswordCause) -> pigeon_crypto::error::PasswordError {
    v
}

fn _t27(v: pigeon_sdk::error::PeerBundleCause) -> pigeon_crypto::error::DirectoryError {
    v
}

fn _t28(v: pigeon_sdk::RecordKind) -> pigeon_proto::directory::RecordKind {
    v
}

fn _t29(v: pigeon_sdk::error::ProtectionCause) -> pigeon_crypto::error::LocalProtectionError {
    v
}

fn _t30(
    v: pigeon_sdk::error::ProvisioningCause,
) -> pigeon_crypto::session::linking::error::ProvisioningError {
    v
}

fn _t31(v: pigeon_sdk::error::RecordCause) -> pigeon_crypto::error::RecordError {
    v
}

fn _t32(v: pigeon_sdk::error::RegistrationCause) -> pigeon_crypto::error::MailboxRegistrationError {
    v
}

fn _t33(v: pigeon_sdk::error::SeedCause) -> pigeon_crypto::error::SeedError {
    v
}

fn _t34(v: pigeon_sdk::error::StoreCause) -> pigeon_store::error::StoreError {
    v
}

fn _t35(v: pigeon_sdk::error::IdentityKeyCause) -> pigeon_crypto::error::IdentityKeyError {
    v
}

fn _t36(v: pigeon_sdk::error::KdfCause) -> pigeon_crypto::kdf::KdfError {
    v
}

fn _t37(
    v: pigeon_sdk::error::RecordEncodingCause,
) -> pigeon_proto::identity_records::RecordEncodingError {
    v
}

fn _t38(v: pigeon_sdk::AccountId) -> pigeon_crypto::account::AccountId {
    v
}

fn _t39(v: pigeon_sdk::IdentityPublicKey) -> pigeon_crypto::identity::IdentityPublicKey {
    v
}

fn _t40(v: pigeon_sdk::IdentityPqPublicKey) -> pigeon_crypto::identity_pq::IdentityPqPublicKey {
    v
}

fn _t41(v: pigeon_sdk::AccountKeys) -> pigeon_crypto::identity_records::AccountKeys {
    v
}

fn _t42(
    v: pigeon_sdk::LinkingTemporaryId,
) -> pigeon_crypto::identity_records::linking_bundle::temporary_id::LinkingTemporaryId {
    v
}

fn _t43(
    v: pigeon_sdk::VerifiedIdentityDoc,
) -> pigeon_crypto::identity_records::identity_doc::VerifiedIdentityDoc {
    v
}

fn _t44(
    v: pigeon_sdk::VerifiedDeviceList,
) -> pigeon_crypto::identity_records::device_list::VerifiedDeviceList {
    v
}

fn _t45(v: pigeon_sdk::DeviceSet) -> pigeon_crypto::identity_records::device_list::DeviceSet {
    v
}

fn _t46(v: pigeon_sdk::RemoteDevice) -> pigeon_crypto::identity_records::device_list::RemoteDevice {
    v
}

fn main() {}
