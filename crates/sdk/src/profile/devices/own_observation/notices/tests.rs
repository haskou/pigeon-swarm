// SPDX-License-Identifier: AGPL-3.0-only
//! The conversions of the notice types: every variant of a lower enum becomes its namesake (the
//! names are compared through `Debug`, so a pair swapped in the conversion fails), and an id of
//! the store comes back unchanged. What the notices mean is tested in `pigeon-crypto` and the
//! observation step.

use super::*;

const KINDS: [CryptoOwnDeviceNoticeKind; 6] = [
    CryptoOwnDeviceNoticeKind::DeviceAdded,
    CryptoOwnDeviceNoticeKind::DeviceAddedAndRemoved,
    CryptoOwnDeviceNoticeKind::SiblingRemoved,
    CryptoOwnDeviceNoticeKind::ThisDeviceRemoved,
    CryptoOwnDeviceNoticeKind::ThisDeviceDisplaced,
    CryptoOwnDeviceNoticeKind::ObservationFull,
];

#[test]
fn every_kind_of_the_lower_crate_becomes_the_kind_of_the_same_name() {
    for kind in KINDS {
        assert_eq!(
            format!("{:?}", OwnDeviceNoticeKind::from_crypto(kind)),
            format!("{kind:?}")
        );
    }
}

#[test]
fn every_answer_state_of_the_lower_crate_becomes_the_state_of_the_same_name() {
    for state in [
        CryptoNoticeAnswerState::Pending,
        CryptoNoticeAnswerState::Mine,
        CryptoNoticeAnswerState::NotMine,
    ] {
        assert_eq!(
            format!("{:?}", NoticeAnswerState::from_crypto(state)),
            format!("{state:?}")
        );
    }
}

#[test]
fn every_answer_becomes_the_lower_answer_of_the_same_name_and_the_state_it_leads_to() {
    for (answer, state) in [
        (NoticeAnswer::Mine, NoticeAnswerState::Mine),
        (NoticeAnswer::NotMine, NoticeAnswerState::NotMine),
    ] {
        let lower = answer.to_crypto();
        assert_eq!(format!("{lower:?}"), format!("{answer:?}"));
        assert_eq!(NoticeAnswerState::from_crypto(lower.state()), state);
    }
}

#[test]
fn a_change_id_of_the_store_comes_back_unchanged() {
    for number in [0, 1, u64::MAX] {
        let id = ChangeId::new(number);
        assert_eq!(id.get(), number);
        assert_eq!(id.to_store(), StoreChangeId::new(number));
        assert_eq!(ChangeId::from_store(StoreChangeId::new(number)), id);
    }
}

#[test]
fn a_notice_of_the_lower_crate_keeps_its_kind_and_its_key() {
    let key = pigeon_crypto::device_auth::DeviceAuthPublicKey::stand_in().unwrap();
    let device = pigeon_crypto::device::DeviceId::new(4).unwrap();
    let lower =
        CryptoOwnDeviceNotice::new(CryptoOwnDeviceNoticeKind::DeviceAdded, Some((device, key)))
            .unwrap();
    let notice = OwnDeviceNotice::from_crypto(&lower);
    assert_eq!(notice.kind(), OwnDeviceNoticeKind::DeviceAdded);
    let (id, named) = notice.key().unwrap();
    assert_eq!((id.to_crypto(), named.to_crypto()), (device, key));
    let full = OwnDeviceNotice::from_crypto(
        &CryptoOwnDeviceNotice::new(CryptoOwnDeviceNoticeKind::ObservationFull, None).unwrap(),
    );
    assert_eq!(full.kind(), OwnDeviceNoticeKind::ObservationFull);
    assert_eq!(full.key(), None);
}
