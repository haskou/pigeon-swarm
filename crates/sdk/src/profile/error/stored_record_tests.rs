// SPDX-License-Identifier: AGPL-3.0-only
//! The one malformed-record error of the profile: each record kind names itself
//! in the message, and a refusal of the layout reader of `pigeon_core::record`
//! becomes the error of the kind that asked.

use pigeon_core::record::LayoutError;

use super::{ProfileError, StoredRecord};

const KINDS: [(StoredRecord, &str); 9] = [
    (StoredRecord::DeviceId, "the stored device id is malformed"),
    (
        StoredRecord::RecoveryMark,
        "the record that marks a profile made by a recovery is malformed",
    ),
    (
        StoredRecord::PendingPublication,
        "the record of the publication in progress is malformed",
    ),
    (
        StoredRecord::SignedFloor,
        "the record of the highest bundle and batch this device signed is malformed",
    ),
    (
        StoredRecord::FirstRefusal,
        "the record of the first refusal of the publication in progress is malformed",
    ),
    (
        StoredRecord::RetiredPrekeys,
        "the record of the retired one-time prekeys is malformed",
    ),
    (
        StoredRecord::ListingVersion,
        "the record of the listing that listed this device is malformed",
    ),
    (
        StoredRecord::CustodyLedger,
        "the custody ledger of the one-time prekeys is malformed",
    ),
    (
        StoredRecord::RotationRecord,
        "the record of the last static prekey rotation is malformed",
    ),
];

#[test]
fn each_kind_of_record_names_itself_in_the_message() {
    for (kind, message) in KINDS {
        assert_eq!(kind.malformed().to_string(), message, "{kind:?}");
    }
}

#[test]
fn the_malformed_error_carries_the_kind_that_made_it() {
    for (kind, _) in KINDS {
        assert!(
            matches!(kind.malformed(), ProfileError::StoredRecordMalformed(of) if of == kind),
            "{kind:?}"
        );
    }
}

#[test]
fn every_refusal_of_the_layout_reader_is_the_error_of_the_kind_that_asked() {
    for (kind, _) in KINDS {
        for refusal in [
            LayoutError::WrongFormat,
            LayoutError::WrongLength,
            LayoutError::NonCanonical,
        ] {
            assert!(
                matches!(
                    kind.refusing()(refusal),
                    ProfileError::StoredRecordMalformed(of) if of == kind
                ),
                "{kind:?} {refusal:?}"
            );
        }
    }
}
