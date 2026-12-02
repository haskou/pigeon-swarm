// SPDX-License-Identifier: AGPL-3.0-only
//! Records of the tests with one bit of one signature flipped: the one place that
//! breaks a signature, so a test that needs a record that does not verify takes
//! it from here.

use pigeon_proto::identity_records::{DeviceList, IdentityDoc, RecordSignature, Signed};

/// Which of the two signatures of a record a test breaks.
#[derive(Clone, Copy)]
pub(crate) enum Part {
    /// The classical signature.
    Classical,
    /// The post-quantum signature.
    PostQuantum,
}

/// Both parts, for a test that breaks each in turn.
pub(crate) const BOTH_PARTS: [Part; 2] = [Part::Classical, Part::PostQuantum];

/// `signature` with one bit of one of its two signatures flipped.
pub(crate) fn broken(signature: &RecordSignature, part: Part) -> RecordSignature {
    let mut classical = *signature.classical();
    let mut post_quantum = Box::new(*signature.post_quantum());
    match part {
        Part::Classical => classical[0] ^= 1,
        Part::PostQuantum => post_quantum[0] ^= 1,
    }
    RecordSignature::new(classical, post_quantum)
}

/// `record` with one bit of one signature flipped.
pub(crate) fn identity_doc_with_broken(record: &[u8], part: Part) -> Vec<u8> {
    let mut signed = Signed::<IdentityDoc>::decode(record).unwrap();
    signed.signature = broken(&signed.signature, part);
    signed.encode().unwrap()
}

/// `record` with one bit of one signature flipped.
pub(crate) fn device_list_with_broken(record: &[u8], part: Part) -> Vec<u8> {
    let mut signed = Signed::<DeviceList>::decode(record).unwrap();
    signed.signature = broken(&signed.signature, part);
    signed.encode().unwrap()
}
