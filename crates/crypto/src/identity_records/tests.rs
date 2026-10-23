// SPDX-License-Identifier: AGPL-3.0-only
//! The private steps of `identity_records`; the records themselves are tested
//! through the public API with real keys in `tests/identity_records*.rs`.

use super::*;

#[test]
fn a_newer_version_passes_and_an_equal_or_lower_one_is_refused() {
    assert_eq!(check_newer(1, None), Ok(()));
    assert_eq!(check_newer(0, None), Ok(()));
    assert_eq!(check_newer(5, Some(4)), Ok(()));
    assert_eq!(
        check_newer(4, Some(4)),
        Err(RecordError::NotNewer {
            received: 4,
            known: 4
        })
    );
    assert_eq!(
        check_newer(3, Some(4)),
        Err(RecordError::NotNewer {
            received: 3,
            known: 4
        })
    );
    assert_eq!(
        check_newer(u64::MAX, Some(u64::MAX)),
        Err(RecordError::NotNewer {
            received: u64::MAX,
            known: u64::MAX
        })
    );
}

#[test]
fn the_version_after_the_last_one_does_not_exist() {
    assert_eq!(next_version(0), Ok(1));
    assert_eq!(next_version(u64::MAX - 1), Ok(u64::MAX));
    assert_eq!(next_version(u64::MAX), Err(RecordError::VersionExhausted));
}

#[test]
fn a_pinned_key_change_keeps_its_own_error_and_every_other_failure_is_a_bad_signature() {
    let seed = crate::seed::Seed::from_provisioning(
        b"0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqr",
    )
    .expect("canonical");
    let other = crate::seed::Seed::from_provisioning(
        b"zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkjihgfedcba98",
    )
    .expect("canonical");
    let (identity, identity_pq) = (
        seed.identity().expect("key"),
        seed.identity_pq().expect("pq"),
    );
    let signer = RecordSigner::new(&identity, &identity_pq).expect("signer");
    let other_pq = other
        .identity_pq()
        .expect("pq")
        .public_key()
        .expect("public");
    let bytes = signer
        .profile(1, profile::ProfileContent::default())
        .expect("signed");
    let record = <wire_records::Profile as RecordCodec>::decode(&bytes).expect("decodes");
    assert_eq!(verify_decoded(&record, signer.keys(), None, None), Ok(()));
    assert_eq!(
        verify_decoded(&record, signer.keys(), Some(&other_pq), None),
        Err(RecordError::PinnedKeyChanged)
    );
    let mut wrong_keys = signer.keys().clone();
    wrong_keys.identity_pq = other_pq;
    assert_eq!(
        verify_decoded(&record, &wrong_keys, None, None),
        Err(RecordError::InvalidSignature)
    );
}
