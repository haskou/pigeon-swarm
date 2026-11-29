// SPDX-License-Identifier: AGPL-3.0-only
//! The cap of the bundle itself (ADR 0014 section 2.8), checked at its exact
//! edge: the message cap of the request is looser than it, so only the
//! encoded length of the bundle decides.

use super::*;

/// A `PublishBundle` request whose bundle encodes to exactly `encoded_len`
/// bytes. The padding goes in `account_id`, so the bundle fails its own field
/// checks (`FieldLength`) only after the cap is checked.
fn request_with_bundle_of(encoded_len: usize) -> Vec<u8> {
    let mut message = bundle().to_wire().unwrap();
    let mut padding = 0;
    loop {
        message.account_id = vec![0xa0; padding];
        match message.encoded_len().cmp(&encoded_len) {
            std::cmp::Ordering::Less => padding += 1,
            std::cmp::Ordering::Equal => break,
            std::cmp::Ordering::Greater => panic!("no padding gives {encoded_len} bytes"),
        }
    }
    request_bytes(wire::directory_request::Body::PublishBundle(
        wire::PublishBundleRequest {
            bundle: Some(message),
        },
    ))
}

#[test]
fn a_bundle_of_exactly_the_cap_passes_the_cap_check() {
    let bytes = request_with_bundle_of(MAX_DEVICE_BUNDLE_BYTES);
    let error = DirectoryRequest::decode(&bytes).expect_err("the padded account id is not valid");
    // Past the cap, the bundle fails its own field rules.
    assert!(
        matches!(
            error,
            DirectoryWireError::Content(DirectoryEncodingError::FieldLength {
                field: DirectoryField::AccountId,
                ..
            })
        ),
        "{error:?}"
    );
}

#[test]
fn a_bundle_one_byte_over_the_cap_is_refused_as_too_large() {
    let bytes = request_with_bundle_of(MAX_DEVICE_BUNDLE_BYTES + 1);
    assert_eq!(
        DirectoryRequest::decode(&bytes),
        Err(DirectoryWireError::TooLarge {
            len: MAX_DEVICE_BUNDLE_BYTES + 1,
            max: MAX_DEVICE_BUNDLE_BYTES,
        })
    );
}
