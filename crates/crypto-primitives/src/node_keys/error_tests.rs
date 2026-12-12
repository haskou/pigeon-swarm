// SPDX-License-Identifier: AGPL-3.0-only
//! The refusals of the node key blocks are typed and say what failed: a body
//! that fails its tag is a tag failure (ADR 0031 section 5.2), whatever was
//! changed, never an internal error, and each error prints its own sentence.

use super::{AllZeroKey, OpenError, OperatorKey};

/// The AAD of a public file of `kind`: label ‖ version 1 ‖ kind ‖ n = 0.
fn aad(kind: u8) -> Vec<u8> {
    [&b"pigeon.node.sealed-key.v1"[..], &[0x01, kind, 0x00]].concat()
}

/// A changed tag, another operator key and another AAD each give
/// [`OpenError::TagMismatch`] from both openers; the unchanged body opens.
#[test]
fn a_body_that_fails_its_tag_is_a_tag_mismatch() {
    let key = OperatorKey::from_file_bytes(&[0x40; 32]).expect("a non-zero key");
    let other = OperatorKey::from_file_bytes(&[0x41; 32]).expect("a non-zero key");
    let (own_aad, other_aad) = (aad(0x02), aad(0x01));
    let body = key
        .seal_new_node_secret(&own_aad, &[0; 16], &[])
        .expect("the shape of a public node secret");
    let mut changed_tag = body;
    changed_tag[59] ^= 1;
    let cases: [(&str, &OperatorKey, &[u8], [u8; 60]); 3] = [
        ("tag", &key, &own_aad, changed_tag),
        ("key", &other, &own_aad, body),
        ("aad", &key, &other_aad, body),
    ];
    let mut out = [0_u8; 32];
    for (case, opener, aad, case_body) in cases {
        assert_eq!(
            opener.open_node_secret(aad, &case_body).err(),
            Some(OpenError::TagMismatch),
            "{case}"
        );
        assert_eq!(
            opener.open_identity_seed_into(aad, &case_body, &mut out),
            Err(OpenError::TagMismatch),
            "{case}"
        );
    }
    assert_eq!(
        key.open_identity_seed_into(&own_aad, &body, &mut out),
        Ok(())
    );
}

/// Each error prints a sentence of its own, with no byte of a key or a body.
#[test]
fn every_error_says_what_failed() {
    assert_eq!(AllZeroKey.to_string(), "the operator key is all zero");
    assert_eq!(
        OpenError::TagMismatch.to_string(),
        "the sealed node key does not authenticate"
    );
    assert_eq!(
        OpenError::Internal.to_string(),
        "an internal step of the node key open failed"
    );
}
