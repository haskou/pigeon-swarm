// SPDX-License-Identifier: AGPL-3.0-only
//! The size limit of the payload envelope of `pigeon-proto` restates the
//! largest payload of the plain ratchet plaintext of `pigeon-core`, because
//! `proto` sits below `core` and cannot name it (ADR 0004). This test is the
//! pin: it fails when either number moves alone, so a plan that
//! `pigeon_proto::payload_envelope::check_plan` accepts never meets
//! `PaddingError::PayloadTooLarge` (ADR 0012 row V21, spec section 4.5).

use pigeon_core::padding::{MAX_RATCHET_PAYLOAD_BYTES, ratchet_header};
use pigeon_proto::payload_envelope::MAX_ENVELOPE_BYTES;

#[test]
fn the_payload_envelope_limit_equals_the_largest_padded_payload() {
    assert_eq!(MAX_ENVELOPE_BYTES, MAX_RATCHET_PAYLOAD_BYTES);
    assert_eq!(MAX_ENVELOPE_BYTES, 258_032);
    assert!(ratchet_header(MAX_ENVELOPE_BYTES).is_ok());
    assert!(ratchet_header(MAX_ENVELOPE_BYTES + 1).is_err());
}
