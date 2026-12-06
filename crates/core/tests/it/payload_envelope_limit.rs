// SPDX-License-Identifier: AGPL-3.0-only
//! The size limit of the payload envelope of `pigeon-proto` restates the
//! largest payload of the plain ratchet plaintext of `pigeon-core`, because
//! `proto` sits below `core` and cannot name it (ADR 0004). This test is the
//! pin: it fails when either number moves alone, so a plan that
//! `pigeon_proto::payload_envelope::check_plan` accepts never meets
//! `PaddingError::PayloadTooLarge` (ADR 0012 row V21, spec section 4.5).

use pigeon_core::padding::ratchet_header;
use pigeon_proto::payload_envelope::MAX_ENVELOPE_BYTES;

/// The largest payload of a plain ratchet plaintext, in bytes (spec section
/// 3.11, padding): the largest padded size minus the ratchet header.
const LARGEST_RATCHET_PAYLOAD_BYTES: usize = 258_032;

#[test]
fn the_payload_envelope_limit_equals_the_largest_padded_payload() {
    assert!(ratchet_header(LARGEST_RATCHET_PAYLOAD_BYTES).is_ok());
    assert!(ratchet_header(LARGEST_RATCHET_PAYLOAD_BYTES + 1).is_err());
    assert!(ratchet_header(MAX_ENVELOPE_BYTES).is_ok());
    assert!(ratchet_header(MAX_ENVELOPE_BYTES + 1).is_err());
}
