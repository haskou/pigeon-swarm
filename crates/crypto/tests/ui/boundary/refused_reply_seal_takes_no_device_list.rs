// SPDX-License-Identifier: AGPL-3.0-only
//! The refused linking reply (kind `0x02`) runs no R3 and takes no list (ADR
//! 0025 section 9.7): its seal takes the padded refused plaintext only, so a
//! `VerifiedDeviceList` passed to it does not compile (E0308).
use pigeon_crypto::identity_records::device_list::VerifiedDeviceList;
use pigeon_crypto::session::linking::responder::BoundProvisioning;

fn refuse_on_a_list(bound: &mut BoundProvisioning, carried: &VerifiedDeviceList) {
    let _ = bound.seal_refused_reply(carried);
}

fn main() {
    let _ = refuse_on_a_list;
}
