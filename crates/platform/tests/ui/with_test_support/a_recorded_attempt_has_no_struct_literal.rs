// SPDX-License-Identifier: AGPL-3.0-only
//! Only the durable write of an attempt list mints a recorded attempt (PS-966 H2,
//! PS-967 T1).
//! The copy for a build with `test-support` on: the help also names the test
//! mint. Its twin in `product/` (card PS-976).
use pigeon_platform::keystore::RecordedAttempt;

fn main() {
    let _attempt = RecordedAttempt {};
}
