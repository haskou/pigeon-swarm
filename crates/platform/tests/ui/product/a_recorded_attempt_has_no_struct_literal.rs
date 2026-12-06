// SPDX-License-Identifier: AGPL-3.0-only
//! Only the durable write of an attempt list mints a recorded attempt: there is
//! no struct literal.
//! The copy for a product build (`test-support` off): the help names only the
//! constructors a product build has. Its twin in `with_test_support/`.
use pigeon_platform::keystore::RecordedAttempt;

fn main() {
    let _attempt = RecordedAttempt {};
}
