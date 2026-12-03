// SPDX-License-Identifier: AGPL-3.0-only
//! The two secret holders of the provisioning port:
//! the registered write grants and the rounds that keep the first accepted
//! provisioning copy and print nothing. The compiler answers, not a reading of
//! the source: an implementation in any module or crate shows here.

use super::{RegisteredGrants, SdkRounds};
use crate::test_type_probes::assert_no_copy_or_print;

#[test]
fn the_secret_holders_of_the_provisioning_port_implement_no_copy_or_print() {
    assert_no_copy_or_print!(RegisteredGrants, SdkRounds);
}
