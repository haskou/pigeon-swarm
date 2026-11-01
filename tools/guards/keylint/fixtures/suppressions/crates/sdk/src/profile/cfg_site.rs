// SPDX-License-Identifier: AGPL-3.0-only
//! A site that only the unit tests compile: `cfg_attr(test, ...)` is counted through the test unit.

use crate::signer::Signer;

/// A function with a site that exists only under `cfg(test)`.
pub fn only_in_tests(signer: &Signer) -> u32 {
    #[cfg_attr(
        test,
        expect(
            clippy::disallowed_methods,
            reason = "reviewed site: seen only by the test unit"
        )
    )]
    let list = signer.device_list();
    list
}
