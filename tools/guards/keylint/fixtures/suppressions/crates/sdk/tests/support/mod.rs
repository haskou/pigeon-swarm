// SPDX-License-Identifier: AGPL-3.0-only
//! Compiled into every integration test that declares `mod support;`.

use pigeon_sdk::signer::Signer;

/// Signs.
pub fn signed(signer: &Signer) -> u32 {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed site: the test helper"
    )]
    let list = signer.device_list();
    list
}
