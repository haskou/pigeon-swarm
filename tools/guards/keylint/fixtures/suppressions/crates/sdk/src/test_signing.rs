// SPDX-License-Identifier: AGPL-3.0-only
//! A test-only module with a pinned site: counted through the library compiled with `--test`.

use crate::pigeon_macros;
use crate::signer::Signer;

pub(crate) fn sign(signer: &Signer) -> u32 {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed site: the signer of the unit tests"
    )]
    let list = pigeon_macros::device_list(signer);
    list
}

#[test]
fn signing_gives_the_list() {
    assert_eq!(sign(&Signer), 2);
}
