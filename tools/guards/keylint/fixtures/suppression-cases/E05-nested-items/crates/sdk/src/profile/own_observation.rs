// SPDX-License-Identifier: AGPL-3.0-only
//! The reviewed keep observation of the fixture: one pinned statement.

use crate::signer::{Signer, observe_kept};

/// A profile.
pub struct Profile {
    signer: Signer,
}

impl Profile {
    /// A profile.
    pub fn new() -> Self {
        Self { signer: Signer }
    }

    /// The one pinned site.
    pub fn observe(&self) -> u32 {
        let before = 1;
        #[expect(
            clippy::disallowed_methods,
            reason = "reviewed site: the fixture keep observation"
        )]
        let kept = observe_kept(&self.signer);
        fn helper(signer: &Signer) -> u32 {
            #[expect( //~ SUPPRESSION R1
                clippy::disallowed_methods,
                reason = "a nested function inside the reviewed one"
            )]
            let nested = observe_kept(signer);
            nested
        }
        #[expect( //~ SUPPRESSION R3
            clippy::disallowed_methods,
            reason = "a nested const"
        )]
        const NESTED: u32 = 1;
        #[expect( //~ SUPPRESSION R3
            clippy::disallowed_methods,
            reason = "a nested static"
        )]
        static NESTED_STATIC: u32 = 2;
        kept + before + helper(&self.signer) + NESTED + NESTED_STATIC
    }

    /// No suppression here.
    pub fn plain(&self) -> u32 {
        7
    }
}

impl Default for Profile {
    fn default() -> Self {
        Self::new()
    }
}
