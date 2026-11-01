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
        kept + before
    }

    /// Same reason text, another function.
    pub fn observe_twin(&self) -> u32 {
        let before = 1;
        #[expect( //~ SUPPRESSION R1
            clippy::disallowed_methods,
            reason = "reviewed site: the fixture keep observation"
        )]
        let kept = observe_kept(&self.signer);
        kept + before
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
