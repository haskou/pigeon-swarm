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

    /// An allow.
    pub fn allowed(&self) -> u32 {
        #[allow( //~ SUPPRESSION R4
            clippy::disallowed_methods,
            reason = "allow instead of expect"
        )]
        let kept = observe_kept(&self.signer);
        kept
    }

    /// A warn.
    pub fn warned(&self) -> u32 {
        #[warn( //~ SUPPRESSION R4
            clippy::disallowed_methods,
            reason = "warn instead of expect"
        )]
        let kept = observe_kept(&self.signer);
        kept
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
