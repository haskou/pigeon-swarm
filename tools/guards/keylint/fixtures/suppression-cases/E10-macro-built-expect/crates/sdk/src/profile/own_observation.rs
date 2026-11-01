// SPDX-License-Identifier: AGPL-3.0-only
//! The reviewed keep observation of the fixture: one pinned statement.

use crate::signer::{Signer, observe_kept};

macro_rules! observed {
    ($e:expr) => {{
        #[expect(clippy::disallowed_methods, reason = "built by a local macro")]
        let k = $e;
        k
    }};
}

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

    /// A site built by a local macro.
    pub fn via_macro(&self) -> u32 {
        observed!(observe_kept(&self.signer)) //~ SUPPRESSION R5
    }

    /// A site built by a macro of another workspace crate.
    pub fn via_other_crate(&self) -> u32 {
        pigeon_macros::quiet! { //~ SUPPRESSION R5
            fn inner_fn() -> u32 {
                1
            }
        }
        inner_fn()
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
