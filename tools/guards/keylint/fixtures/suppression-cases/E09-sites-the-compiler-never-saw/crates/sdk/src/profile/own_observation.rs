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

    /// Behind `cfg(windows)`.
    #[cfg(windows)]
    pub fn windows_only(&self) -> u32 {
        #[expect(
            clippy::disallowed_methods,
            reason = "never compiled on this host"
        )]
        let kept = observe_kept(&self.signer);
        kept
    }

    /// Behind `cfg_attr(any(), ...)`.
    pub fn never(&self) -> u32 {
        #[cfg_attr(
            any(),
            expect(clippy::disallowed_methods, reason = "a cfg_attr that never applies")
        )]
        let kept = observe_kept(&self.signer);
        kept
    }

    /// Behind `cfg(target_arch = "wasm32")`.
    #[cfg(target_arch = "wasm32")]
    pub fn wasm_only(&self) -> u32 {
        #[expect(
            clippy::disallowed_methods,
            reason = "compiled by the wasm run only"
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
