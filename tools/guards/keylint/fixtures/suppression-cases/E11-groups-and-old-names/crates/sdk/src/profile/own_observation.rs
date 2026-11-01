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

    /// Groups and old names.
    #[expect( //~ SUPPRESSION R4
        clippy::all,
        reason = "a group"
    )]
    pub fn group_all(&self) -> u32 {
        1
    }

    #[expect( //~ SUPPRESSION R4
        clippy::style,
        reason = "a group"
    )]
    pub fn group_style(&self) -> u32 {
        2
    }

    #[allow( //~ SUPPRESSION R4
        warnings
    )]
    pub fn group_warnings(&self) -> u32 {
        3
    }

    /// The bare group names: rustc reads an unknown bare name `X` as `clippy::X` (SL-PS833 F1).
    #[allow( //~ SUPPRESSION R4
        renamed_and_removed_lints,
        style
    )]
    pub fn bare_style(&self) -> u32 {
        5
    }

    #[allow( //~ SUPPRESSION R4
        all
    )]
    pub fn bare_all(&self) -> u32 {
        6
    }

    #[expect( //~ SUPPRESSION R4
        style,
        reason = "a bare group"
    )]
    pub fn bare_expect_style(&self) -> u32 {
        8
    }

    #[expect( //~ SUPPRESSION R4
        clippy::disallowed_method,
        reason = "the old name"
    )]
    pub fn old_name(&self) -> u32 {
        4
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
