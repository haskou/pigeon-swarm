// SPDX-License-Identifier: AGPL-3.0-only
//! The keys of the texts about a change of the devices of the account.

/// This device was removed from the account.
pub mod this_device {
    use crate::text::key::group;

    group! {
        REMOVED_TEXT = "notices-removed-text";
        READ = "notices-removed-read";
    }
}

/// What such a change says about the recovery seed.
pub mod seed {
    use crate::text::key::group;

    group! {
        LINE = "notices-seed-line";
    }
}

/// The keys of every group of this file.
pub const GROUPS: &[&[crate::text::KeyInfo]] = &[this_device::ALL, seed::ALL];
