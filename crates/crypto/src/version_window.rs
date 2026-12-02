// SPDX-License-Identifier: AGPL-3.0-only
//! The one version rule of the local wraps, the history header and the store
//! key file (ADR 0012 AG3 and AG4): a version byte below the reader's floor or
//! above the newest version is refused, the floor first. Each format keeps its
//! own floor and newest values and its own typed errors, and checks through
//! [`VersionWindow::check`].

use crate::error::LocalProtectionError;

/// The versions `[floor, newest]` one reader accepts. Not secret.
///
/// A window exists only through [`VersionWindow::new`], whose const bounds
/// refuse at compile time a floor of 0 (the reserved value) and a floor above
/// the newest version (it would refuse what the writer writes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VersionWindow {
    floor: u8,
    newest: u8,
}

impl VersionWindow {
    /// The window `[FLOOR, NEWEST]`; a bad window does not compile.
    #[must_use]
    pub const fn new<const FLOOR: u8, const NEWEST: u8>() -> Self {
        const { assert!(1 <= FLOOR && FLOOR <= NEWEST) };
        Self {
            floor: FLOOR,
            newest: NEWEST,
        }
    }

    /// `Ok` for a version inside the window; `below_floor` for one under the
    /// floor (checked first), `unknown` for one above the newest version.
    ///
    /// # Errors
    /// `below_floor` or `unknown`, as above.
    pub fn check<E>(self, version: u8, below_floor: E, unknown: E) -> Result<(), E> {
        if version < self.floor {
            Err(below_floor)
        } else if version > self.newest {
            Err(unknown)
        } else {
            Ok(())
        }
    }

    /// [`VersionWindow::check`] with the two refusals of the local wraps
    /// ([`LocalProtectionError::FormatVersionBelowFloor`] and
    /// [`LocalProtectionError::FormatVersionUnknown`]).
    pub(crate) fn check_wrap(self, version: u8) -> Result<(), LocalProtectionError> {
        self.check(
            version,
            LocalProtectionError::FormatVersionBelowFloor,
            LocalProtectionError::FormatVersionUnknown,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A window whose floor is not 1 and whose newest is not its floor, so
    /// each bound is told apart from the other and from a constant.
    const WINDOW: VersionWindow = VersionWindow::new::<2, 3>();

    #[test]
    fn a_version_below_the_floor_is_below_one_above_the_newest_is_unknown() {
        for (version, expected) in [
            (0, Err("below")),
            (1, Err("below")),
            (2, Ok(())),
            (3, Ok(())),
            (4, Err("unknown")),
            (255, Err("unknown")),
        ] {
            assert_eq!(
                WINDOW.check(version, "below", "unknown"),
                expected,
                "{version}"
            );
        }
    }

    #[test]
    fn the_wrap_check_maps_each_side_to_its_own_error() {
        assert_eq!(
            WINDOW.check_wrap(1),
            Err(LocalProtectionError::FormatVersionBelowFloor)
        );
        assert_eq!(WINDOW.check_wrap(2), Ok(()));
        assert_eq!(
            WINDOW.check_wrap(4),
            Err(LocalProtectionError::FormatVersionUnknown)
        );
    }
}
