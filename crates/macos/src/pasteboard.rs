// SPDX-License-Identifier: AGPL-3.0-only
//! What macOS does when this program reads the general pasteboard without a
//! paste of the person: the setting `accessBehavior` of `NSPasteboard` (macOS
//! 15.4 and later). The leaf says what the system answered and decides nothing;
//! it reads no content of the pasteboard. On macOS the function is
//! `access_behavior`.

/// The answer to one question about the setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessBehavior {
    /// The setting of a program that never caused a question. Apple documents
    /// it as: the system asks the person.
    Default,
    /// The system asks the person before each read.
    Ask,
    /// The system allows each read and asks nobody.
    AlwaysAllow,
    /// The system refuses each read and asks nobody.
    AlwaysDeny,
    /// A number that this crate does not know.
    Unknown,
    /// There is nothing to ask: `AppKit` is not loaded, this macOS has no such
    /// setting, or the system gave no general pasteboard.
    Missing,
}

impl AccessBehavior {
    /// The meaning of a number of `NSPasteboardAccessBehavior`
    /// (`NSPasteboard.h`).
    #[must_use]
    pub const fn from_number(number: isize) -> Self {
        match number {
            0 => Self::Default,
            1 => Self::Ask,
            2 => Self::AlwaysAllow,
            3 => Self::AlwaysDeny,
            _ => Self::Unknown,
        }
    }
}

#[cfg(target_os = "macos")]
pub use crate::sys::pasteboard::access_behavior;

#[cfg(test)]
mod tests {
    use super::AccessBehavior;

    #[test]
    fn each_number_of_the_system_has_its_own_meaning() {
        for (number, meaning) in [
            (0, AccessBehavior::Default),
            (1, AccessBehavior::Ask),
            (2, AccessBehavior::AlwaysAllow),
            (3, AccessBehavior::AlwaysDeny),
        ] {
            assert_eq!(AccessBehavior::from_number(number), meaning, "{number}");
        }
    }

    #[test]
    fn every_other_number_is_unknown() {
        // The last two are "always allow" when only their low bits are read.
        for number in [4, -1, isize::MAX, isize::MIN, 0x102, 0x1_0002] {
            assert_eq!(
                AccessBehavior::from_number(number),
                AccessBehavior::Unknown,
                "{number}"
            );
        }
    }
}
