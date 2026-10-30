// SPDX-License-Identifier: AGPL-3.0-only
//! A dependency whose clock type lives in a private module.

mod imp {
    pub struct Clock;

    impl Clock {
        pub fn now() -> std::time::Instant {
            std::time::Instant::now()
        }
    }
}

pub(crate) mod hidden {
    pub struct Hidden;

    impl Hidden {
        pub fn open() {}
    }
}

/// A public name for the private clock.
pub type Alias = imp::Clock;
/// A public name for the `pub(crate)` module type.
pub type HiddenAlias = hidden::Hidden;

/// A trait whose associated type is the private clock.
pub trait Source {
    /// The type that leaks.
    type Assoc;
}

/// An implementor of [`Source`].
pub struct Public;

impl Source for Public {
    type Assoc = imp::Clock;
}
