// SPDX-License-Identifier: AGPL-3.0-only
//! The crate every dependent of the subset fixture uses: its library is clean, its macros are not. Each
//! macro builds a suppression of a guarded lint at its call site, which the driver refuses there.

/// A value behind a suppression of a guarded lint that no row allows.
#[macro_export]
macro_rules! suppressed {
    ($value:expr) => {{
        #[allow(clippy::disallowed_methods)]
        let value = $value;
        value
    }};
}

/// The same suppression under the feature `test-support`.
#[cfg(feature = "test-support")]
#[macro_export]
macro_rules! suppressed_with_test_support {
    ($value:expr) => {{
        #[allow(clippy::disallowed_methods)]
        let value = $value;
        value
    }};
}

/// The plain value without the feature `test-support`.
#[cfg(not(feature = "test-support"))]
#[macro_export]
macro_rules! suppressed_with_test_support {
    ($value:expr) => {
        $value
    };
}
