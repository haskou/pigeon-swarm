// SPDX-License-Identifier: AGPL-3.0-only
//! Fixture: an `allow` built by a macro is refused.

/// Wraps an item in an `allow` of both lints.
macro_rules! quiet {
    ($item:item) => {
        #[allow(clippy::disallowed_methods, clippy::disallowed_types)]
        $item
    };
}

quiet! {
    /// A banned method call.
    pub fn method() -> u32 {
        std::process::id()
    }
}

quiet! {
    /// A banned type.
    pub fn kind() -> std::collections::HashSet<u8> {
        std::collections::HashSet::new()
    }
}
