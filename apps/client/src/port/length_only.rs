// SPDX-License-Identifier: AGPL-3.0-only
//! The texts whose `Debug` prints their length and never the text, so a stray
//! `{:?}` writes no name and no message into a log.

/// The `Debug` of `$name`, a struct with one text: how many bytes it has.
macro_rules! length_only {
    ($name:ident) => {
        impl std::fmt::Debug for $name {
            fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter
                    .debug_struct(stringify!($name))
                    .field("bytes", &self.0.len())
                    .finish()
            }
        }
    };
}

/// A text as it was typed, pasted or received. The client never reads it beyond
/// its length in `Debug`.
macro_rules! typed_text {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, PartialEq, Eq)]
        pub struct $name(String);

        impl $name {
            /// The text as typed or pasted.
            #[must_use]
            pub const fn new(text: String) -> Self {
                Self(text)
            }

            /// The text.
            #[must_use]
            pub fn as_text(&self) -> &str {
                &self.0
            }
        }

        length_only!($name);
    };
}

pub(crate) use {length_only, typed_text};
