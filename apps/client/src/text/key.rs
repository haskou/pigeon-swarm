// SPDX-License-Identifier: AGPL-3.0-only
//! Typed message keys.
//!
//! A [`Key`] is a constant that holds the id of a message and, in its type, the
//! argument set the message takes. Only this module's macro makes one, so an
//! unknown key is a name that does not exist, and a call with a wrong value
//! does not compile. The same macro lists every key it declares, so the test
//! that compares the message files with the keys cannot miss one.

use std::fmt;
use std::marker::PhantomData;

use super::arguments::{Arguments, Declared};

/// The id of a message, typed by the argument set `A` the message takes.
pub struct Key<A> {
    id: &'static str,
    shape: PhantomData<fn() -> A>,
}

impl<A> Key<A> {
    /// The key of the message `id`. Only the macro of this module calls it.
    pub(in crate::text) const fn new(id: &'static str) -> Self {
        Self {
            id,
            shape: PhantomData,
        }
    }

    /// The id of the message in the message files.
    #[must_use]
    pub const fn id(self) -> &'static str {
        self.id
    }
}

impl<A> Clone for Key<A> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<A> Copy for Key<A> {}

impl<A> PartialEq for Key<A> {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}

impl<A> Eq for Key<A> {}

impl<A> fmt::Debug for Key<A> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_tuple("Key").field(&self.id).finish()
    }
}

/// What the catalogue check needs of a key: its id and the values it takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyInfo {
    /// The id of the message.
    pub id: &'static str,
    /// The values its argument set declares.
    pub declared: &'static [Declared],
}

impl KeyInfo {
    /// The description of the key `id` of the argument set `A`.
    #[must_use]
    pub const fn of<A: Arguments>(id: &'static str) -> Self {
        Self {
            id,
            declared: A::DECLARED,
        }
    }
}

/// The argument set of a key declaration: the shape of
/// [`arguments`](super::arguments) it names, or `NoArgs` when it names none.
macro_rules! shape_of {
    () => {
        $crate::text::arguments::NoArgs
    };
    ($shape:ident) => {
        $crate::text::arguments::$shape
    };
}

/// Declares the keys of one group, inside the module of the group, and the
/// list of them.
///
/// Each line is `NAME = "id";` for a message with no value, or
/// `NAME(Shape) = "id";` for one that takes the values of the shape `Shape`
/// of [`arguments`](super::arguments). `ALL` lists every key of the call.
macro_rules! group {
    ( $( $name:ident $( ($shape:ident) )? = $id:literal; )* ) => {
        $(
            #[doc = concat!("The message `", $id, "`.")]
            pub const $name: $crate::text::key::Key<$crate::text::key::shape_of!($($shape)?)> =
                $crate::text::key::Key::new($id);
        )*

        /// Every key of this group, with the values each takes.
        pub const ALL: &[$crate::text::key::KeyInfo] = &[
            $(
                $crate::text::key::KeyInfo::of::<$crate::text::key::shape_of!($($shape)?)>($id),
            )*
        ];
    };
}

pub(in crate::text) use {group, shape_of};
