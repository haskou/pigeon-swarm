// SPDX-License-Identifier: AGPL-3.0-only
//! What may cross the channel of the owned handle, and how each type says so (ADR 0028 section
//! 2.9).
//!
//! A payload type crosses only through a [`Slot`], and a [`Slot`] holds only a [`Wire`] type. A type
//! becomes `Wire` through one of two macros: `wire_public!` asserts it has `Debug`, `wire_secret!`
//! asserts it has neither `Debug` nor `Display`. The type's own derives decide, so a class can
//! never disagree with them. Never `Wire`: key types, `Profile`, `Messenger`, `Receiver`,
//! `AcceptedReply`, `RotationGrantMessage`, every write grant, `LinkingOffer`, `ConfirmedOffer`,
//! `UserAuthorization`, `PendingLinking`, `LinkedDevice`, `StepFour`, `DeviceAccount`,
//! `LinkingCode`, `PermittedSigner`, `DeviceSigner`, `IntroSigner` and `SendPermit`.
//! `Password` (the crypto type) is never `Wire`; `GatePassword` is `wire_secret`, spent by one
//! `LinkSend`, one `ChangePassword` or one deletion of the profile, and `NewPassword` is
//! `wire_secret`, spent by one `ChangePassword`.
//!
//! The enum of the commands is written only by the `commands!` macro below, which classes every
//! field and every answer.
//!
//! This file names no other type of the crate, so a compile-fail case can include it with `#[path]`
//! inside a `mod handle`. The macros are private on purpose: a case that calls them through
//! `pigeon_sdk` fails with E0433 and tests nothing.

/// The seal of [`Wire`]: nothing outside the two macros implements it.
pub(crate) mod seal {
    /// Implemented by `wire_public!` and `wire_secret!` and by the wrappers below.
    pub trait Sealed {}

    /// Implemented by `commands!` for the enum it writes, and by nothing else.
    pub trait SealedGroup {}
}

/// An enum that `commands!` wrote: the only type a `groups` block accepts, so a hand-written enum
/// with an unclassed field cannot sit inside the closed set of commands.
pub(crate) trait CommandGroup: seal::SealedGroup {}

/// A type that may be sent over the channel of the handle, classed by one of the two macros.
pub(crate) trait Wire: seal::Sealed + Send + 'static {}

/// A field of a command or of a reply: only a classed type fits in it.
pub(crate) struct Slot<T: Wire>(T);

impl<T: Wire> Slot<T> {
    /// Puts `value` in a slot.
    pub(crate) const fn new(value: T) -> Self {
        Self(value)
    }

    /// The value of the slot.
    pub(crate) fn into_inner(self) -> T {
        self.0
    }
}

/// Classes `$type` as public: it has `Debug`, and holds no secret.
macro_rules! wire_public {
    ($type:ty) => {
        const _: fn() = || {
            fn has_debug<T: ?Sized + core::fmt::Debug>() {}
            has_debug::<$type>();
        };
        impl $crate::handle::wire::seal::Sealed for $type {}
        impl $crate::handle::wire::Wire for $type {}
    };
}

/// Classes `$type` as secret: it has neither `Debug` nor `Display`, so no log line prints it. The
/// assertion is the ambiguity trick: two blanket impls overlap, and the call is ambiguous only when
/// the type has `Debug` or `Display`.
macro_rules! wire_secret {
    ($type:ty) => {
        const _: fn() = || {
            trait AmbiguousIfPrintable<Marker> {
                fn assert_not_printable() {}
            }
            impl<T: ?Sized> AmbiguousIfPrintable<()> for T {}
            struct HasDebug;
            impl<T: ?Sized + core::fmt::Debug> AmbiguousIfPrintable<HasDebug> for T {}
            struct HasDisplay;
            impl<T: ?Sized + core::fmt::Display> AmbiguousIfPrintable<HasDisplay> for T {}
            let _ = <$type as AmbiguousIfPrintable<_>>::assert_not_printable;
        };
        impl $crate::handle::wire::seal::Sealed for $type {}
        impl $crate::handle::wire::Wire for $type {}
    };
}

/// The only definition of a command enum: each variant lists its fields as `name: Type` and its
/// answer as `-> Type`, and the macro writes `Slot<Type>` for every field and `Reply<Type>` for the
/// answer. A raw field cannot be written, so the rule "every field is a `Slot`" holds for every
/// variant. `Reply` is the name the caller has in scope: a wrapper
/// over a channel whose value is `Wire` (it is named here only as the macro writes it). A `groups`
/// block adds variants that hold the enum of another group of commands: the macro asserts that each
/// is a [`CommandGroup`], which only `commands!` implements, so the rule holds for them too
/// (compile-fail case `command_group_that_is_not_a_command_enum`).
macro_rules! commands {
    (
        $(#[$meta:meta])*
        $vis:vis enum $name:ident {
            $( $variant:ident { $($field:ident : $type:ty),* $(,)? } -> $answer:ty ),* $(,)?
        }
        $( groups { $( $group:ident($inner:ty) ),* $(,)? } )?
    ) => {
        $(#[$meta])*
        $vis enum $name {
            $(
                $variant {
                    $($field: $crate::handle::wire::Slot<$type>,)*
                    reply: Reply<$answer>,
                },
            )*
            $( $( $group($inner), )* )?
        }
        impl $crate::handle::wire::seal::SealedGroup for $name {}
        impl $crate::handle::wire::CommandGroup for $name {}
        $( $(
            const _: fn() = || {
                fn is_a_command_group<T: $crate::handle::wire::CommandGroup>() {}
                is_a_command_group::<$inner>();
            };
        )* )?
    };
}

pub(crate) use {commands, wire_public, wire_secret};

impl seal::Sealed for () {}
impl Wire for () {}
impl<T: Wire> seal::Sealed for Option<T> {}
impl<T: Wire> Wire for Option<T> {}
impl<T: Wire> seal::Sealed for Vec<T> {}
impl<T: Wire> Wire for Vec<T> {}
impl<T: Wire, E: Wire> seal::Sealed for Result<T, E> {}
impl<T: Wire, E: Wire> Wire for Result<T, E> {}
