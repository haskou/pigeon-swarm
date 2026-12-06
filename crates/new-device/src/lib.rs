// SPDX-License-Identifier: AGPL-3.0-only
//! The new-device side of device linking (ADR 0004 section 12): the state
//! machine that accepts a provisioning, waits for the local confirmation of
//! the account number, sends the one reply and waits for the `DeviceList` that
//! lists the device (ADR 0025 sections 2.8.3 to 2.8.5).
//! The crate makes one invariant structural: **the new device holds the
//! account's secrets in memory only until it is activated**. It has no edge to
//! `pigeon-store` or `pigeon-platform` in any dependency kind, and its
//! `clippy.toml` bans the file-system and process surface, tests included (ADR
//! 0004 section 12, decisions 2 and 4). What the machine needs from the disk
//! goes through ports that `pigeon-sdk` implements; the seed stays there, and
//! no item of this crate takes, returns or names it.
//!
//! The ports and the store-free types they speak in: [`draft`], [`invitation`],
//! [`provisioning`] (an opaque value that gives out no secret), [`reply`],
//! [`error`]. The state machine is [`Machine`] in [`machine`].

/// Fails to build when `$type` implements `$trait`: the blanket implementation
/// and the one for `$trait` both apply to such a type, so the path is
/// ambiguous (the technique of `static_assertions::assert_not_impl_any`, as in
/// `pigeon_crypto::creation`). Defined before every module, so each test module
/// names it.
#[cfg(test)]
macro_rules! assert_not_impl {
    ($type:ty, $trait:path) => {
        const _: fn() = || {
            trait AmbiguousIfImplemented<Marker> {
                fn probe() {}
            }
            impl<T: ?Sized> AmbiguousIfImplemented<()> for T {}
            impl<T: ?Sized + $trait> AmbiguousIfImplemented<u8> for T {}
            let _ = <$type as AmbiguousIfImplemented<_>>::probe;
        };
    };
}

/// `assert_not_impl!` of `Clone`, `Debug` and `Display` for each type.
#[cfg(test)]
macro_rules! assert_no_copy_or_print {
    ($($type:ty),+ $(,)?) => {$(
        assert_not_impl!($type, Clone);
        assert_not_impl!($type, std::fmt::Debug);
        assert_not_impl!($type, std::fmt::Display);
    )+};
}

pub mod cancel;
pub mod draft;
pub mod error;
pub mod invitation;
pub mod machine;
pub mod provisioning;
pub mod reply;
pub mod rotation;
pub mod timers;
pub mod wall_clock;

pub use cancel::CancelHandle;
pub use draft::{DraftError, NewDeviceDraft, NodeAddresses, SeedDraft, draft_off_the_worker};
pub use error::{LinkingCodeError, LinkingError, ReplyError, TransportCause, TransportError};
pub use invitation::{InvitationPort, PollOutcome, PolledRound};
pub use machine::{
    Held, Linked, LinkingState, Machine, NotSent, PutOutcome, RefusalOutcome, RegisterOutcome,
    ReplyContext, ReplyOutcome, WaitEnd, WaitStep, Waiting, Watch, WipeReason, Withdrawal,
    fetch_verified, register_reply_mailboxes,
};
pub use provisioning::{AcceptRounds, ProvisioningPort, Round};
pub use reply::{
    DeviceListSource, MailboxRegistrar, RegisterRetry, Registered, ReplyConnector, ReplyNode,
    RetryDelays, RetryStep,
};
pub use rotation::NodeRotation;
pub use timers::{LISTING_FETCH_INTERVAL, NEW_DEVICE_WAIT, REPLY_DEADLINE};
pub use wall_clock::now_ms;
