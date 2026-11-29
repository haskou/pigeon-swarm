// SPDX-License-Identifier: AGPL-3.0-only
//! The new-device side of device linking (ADR 0004 section 12):
//! the state machine that accepts a provisioning, waits for the local
//! confirmation of the account number, sends the one reply and waits for the
//! `DeviceList` that lists the device (ADR 0025 sections 2.8.3 to 2.8.5).
//!
//! The crate exists to make one invariant structural: **the new device holds the
//! account's secrets in memory only until it is activated**. It has no edge to
//! `pigeon-store` and none to `pigeon-platform`, in any dependency kind, so it
//! can name no database, no key file and no profile type; `[direction]` of
//! `tools/guards/metadata_check.py` (`just guards`) fails any such edge. Its `clippy.toml` bans the whole
//! `std::fs`, `std::os::unix::fs`, `std::path::Path` file-system and
//! `std::process::Command` surface with no exception, test code included. What
//! the state machine needs from the disk goes through ports that `pigeon-sdk`
//! implements over memory and, at activation, over the store.
//!
//! This crate holds the ports of that state machine and the store-free types
//! they speak in: the draft and the seed holder ([`draft`]), the invitation
//! ([`invitation`]), the connector, mailbox and directory ports of the reply
//! ([`reply`]) and the errors of all of them ([`error`]). `pigeon-sdk`
//! implements the ports in types of its own, mints the permits that every send
//! needs, and keeps the seed: no item of this crate takes, returns or names it.
//! The provisioning the new device accepted is held as the opaque value of the
//! port in [`provisioning`], and no method of it gives out a secret.
//!
//! The state machine is [`Machine`] ([`machine`]): the stages from the
//! invitation to the listing, the cancel flag ([`CancelHandle`]), the order of
//! the directory nodes ([`NodeRotation`]), the three timers ([`timers`]) and the
//! wall clock reading its stamps come from ([`wall_clock`]). It is generic over
//! the ports above and holds the provisioning and the draft only as the opaque
//! values `P` and `D`. `pigeon-sdk` wraps it in the types its public API keeps.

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
