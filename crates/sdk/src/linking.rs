// SPDX-License-Identifier: AGPL-3.0-only
//! Device linking, flow F06 (spec section 3.2 steps 1 to 4; ADR 0025 sections
//! 2.4 to 2.8, ADR 0021 section 2.7 writer side).
//!
//! The new device (what it runs):
//!
//! - [`Invitation`]: makes a temporary identity, signs its bundle, publishes it
//!   at a node **before** it shows anything (N0), reads its temporary intro
//!   queue with `ReadIntro` while the code is on screen, and withdraws the
//!   invitation at the end (success, cancel or expiry). Every value lives in
//!   memory only.
//! - [`NewDeviceLinking`]: the machine over it (checks N1 to N9, the account
//!   number of step 3, the one reply and the wait for step 4).
//! - [`crate::linking_code`] holds the `psw1` text of the code, written and read
//!   in one place; [`connect_to_node`] is the check E2 (the connection to the
//!   node of a code must authenticate as the peer id the code names), for both
//!   sides.
//!
//! The existing device (what it runs):
//!
//! - [`ExistingDevice`], reached through [`OwnLinking::lock`] (ADR 0025
//!   sections 2.7, 2.8.1, 2.8.2 and 2.8.4). `offer` runs E1 to E7 on the text of
//!   a code and gives a [`LinkingOffer`] with the check code; the user's
//!   comparison (E8) gives a [`ConfirmedOffer`]; `send` (E9) seals the
//!   provisioning, one `SecretPayload` with the seed and every grant that
//!   fits, to the verified target and puts it at the node of the code. It then
//!   holds the one [`PendingLinking`] (10 minutes, memory only). The payload
//!   layout, writer and strict reader, are in [`payload`]. `send` takes the seed
//!   from the [`DeviceAccount`](crate::DeviceAccount) that [`OwnDevice`]
//!   borrows (never copied) and the grants from `Profile::received_grants`.
//! - Step four (ADR 0025 section 2.8.4, rules A1 and A9):
//!   [`ExistingDevice::route_inbox_blob`], `ProfileInbox::open_or_link` and
//!   [`crate::Receiver::poll`] give the linking handler every blob that names
//!   the pending temporary identity, a dropped one included, so it never reaches
//!   the normal inbox ([`InboxOutcome`] says which handler took a blob; no
//!   public path reads the own mailbox without the linking state). The state is
//!   [`OwnLinking`], the one [`ExistingDevice`] of a device: a
//!   [`crate::Profile`] makes it ([`crate::Profile::linking`]), a
//!   [`crate::Messenger`] over that profile shares it, and a messenger over any
//!   other vault makes its own. The readers take no state argument and nothing
//!   public makes another, so a fresh state with nothing pending cannot be put
//!   in front of the reader. [`ExistingDevice::apply_reply`] fetches the
//!   `DeviceList`, checks the reply against it, signs `DeviceList` v+1 under
//!   the lowest free device id, publishes it inside the LV10 window and only
//!   then stores the reply's grants under the new device's sender address. The
//!   overflow grants come back in [`LinkedDevice::take_overflow`]; their `Put`
//!   into the new device's mailbox is not built (ADR 0025 section 2.8.6 says
//!   they follow through the intro queue, and that sender is not built either).
//!
//! The password gate of spec section 3.2 is the [`crate::UserAuthorization`]
//! that `send` takes.
//!
//! Module graph: the code is in three submodules, one per side, and the arrows
//! read "is used by". `wire` holds what both sides share: `payload` and
//! `grants` ← `provisioning`, `reply`, the [`LinkingError`] of the invitation
//! and the offer, the [`SendError`] of the send, `connect` and the clock reading
//! `now_ms`. `new_device_side` is what the new device runs: `publish` ←
//! `invitation`, `read_answer`, `receive` ← `new_device`; it reads `wire` only.
//! `existing_side` is what the existing device runs: `sent_accounts`, `pending`
//! ← `offer` ← `existing`, and `own`; it reads `wire` only. The ports are in
//! [`crate::port`]; the adapter that implements them is the libp2p client.
//!
//! Direction between `linking` and [`crate::profile`], a two-way edge that is
//! meant: `linking` reads the profile (`existing_side` takes
//! [`crate::Profile`], [`crate::UserAuthorization`] and
//! [`crate::ProfileError`] as arguments and results, and `wire`, `accept` and
//! `receive` ask the one rule `pigeon_core::grants::gate::network_listed`
//! whether a grant's network is listed); the profile reads only the data types
//! and the state that this module exports (`CarriedGrant`, `GrantSender`,
//! `OfferedListing`, `OwnLinking`, `InboxOutcome`). The glue that reads the
//! profile into the linking API is in two files of the profile:
//! `profile/linking_send.rs` (the profile into an [`OwnDevice`] and its grants
//! for `send`) and `profile/linking_route.rs` (the blobs of step four). A new
//! piece of glue goes into one of them, never into a file of `linking`.

mod existing_side;
mod new_device_side;
mod wire;

pub(crate) use existing_side::Deadline;
#[cfg(test)]
pub(crate) use existing_side::{ListNode, Publish};
pub(crate) use new_device_side::answer_is_full;
#[cfg(test)]
pub(crate) use wire::test_support;

use std::time::Duration;

pub use existing_side::{
    AcceptedReply, ConfirmedOffer, ExistingDevice, InboxOutcome, LinkedDevice, LinkingGuard,
    LinkingOffer, MessageSender, OfferedListing, OwnLinking, PENDING_LINKING_TIMEOUT,
    PendingLinking, ProvisioningReceipt, ReplyEvent, SENT_ACCOUNT_MEMORY, StepFour, StepFourError,
    check_bundle_age,
};
pub use new_device_side::{
    AcceptedProvisioning, BlobRefusal, CancelHandle, DeviceDraft, DeviceDrafter, DraftError,
    FreshDeviceList, Invitation, LISTING_FETCH_INTERVAL, Linked, LinkingState, NEW_DEVICE_WAIT,
    NewDeviceLinking, NodeAddresses, NotSent, Phase, PollOutcome, PreActivationPermit,
    ProvisionedSeed, ProvisioningRounds, REPLY_DEADLINE, RefusalOutcome, ReplyOutcome,
    RoundOutcome, SealReplyError, WaitEnd, WaitStep, Watch, WipeReason, Withdrawal, judge_blob,
};
pub use wire::{
    CarriedGrant, ConfirmedReply, GrantError, GrantPlan, GrantSender, LinkingError, OwnDevice,
    OwnProfilePart, ParsedReply, PayloadError, ProvisioningPayload, REPLY_VERSION,
    ReceivedCarriedGrant, ReplyBody, ReplyError, SendError, connect_to_node, parse_payload,
    parse_reply, payload, plan_grants, read_padded_reply, write_reply,
};

/// How long the code is shown and the node serves the bundle: 2 minutes (spec
/// section 3.2 step 1; ADR 0025 section 2.6.3, "Invitation").
pub const INVITATION_LIFETIME: Duration = Duration::from_secs(120);

/// The delivery grace after the invitation: 60 seconds in which a provisioning
/// that was confirmed late can still land and be read, though the bundle is no
/// longer served (ADR 0025 section 2.6.3, value LV1, confirmed by the user on
/// 2026-10-25).
pub const DELIVERY_GRACE: Duration = Duration::from_secs(60);

/// The clock window `W` for the age of a bundle: it may be this far in the
/// future of the clock that checks it, and counts this long beyond the
/// invitation and its grace (ADR 0025 section 2.6.1 step 4 and section 2.7 E6;
/// value LV9, reusing the replay window of ADR 0021 Q2).
pub const BUNDLE_CLOCK_WINDOW: Duration = Duration::from_secs(300);
