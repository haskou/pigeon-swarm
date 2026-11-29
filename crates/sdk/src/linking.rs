// SPDX-License-Identifier: AGPL-3.0-only
//! Device linking, flow F06 (spec section 3.2 steps 1 to 4; ADR 0025 sections 2.4 to 2.8, ADR 0021
//! section 2.7 writer side). One submodule per side: `new_device_side` (the temporary identity is
//! published before anything is shown and lives in memory only), `existing_side`
//! ([`ExistingDevice`] behind [`OwnLinking::lock`]) and `wire` (what both share, with the check E2:
//! a code's connection must authenticate as the peer id the code names).
//!
//! Step four (ADR 0025 section 2.8.4, rules A1 and A9): the linking handler gets every blob that
//! names the pending temporary identity, a dropped one included, so it never reaches the normal
//! inbox. The state is the one [`OwnLinking`] of a device ([`crate::Profile::linking`], shared by a
//! messenger over that profile); the readers take no state argument and nothing public makes
//! another, so a fresh state cannot be put in front of the reader.
//!
//! `linking` and [`crate::profile`] are a two-way edge on purpose: the profile reads only the types
//! and state exported here, and the glue is `profile/linking_send.rs` and
//! `profile/linking_route.rs`. New glue goes into one of them, never into a file of `linking`.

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
/// longer served (ADR 0025 section 2.6.3, value LV1).
pub const DELIVERY_GRACE: Duration = Duration::from_secs(60);

/// The clock window `W` for the age of a bundle: it may be this far in the
/// future of the clock that checks it, and counts this long beyond the
/// invitation and its grace (ADR 0025 section 2.6.1 step 4 and section 2.7 E6;
/// value LV9, reusing the replay window of ADR 0021 Q2).
pub const BUNDLE_CLOCK_WINDOW: Duration = Duration::from_secs(300);
