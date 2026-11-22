// SPDX-License-Identifier: AGPL-3.0-only
//! Device linking, the invitation side of flow F06 (spec section 3.2 steps 1
//! and 2; ADR 0025 sections 2.4 to 2.8.3; card PS-681).
//!
//! - [`Invitation`]: what the **new device** runs. It makes a temporary
//!   identity, signs its bundle, publishes it at a node **before** it shows
//!   anything (N0), reads its temporary intro queue with `ReadIntro` while the
//!   code is on screen, and withdraws the invitation at the end (success,
//!   cancel or expiry). Every value lives in memory only.
//! - [`connect_to_node`]: the check E2 of the **existing device** (and of the
//!   new device when it reconnects): the connection to the node of a code must
//!   authenticate as the peer id the code names.
//! - [`crate::linking_code`] holds the `psw1` text of the code, written and read
//!   in one place.
//!
//! - [`ExistingDevice`]: what the **existing device** runs, reached through
//!   [`OwnLinking::lock`] (card PS-682, ADR
//!   0025 sections 2.7, 2.8.1, 2.8.2 and 2.8.4, ADR 0021 section 2.7 writer
//!   side). `offer` runs E1 to E7 on the text of a code and gives a
//!   [`LinkingOffer`] with the check code; the user's comparison (E8) gives a
//!   [`ConfirmedOffer`]; `send` (E9) seals the provisioning, one `SecretPayload`
//!   with the seed and every grant that fits, to the verified target and puts
//!   it at the node of the code. It then holds the one [`PendingLinking`]
//!   (10 minutes, memory only). The payload layout, writer and strict reader,
//!   are in [`payload`].
//!   `send` takes the seed from the [`DeviceAccount`](crate::DeviceAccount)
//!   that [`OwnDevice`] borrows (never copied) and the grants from
//!   `Profile::received_grants` (PS-690).
//!
//! - Step four on the **existing device** (card PS-697, ADR 0025 section 2.8.4,
//!   rules A1 and A9): [`ExistingDevice::route_inbox_blob`] and
//!   `ProfileInbox::open_or_link` and [`crate::Receiver::poll`] give the linking
//!   handler every blob that names the pending temporary identity, a dropped
//!   one included, so it never reaches the normal inbox ([`InboxOutcome`] says
//!   which handler took a blob; no public path reads the own mailbox without the
//!   linking state, PS-725). The state is [`OwnLinking`], the one
//!   [`ExistingDevice`] of a device: a [`crate::Profile`] makes it
//!   ([`crate::Profile::linking`]), a [`crate::Messenger`] over that profile
//!   shares it, and a messenger over any other vault makes its own. The readers
//!   take no state argument and nothing public makes another (PS-730), so a
//!   fresh state with nothing pending cannot be put in front of the reader. [`ExistingDevice::apply_reply`] fetches the
//!   `DeviceList`, checks the reply against it, signs `DeviceList` v+1 under
//!   the lowest free device id, publishes it inside the LV10 window and only
//!   then stores the reply's grants under the new device's sender address. The
//!   overflow grants come back in [`LinkedDevice::take_overflow`]; their `Put`
//!   into the new device's mailbox is not built (the message that carries them
//!   is decided by the ADR amendment PS-708 and built by PS-709).
//!
//! The password gate of spec section 3.2 is the [`crate::UserAuthorization`]
//! that `send` takes (card PS-401). What this module does not do, because
//! another card owns it: the overflow `Put` (PS-709).
//!
//! Module graph: `error` and `connect` ← `publish` ← `invitation`; `payload`,
//! `grants`, `sent_accounts` ← `provisioning`, `pending`, `offer` ←
//! `existing`; the ports are in [`crate::port`] and the adapter in
//! [`crate::libp2p_node`].

mod connect;
mod error;
mod existing;
mod grants;
mod invitation;
mod new_device;
mod offer;
mod own;
pub mod payload;
mod pending;
mod provisioning;
mod publish;
mod read_answer;
mod receive;
mod reply;
mod sent_accounts;

#[cfg(test)]
pub(crate) use existing::tests::scene::{ListNode, Publish};
pub(crate) use pending::Deadline;
pub(crate) use read_answer::answer_is_full;

#[cfg(test)]
mod source_tests;
#[cfg(test)]
pub(crate) mod test_support;

use std::time::Duration;

pub use connect::connect_to_node;
pub use error::LinkingError;
pub use existing::{
    AcceptedReply, ExistingDevice, InboxOutcome, LinkedDevice, MessageSender, OfferedListing,
    ProvisioningReceipt, ReplyEvent, StepFour, StepFourError,
};
pub use grants::{GrantError, GrantPlan, plan_grants};
pub use invitation::{Invitation, Phase, PollOutcome};
pub use new_device::{
    CancelHandle, DeviceDraft, DeviceDrafter, DraftError, FreshDeviceList, LISTING_FETCH_INTERVAL,
    Linked, LinkingState, NEW_DEVICE_WAIT, NewDeviceLinking, NodeAddresses, NotSent,
    ProvisionedSeed, REPLY_DEADLINE, RefusalOutcome, ReplyOutcome, WaitEnd, WaitStep, Watch,
    WipeReason,
};
pub use offer::{ConfirmedOffer, LinkingOffer, check_bundle_age};
pub use own::{LinkingGuard, OwnLinking};
pub use payload::{
    CarriedGrant, GrantSender, PayloadError, ProvisioningPayload, ReceivedCarriedGrant,
    parse_payload,
};
pub use pending::{PENDING_LINKING_TIMEOUT, PendingLinking};
pub use provisioning::OwnDevice;
pub use receive::{
    AcceptedProvisioning, BlobRefusal, PreActivationPermit, ProvisioningRounds, RoundOutcome,
    SealReplyError, judge_blob,
};
pub use reply::{
    ConfirmedReply, ParsedReply, REPLY_VERSION, ReplyBody, ReplyError, parse_reply,
    read_padded_reply, write_reply,
};
pub use sent_accounts::SENT_ACCOUNT_MEMORY;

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
