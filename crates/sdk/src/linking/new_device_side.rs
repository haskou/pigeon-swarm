// SPDX-License-Identifier: AGPL-3.0-only
//! What the **new device** runs in device linking (spec section 3.2, flow F06;
//! ADR 0025 sections 2.4 to 2.6 and 2.8.3 to 2.8.5): the invitation, the
//! provisioning it accepts and the state machine that follows it. Every value
//! lives in memory only until the device is activated (ADR 0004 section 12:
//! this side only wraps `pigeon_new_device::Machine` and implements its ports;
//! it has no store and no platform edge).
//!
//! - `invitation` (with `publish` and `read_answer`): the temporary identity,
//!   its signed bundle published **before** anything is shown (N0), the reads
//!   of the temporary intro queue while the code is on screen, and the
//!   withdrawal at the end.
//! - `receive`: the checks N1 to N8 on a blob read from that queue, giving an
//!   [`AcceptedProvisioning`], and the one sealed reply.
//! - `new_device`: [`NewDeviceLinking`], the machine of the new device and its
//!   ports, from the accepted provisioning to the linked device.
//!
//! The bytes and checks shared with the existing device are in
//! [`super::wire`]; this side and the existing device's side read each other not at all.

mod invitation;
mod new_device;
mod publish;
mod read_answer;
mod receive;

pub(crate) use self::read_answer::answer_is_full;
pub use self::{
    invitation::{Invitation, Phase, PollOutcome},
    new_device::{
        CancelHandle, DeviceDraft, DeviceDrafter, DraftError, FreshDeviceList,
        LISTING_FETCH_INTERVAL, Linked, LinkingState, NEW_DEVICE_WAIT, NewDeviceLinking,
        NodeAddresses, NotSent, ProvisionedSeed, REPLY_DEADLINE, RefusalOutcome, ReplyOutcome,
        WaitEnd, WaitStep, Watch, WipeReason, Withdrawal,
    },
    receive::{
        AcceptedProvisioning, BlobRefusal, PreActivationPermit, ProvisioningRounds, RoundOutcome,
        SealReplyError, judge_blob,
    },
};
