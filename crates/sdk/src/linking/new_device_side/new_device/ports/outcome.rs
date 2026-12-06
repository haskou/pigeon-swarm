// SPDX-License-Identifier: AGPL-3.0-only
//! The outcomes of the machine of `pigeon-new-device`, turned into the SDK's
//! public ones: one exhaustive match for each type, so a variant added on
//! either side is a compile error here and a mis-mapped one (a wiped linking
//! reported as linked, a refusal that did not leave reported as sent) cannot
//! hide in a catch-all arm.
//!
//! Only the types that name an SDK type are mapped: [`WaitEnd`] and
//! [`WaitStep`] hold the SDK's `AcceptedProvisioning` and `DeviceDraft`, and
//! [`NotSent`] holds the SDK's [`LinkingError`]. The reasons, the states and the
//! reply outcome are the same types on both sides (`pub use` in the parent
//! module), so they cross as they are.
#![deny(clippy::wildcard_enum_match_arm)] // state table (spec 3.2.1): list every variant, no `_`

use pigeon_new_device as machine;

use super::error_map::sdk_error;
use crate::linking::{
    AcceptedProvisioning, Linked, NotSent, RefusalOutcome, WaitEnd, WaitStep,
    new_device_side::new_device::draft::SdkDraft,
};

/// The SDK's [`WaitStep`] of the machine's.
pub(in crate::linking::new_device_side::new_device) fn wait_step(
    step: machine::WaitStep<AcceptedProvisioning, SdkDraft>,
) -> WaitStep {
    match step {
        machine::WaitStep::Waiting => WaitStep::Waiting,
        machine::WaitStep::Ended(end) => WaitStep::Ended(wait_end(end)),
    }
}

/// The SDK's [`WaitEnd`] of the machine's; the draft goes back to the trait
/// object the activation takes.
pub(in crate::linking::new_device_side::new_device) fn wait_end(
    end: machine::WaitEnd<AcceptedProvisioning, SdkDraft>,
) -> WaitEnd {
    match end {
        machine::WaitEnd::Linked(linked) => {
            let machine::Linked {
                device_id,
                device_list,
                device_list_bytes,
                provisioning,
                draft,
            } = *linked;
            WaitEnd::Linked(Box::new(Linked::new(
                device_id,
                device_list,
                device_list_bytes,
                provisioning,
                draft.into_inner(),
            )))
        }
        machine::WaitEnd::Wiped(reason) => WaitEnd::Wiped(reason),
    }
}

/// The SDK's [`RefusalOutcome`] of the machine's.
pub(in crate::linking::new_device_side::new_device) fn refusal_outcome(
    outcome: machine::RefusalOutcome,
) -> RefusalOutcome {
    match outcome {
        machine::RefusalOutcome::Sent => RefusalOutcome::Sent,
        machine::RefusalOutcome::NotSent(not_sent) => {
            RefusalOutcome::NotSent(self::not_sent(not_sent))
        }
    }
}

/// The SDK's [`NotSent`] of the machine's: the failure gets the SDK's error.
fn not_sent(not_sent: machine::NotSent) -> NotSent {
    match not_sent {
        machine::NotSent::CutOff(reason) => NotSent::CutOff(reason),
        machine::NotSent::Failed(error) => NotSent::Failed(sdk_error(error)),
    }
}
