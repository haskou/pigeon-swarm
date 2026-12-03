// SPDX-License-Identifier: AGPL-3.0-only
//! The holders of the new device's secrets copy and print nothing. The seed, the grants, the
//! temporary session and the keys of the draft are reached only through these types, so none of
//! them implements `Clone`, `Debug` or `Display`, in whatever file, module or crate the
//! implementation would be written. `serde` is a normal dependency of neither `pigeon-sdk` nor
//! `pigeon-new-device`, so no product code can implement `Serialize`.
//!
//! The compiler answers, not a reading of the source text, which could not see an
//! implementation behind a macro, in another module or in another crate.
//!
//! The state machine of `pigeon-new-device` holds the secrets only inside the
//! sdk types it is instantiated with, and those are the types below: a `Clone`
//! or `Debug` of a type of that crate could reach them only with a bound on
//! them, which they do not meet. The generic holders are probed at the
//! connector of the unit tests, which implements none of the three traits, so
//! a derive (which bounds the connector) cannot hold, and an implementation
//! with no bound on the connector shows here.

use pigeon_core::linking::payload::ReceivedCarriedGrant;

use super::super::draft::{HeldSeed, SdkDraft};
use crate::{
    linking::{
        AcceptedProvisioning, CarriedGrant, Invitation, Linked, NewDeviceLinking,
        ProvisioningRounds, WaitEnd, WaitStep, test_support::ScriptedConnector,
    },
    test_type_probes::assert_no_copy_or_print,
};

#[test]
fn the_new_device_secret_holders_implement_no_copy_or_print() {
    assert_no_copy_or_print!(
        NewDeviceLinking<ScriptedConnector>,
        Invitation<ScriptedConnector>,
        Linked,
        WaitEnd,
        WaitStep,
        AcceptedProvisioning,
        ProvisioningRounds,
        CarriedGrant,
        ReceivedCarriedGrant,
        HeldSeed<'static>,
        SdkDraft,
    );
}
