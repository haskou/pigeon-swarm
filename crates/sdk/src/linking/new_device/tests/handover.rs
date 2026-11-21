// SPDX-License-Identifier: AGPL-3.0-only
//! SL-T3, sdk half (holder PS-779, property I6): the linked device hands its
//! secrets to the activation only inside the holders that wipe them.
//!
//! The field types of those holders are bound where the fields are private:
//! `receive::tests::the_secret_fields_of_an_accepted_provisioning_are_wiped_holders`
//! (the seed, the grants, the temporary session and the correspondents of an
//! [`AcceptedProvisioning`]) and the erase tests of `new_device_draft` (the keys
//! of the draft). This test binds the other end: the value the wait ends with
//! gives the activation an [`AcceptedProvisioning`] and a boxed
//! [`DeviceDraft`], and nothing in a form that does not wipe, so a change that
//! hands over a copy of the seed or of a key no longer builds. The holders of
//! `pigeon-new-device` are bound in that crate (SL-T3, crate half).

use pigeon_crypto::{device::DeviceId, identity_records::device_list::VerifiedDeviceList};

use crate::linking::{AcceptedProvisioning, DeviceDraft, Linked, WaitEnd};

/// What the linked device hands to the activation.
type HandedOver = (
    DeviceId,
    VerifiedDeviceList,
    AcceptedProvisioning,
    Box<dyn DeviceDraft>,
);

#[test]
fn the_linked_device_hands_over_its_secrets_only_inside_their_wiping_holders() {
    const _: fn(Box<Linked>) -> WaitEnd = WaitEnd::Linked;
    const _: fn(Linked) -> HandedOver = Linked::into_parts;
    const _: fn(&Linked) -> &AcceptedProvisioning = Linked::provisioning;
    const _: fn(&Linked) -> &dyn DeviceDraft = Linked::draft;
}
