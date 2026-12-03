// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control for the fail tests of the account handle: the same imports
//! compile, and every permitted shape of `DeviceAccount` and `ProvisionedSeed`
//! is accepted, so the failures cannot be the harness. A dependent makes the
//! handle from its profile (or, for the first device over a vault that is not a
//! profile, from seed bytes), reads which account and device it is, and gives
//! it to the operations that need the keys; a drafter of its own forwards the
//! provisioned seed to the drafter of the SDK and never reads it.
use pigeon_crypto::{account::AccountId, identity_records::identity_doc::VerifiedIdentityDoc};
use pigeon_sdk::{
    DeviceAccount, DeviceId, Profile, RegistrationId, VerifiedOwnList,
    directory::DirectoryClient,
    linking::{
        AcceptedProvisioning, DeviceDraft, DeviceDrafter, DraftError, ProvisionedSeed, StepFour,
    },
    new_device_draft::MemoryDrafter,
    port::DirectoryNode,
    profile::ProfileInbox,
};

/// The handle of a profile, and what it reports.
fn from_a_profile(profile: &Profile) -> Option<(AccountId, DeviceId, RegistrationId)> {
    let handle: DeviceAccount = profile.device_account().ok()?;
    Some((
        handle.account_id().ok()?,
        handle.device_id(),
        handle.registration_id(),
    ))
}

/// The handle of the first device of an account, over a vault that is no profile.
fn from_seed_bytes(seed_bytes: &[u8]) -> Option<DeviceAccount> {
    DeviceAccount::from_seed_bytes(seed_bytes, RegistrationId::generate()).ok()
}

async fn opens(inbox: &mut ProfileInbox<'_>, handle: &DeviceAccount, blob: &[u8]) {
    let _ = inbox.open_or_link(handle, blob).await;
}

fn step_four<'step, N: DirectoryNode>(
    directory: &'step mut DirectoryClient<N>,
    profile: &'step Profile,
    handle: &'step DeviceAccount,
    (identity_doc, identity_doc_bytes): (&'step VerifiedIdentityDoc, &'step [u8]),
    held_device_list: &'step VerifiedOwnList,
) -> StepFour<'step, N> {
    StepFour {
        directory,
        profile,
        account: handle,
        identity_doc,
        identity_doc_bytes,
        held_device_list,
    }
}

/// A drafter of a front end forwards the provisioned seed and reads nothing.
struct Forwarding(MemoryDrafter);

impl DeviceDrafter for Forwarding {
    fn draft(&self, seed: &ProvisionedSeed<'_>) -> Result<Box<dyn DeviceDraft>, DraftError> {
        self.0.draft(seed)
    }
}

fn accepted_account(accepted: &AcceptedProvisioning) -> &AccountId {
    accepted.account_id()
}

fn main() {}
