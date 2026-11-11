// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control for the fail tests of the linking state, of the password
//! confirmation and of the reply seal: the same imports compile, and the
//! permitted shapes (a reader that asks the one state, the state taken from its
//! owner, the confirmed reply sealed with the token and the refused one with no
//! list, the send and the revocation given the confirmation of
//! `Profile::authorize`, and the join of verified lists the one signer of the
//! own `DeviceList` takes) are accepted, so the failures cannot be the harness. The clocks of
//! a deadline compile as trait objects from the platform clock and from the test double. A caller with a database and root key of
//! its own builds its messenger over `DatabaseVault`.
use std::{sync::Arc, time::Duration};

// `sign_own_list` takes the core account on purpose: the join below is the
// signer of the own list, which a dependent of the SDK cannot call because the
// SDK hands out no core account.
use pigeon_core::{
    account::Account,
    own_list::{OwnListChange, VerifiedJoin, VerifiedOwnList, sign_own_list},
};
use pigeon_crypto::{
    account::AccountId, clock::Clock, device_auth::DeviceAuthPublicKey,
    local_protection::RootKey, write_grant::WriteGrant,
};
use pigeon_platform::monotonic::{ManualMonotonicClock, MonotonicClock, SuspendCountingClock};
use pigeon_sdk::{
    DatabaseVault, DeviceAccount, DeviceIdentity, Messenger, Profile, Receiver, SharedVault,
    UserAuthorization,
    directory::DirectoryClient,
    linking::{
        AcceptedProvisioning, ExistingDevice, FreshDeviceList, InboxOutcome, LinkingGuard,
        OwnLinking,
    },
    port::{DirectoryNode, NodeConnector, OwnMailboxNode},
    profile::{FetchedDeviceList, ProfileInbox},
};

/// The token of the R3 confirmation can be named and read, not made.
fn reads_the_fetched_list(fetched: &FetchedDeviceList) -> &[u8] {
    fetched.bytes()
}

async fn reads<N: OwnMailboxNode>(receiver: &mut Receiver<N>) {
    let _: Option<InboxOutcome> = receiver.poll().await.unwrap_or(None);
    let _ = receiver
        .receive(Duration::from_secs(1), Duration::from_secs(1))
        .await;
}

async fn opens(inbox: &mut ProfileInbox<'_>, account: &DeviceAccount, blob: &[u8]) {
    let _ = inbox.open_or_link(account, blob).await;
}

async fn state<C: NodeConnector>(profile: &Profile, messenger: &Messenger<C>) {
    let from_profile: &OwnLinking = profile.linking();
    let from_messenger: &OwnLinking = messenger.linking();
    // The state is used through its guard, which derefs to `ExistingDevice`.
    let device: LinkingGuard<'_> = from_profile.lock().await;
    let _ = (from_messenger, device);
}

/// The gated operations take the confirmation that `Profile::authorize` makes.
async fn gated<N: pigeon_sdk::port::LinkingNode>(
    profile: &Profile,
    device: &mut ExistingDevice,
    offer: pigeon_sdk::linking::ConfirmedOffer<N>,
    own: &pigeon_sdk::linking::OwnDevice<'_>,
) {
    if let Ok(authorization) = profile.authorize(b"password") {
        let _ = device.send(offer, authorization, profile, own, Vec::new()).await;
    }
}

async fn revokes<N: DirectoryNode>(
    profile: &Profile,
    identity: &DeviceIdentity,
    directory: &mut DirectoryClient<N>,
    key: &DeviceAuthPublicKey,
) {
    let authorization: UserAuthorization = profile.authorize(b"password").unwrap();
    let _ = identity
        .publish_device_revocation(authorization, directory, key)
        .await;
}

/// The one signer takes the join of verified lists, which only
/// `VerifiedJoin::of` builds from `VerifiedOwnList`s.
fn joins(account: &Account, account_id: &AccountId, list: &VerifiedOwnList) {
    if let Ok(join) = VerifiedJoin::of(account_id, &[list]) {
        let _ = (join.devices(), join.version_floor());
        let _ = sign_own_list(account, &join, &[], OwnListChange::Rejoin);
    }
}

fn _device_type_is_still_nameable(_device: &ExistingDevice) {}

fn seals(
    provisioning: &mut AcceptedProvisioning,
    fresh: &FreshDeviceList,
    device_key: &DeviceAuthPublicKey,
    grants: &[WriteGrant],
) {
    let _ = provisioning.seal_confirmed_reply(fresh, device_key, grants);
    let _ = provisioning.seal_refused_reply();
}

fn own_storage<C: NodeConnector>(
    connector: C,
    account: DeviceAccount,
    database: pigeon_store::database::Database,
    root_key: RootKey,
    clock: Arc<dyn Clock>,
) -> Messenger<C> {
    let vault = SharedVault::new(DatabaseVault::new(database, root_key));
    Messenger::new(connector, account, vault, clock)
}

/// The clock of a deadline is held and passed as a trait object (PS-765, case 4 of
/// SL-HOLD-PS765): the platform clock from `start` and the test double both coerce, and the
/// trait object is still callable. The trait is sealed, so these are the only two clocks.
fn clocks() -> (Arc<dyn MonotonicClock>, Arc<dyn MonotonicClock>) {
    let production: Arc<dyn MonotonicClock> = Arc::new(SuspendCountingClock::start());
    let double: Arc<dyn MonotonicClock> = Arc::new(ManualMonotonicClock::stopped());
    let _: fn(&(dyn MonotonicClock + 'static)) -> Duration = <dyn MonotonicClock>::now;
    (production, double)
}

fn main() {}
