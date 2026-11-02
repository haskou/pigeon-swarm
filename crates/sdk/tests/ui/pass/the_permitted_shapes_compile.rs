// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control for the fail tests of the linking state, of the password
//! confirmation and of the reply seal: the same imports compile, and the
//! permitted shapes (a reader that asks the one state, the state taken from its
//! owner, the confirmed reply sealed with the token and the refused one with no
//! list, the send and the revocation given the confirmation of
//! `Profile::authorize`) are accepted, so the failures cannot be the harness. A caller with a database and root key of
//! its own builds its messenger over `DatabaseVault`.
use std::{sync::Arc, time::Duration};

use pigeon_crypto::{
    clock::Clock, device_auth::DeviceAuthPublicKey, local_protection::RootKey,
    write_grant::WriteGrant,
};
use pigeon_sdk::{
    Account, DatabaseVault, Messenger, Profile, Receiver, SharedVault, UserAuthorization,
    sign_revocation,
    linking::{
        AcceptedProvisioning, ExistingDevice, FreshDeviceList, InboxOutcome, LinkingGuard,
        OwnLinking,
    },
    port::{NodeConnector, OwnMailboxNode},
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

async fn opens(inbox: &mut ProfileInbox<'_>, account: &Account, blob: &[u8]) {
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

fn revokes(
    profile: &Profile,
    account: &Account,
    key: &DeviceAuthPublicKey,
    listed: &pigeon_crypto::identity_records::device_list::DeviceSet,
) {
    let authorization: UserAuthorization = profile.authorize(b"password").unwrap();
    let _ = sign_revocation(authorization, account, key, listed, 1);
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
    account: Account,
    database: pigeon_store::database::Database,
    root_key: RootKey,
    clock: Arc<dyn Clock>,
) -> Messenger<C> {
    let vault = SharedVault::new(DatabaseVault::new(database, root_key));
    Messenger::new(connector, account, vault, clock)
}

fn main() {}
