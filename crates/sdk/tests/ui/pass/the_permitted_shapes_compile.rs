// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control for the fail tests of the linking state, of the password
//! confirmation: the same imports compile, and the
//! permitted shapes (a reader that asks the one state, the state taken from its
//! owner, the send and the revocation given the confirmation of
//! `Profile::authorize`, and the join of verified lists the one signer of the
//! own `DeviceList` takes) are accepted, so the failures cannot be the harness. The clocks of
//! a deadline compile as trait objects from the platform clock and from the test double. A
//! caller builds its messenger over its `Profile` and sends with the `Receiver` of the same
//! device.
use std::{sync::Arc, time::Duration};

// `sign_own_list` takes the core account on purpose: the join below is the
// signer of the own list, which a dependent of the SDK cannot call because the
// SDK hands out no core account.
use pigeon_core::{
    account::Account,
    outbound::OutboundConversation,
    own_list::{GrantedChange, PasswordListChange, VerifiedJoin, VerifiedOwnList, sign_own_list},
};
use pigeon_crypto::{
    account::AccountId,
    clock::Clock,
    identity_records::{
        AccountKeys,
        device_list::{VerifiedDeviceList, reload::StoredReloadState},
        fetched::{AskedNodes, FetchedAnswers, FetchedDeviceList},
        listing_grant::{ListingUnit, PasswordAct},
    },
    session::{
        peer::SessionPeer,
        send_ready::{R3Outcome, SendReadyConfirmation},
    },
};
use pigeon_platform::monotonic::{ManualMonotonicClock, MonotonicClock, SuspendCountingClock};
use pigeon_sdk::{
    ContactCard, DeviceAccount, DeviceAuthPublicKey, DeviceIdentity, Messenger, NetworkId,
    NodeRoles, Profile, Receiver, UserAuthorization,
    linking::{ExistingDevice, InboxOutcome, LinkingGuard, OwnLinking},
    own_recheck::NetworkNodes,
    port::{DirectoryConnector, IntroNode, NodeConnector, OwnMailboxNode},
    profile::ProfileInbox,
};

/// The input of the R3 decision can be named and read, not made.
fn reads_the_fetched_list(fetched: &FetchedDeviceList) -> &[u8] {
    fetched.bytes()
}

/// The R3 decision turns a fetched list into the confirmation, and the
/// promotion of a conversation takes it by value, once (the twin of the
/// `send_ready_confirmation_*` and `outbound_confirm_*` cases of `ui/fail`).
fn promotes_with_the_decision(
    conversation: &mut OutboundConversation,
    fetched: &FetchedDeviceList,
    held: &VerifiedDeviceList,
    held_bytes: &[u8],
    state: &StoredReloadState,
    keys: &AccountKeys,
    holder: &SessionPeer,
) {
    if let Ok(R3Outcome::Confirmed(confirmation)) =
        SendReadyConfirmation::decide(fetched, held, held_bytes, state, keys, holder)
    {
        let _ = conversation.confirm_send_ready(confirmation);
    }
}

/// The set of every answer of one rotation can be named, counted and decided
/// on whole, not made or thinned (the twin of the `fetched_answers_*` cases of
/// `ui/fail`).
fn decides_on_every_answer(
    answers: &FetchedAnswers,
    held: &VerifiedDeviceList,
    held_bytes: &[u8],
    state: &StoredReloadState,
    keys: &AccountKeys,
    holder: &SessionPeer,
) -> (usize, bool, AskedNodes, bool) {
    let confirmed = matches!(
        SendReadyConfirmation::decide_answers(answers, held, held_bytes, state, keys, holder),
        Ok(R3Outcome::Confirmed(_))
    );
    (
        answers.len(),
        answers.is_empty(),
        answers.asked(),
        confirmed,
    )
}

async fn reads<N: OwnMailboxNode, I: IntroNode>(receiver: &mut Receiver<'_, N, I>) {
    let _: Option<InboxOutcome> = receiver.poll().await.unwrap_or(None);
    let _ = receiver
        .receive(Duration::from_secs(1), Duration::from_secs(1))
        .await;
}

async fn opens(inbox: &mut ProfileInbox<'_>, account: &DeviceAccount, blob: &[u8]) {
    let _ = inbox.open_or_link(account, blob).await;
}

async fn state<C: NodeConnector + DirectoryConnector>(
    profile: &Profile,
    messenger: &Messenger<'_, C>,
) {
    let from_profile: &OwnLinking = profile.linking();
    let from_messenger: &OwnLinking = messenger.linking();
    // The state is used through its guard, which derefs to `ExistingDevice`.
    let device: LinkingGuard<'_> = from_profile.lock().await;
    let _ = (from_messenger, device);
}

/// An offer is confirmed by the user's yes to the check code, and only then does
/// the profile send it (spec section 3.2, step 2; section 3.8.6, E8): the
/// negative control of `unconfirmed_offer_cannot_be_sent` and
/// `confirmed_offer_made_by_hand`.
async fn confirmed_then_sent<N: pigeon_sdk::port::LinkingNode>(
    profile: &Profile,
    offer: pigeon_sdk::linking::LinkingOffer<N>,
) {
    let authorization: UserAuthorization = profile.authorize(b"password").unwrap();
    let confirmed = offer.confirm_displayed_match();
    let _ = profile.send_linking(confirmed, authorization).await;
}

/// The opened profile revokes another device in every network, with the confirmation.
async fn revokes<C: DirectoryConnector>(
    profile: &Profile,
    connector: &C,
    nodes: &[NetworkNodes],
    key: &DeviceAuthPublicKey,
) {
    let authorization: UserAuthorization = profile.authorize(b"password").unwrap();
    let _ = profile
        .revoke_device_in_networks(authorization, connector, nodes, key)
        .await;
}

/// The opened profile revokes its own key with the same confirmation; an identity gives it too.
async fn revokes_the_own_key<C: DirectoryConnector>(
    profile: &Profile,
    identity: &DeviceIdentity,
    connector: &C,
    nodes: &[NetworkNodes],
) {
    let authorization: UserAuthorization = identity.authorize(b"password").unwrap();
    let _ = profile
        .revoke_own_key_in_networks(authorization, connector, nodes)
        .await;
}

/// The one signer takes the join of verified lists, which only
/// `VerifiedJoin::of` builds from `VerifiedOwnList`s.
fn joins(
    account: &Account,
    account_id: &AccountId,
    list: &VerifiedOwnList,
    unit: ListingUnit<PasswordAct>,
) {
    if let Ok(join) = VerifiedJoin::of(account_id, &[list]) {
        let _ = (join.devices(), join.version_floor());
        let granted = GrantedChange::Password(PasswordListChange::Rejoin, unit);
        let _ = sign_own_list(account, &join, &[], granted);
    }
}

fn _device_type_is_still_nameable(_device: &ExistingDevice) {}

/// A messenger is made over the profile of the device; a send takes the receiver of the same
/// device, the card of the contact, the network and the text.
async fn messages<C: NodeConnector + DirectoryConnector>(
    connector: C,
    profile: &Profile,
    clock: Arc<dyn Clock>,
    (network, card): (&NetworkId, &ContactCard),
) {
    let Ok(messenger) = Messenger::new(connector, profile, clock) else {
        return;
    };
    let Ok(roles) = NodeRoles::choose(&["/ip4/127.0.0.1/tcp/1".to_owned()]) else {
        return;
    };
    if let Ok(mut inbox) = messenger.publish_inbox(network, &roles).await {
        let _ = messenger.contact_card(network, &roles).await;
        let _ = messenger.send(&mut inbox, card, network, b"hello").await;
        let _ = messenger.accept(&mut inbox, card, network).await;
    }
}

/// The clock of a deadline is held and passed as a trait object: the platform
/// clock from `start` and the test double both coerce, and the trait object is
/// still callable. The trait is sealed, so these are the only two clocks.
fn clocks() -> (Arc<dyn MonotonicClock>, Arc<dyn MonotonicClock>) {
    let production: Arc<dyn MonotonicClock> = SuspendCountingClock::process();
    let double: Arc<dyn MonotonicClock> = Arc::new(ManualMonotonicClock::stopped());
    let _: fn(&(dyn MonotonicClock + 'static)) -> Duration = <dyn MonotonicClock>::now;
    (production, double)
}

fn main() {}
