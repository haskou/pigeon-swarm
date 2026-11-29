// SPDX-License-Identifier: AGPL-3.0-only
//! The send of a linking from an open profile (`Profile::send_linking`, spec
//! section 3.2 step 2, ADR 0025 sections 2.7 and 2.8.2) against the real
//! `pigeon-node` binary: the caller passes only the confirmed offer and the
//! password confirmation, and the profile builds the own write grants, the
//! received grants and the account it sends. A standby device sends nothing
//! (spec section 3.8.6, E7a). The new device is the SDK's own
//! `NewDeviceLinking`; the profiles derive at the test cost.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of the
// lint configuration do not reach their helper functions.
#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "the test-only allowances of the lint configuration do not reach integration-test helpers"
)]

use std::sync::Arc;

use pigeon_core::account::Account;
use pigeon_crypto::{
    account::AccountId, device::DeviceId, device_auth::DeviceAuthKey,
    identity_records::device_list::DeviceSet, local_protection::MonotonicClock,
    registration_id::RegistrationId,
};
use pigeon_platform::{clock::SystemClock, monotonic::ManualMonotonicClock};
use pigeon_proto::directory::RecordKind;
use pigeon_sdk::{
    DeviceAccount, Libp2pConnector, MailboxVault as _, OwnDeviceState, Profile, PublishRequest,
    SendError,
    directory::DirectoryClient,
    linking::{NewDeviceLinking, ProvisioningReceipt, Watch},
    linking_code::CheckCode,
    port::DirectoryConnector,
};

use crate::linking_support::{self, Carried, ExistingDevice};
use crate::support::{self, displayed_seed::confirm_new_identity, node_process::NodeProcess};

const NETWORK: &[u8] = b"public";
const NETWORK_HEX: &str = "7075626c6963";
const REQUESTS_PER_SECOND: &str = "200";
const PASSWORD: &str = "linking from profile test password";
const NEW_DEVICE_PASSWORD: &str = "linking from profile new device password";

fn node() -> (NodeProcess, String) {
    let node = NodeProcess::spawn_with(&[
        "--allow-new-mailboxes",
        "--max-mailboxes",
        "16",
        "--allow-new-identities",
        "--max-identities",
        "10",
        "--served-network",
        NETWORK_HEX,
        "--requests-per-second",
        REQUESTS_PER_SECOND,
        "--request-burst",
        REQUESTS_PER_SECOND,
    ]);
    let address = node.address();
    (node, address)
}

/// The first device of an account, published at a node, with its own mailbox
/// in the public network.
struct Existing {
    profile: Profile,
    handle: DeviceAccount,
    account_id: AccountId,
    /// The account of the seed, which signs the list a sibling publishes.
    account: Account,
    _directory: tempfile::TempDir,
}

impl Existing {
    async fn published_at(address: &str) -> Self {
        let (confirmed, texts) = confirm_new_identity();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("profile.db");
        let identity = confirmed
            .open_profile_in(
                &path,
                PASSWORD.as_bytes(),
                &support::test_cost_environment(),
            )
            .unwrap();
        identity
            .publish(
                &Libp2pConnector,
                &PublishRequest {
                    node_address: address.to_owned(),
                    networks: vec![NETWORK.to_vec()],
                    one_time_prekeys: 3,
                },
                &SystemClock,
            )
            .await
            .unwrap();
        drop(identity);
        let profile = Profile::open_existing_in(
            &path,
            PASSWORD.as_bytes(),
            &support::test_cost_environment(),
        )
        .unwrap();
        let handle = profile.device_account().unwrap();
        let account_id = handle.account_id().unwrap();
        profile
            .create(&support::mailboxes::network(), &SystemClock)
            .unwrap();
        Self {
            profile,
            handle,
            account_id,
            account: Account::from_seed_bytes(
                texts.canonical.as_bytes(),
                RegistrationId::generate(),
            )
            .unwrap(),
            _directory: directory,
        }
    }

    /// The borrowed parts of this device that the linking helpers take.
    fn for_linking(&self) -> ExistingDevice<'_> {
        ExistingDevice {
            profile: &self.profile,
            handle: &self.handle,
            account_id: &self.account_id,
            password: PASSWORD,
        }
    }

    /// The user's path on this device: the pasted code of `linking` gives an
    /// offer, the user answers yes to its check code and confirms the password,
    /// and the profile sends. The test holds no grant, key or seed.
    async fn send_to(
        &self,
        linking: &NewDeviceLinking<Libp2pConnector>,
    ) -> Result<ProvisioningReceipt, SendError> {
        let code = linking.code().unwrap().to_text();
        let offer = self
            .profile
            .linking()
            .lock()
            .await
            .offer(&Libp2pConnector, &code)
            .await
            .expect("E1 to E7");
        assert_eq!(
            offer.check_code(),
            &linking.check_code().unwrap(),
            "both devices show the same check code"
        );
        let confirmed = offer.confirm_displayed_match();
        let authorization = self.profile.authorize(PASSWORD.as_bytes()).unwrap();
        self.profile.send_linking(confirmed, authorization).await
    }
}

/// A new device's linking with an invitation published at `address`.
async fn new_device_at(address: &str) -> NewDeviceLinking<Libp2pConnector> {
    NewDeviceLinking::publish(
        Libp2pConnector,
        &[address.to_owned()],
        Arc::new(SystemClock),
        Arc::new(ManualMonotonicClock::stopped()) as Arc<dyn MonotonicClock>,
    )
    .await
    .expect("the invitation is published")
}

#[tokio::test(flavor = "multi_thread")]
async fn a_profile_sends_its_account_with_its_own_grant_and_the_new_device_accepts_it() {
    let (_node, address) = node();
    let existing = Existing::published_at(&address).await;
    let mut linking = new_device_at(&address).await;

    let receipt = existing.send_to(&linking).await.expect("E9");

    assert_eq!(
        (
            receipt.grants_sent,
            receipt.grants_pending,
            receipt.grants_total
        ),
        (1, 0, 1),
        "the own grant of the one mailbox of this device"
    );
    assert_eq!(linking.poll().await, Ok(Watch::Accepted));
    assert_eq!(linking.carried_grant_count(), 1);
    assert_eq!(
        linking.account_number(),
        Some(CheckCode::of(&existing.account_id)),
        "the provisioning carries the account of the profile"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_send_from_a_profile_carries_the_grants_the_account_received() {
    let (_node, address) = node();
    let existing = Existing::published_at(&address).await;
    let folder = tempfile::tempdir().unwrap();
    // A first linked device answers with grants of its own mailboxes, which
    // the account keeps as received grants.
    Box::pin(linking_support::link_new_device(
        &existing.for_linking(),
        (&address, folder.path()),
        NEW_DEVICE_PASSWORD,
        Carried::none(),
    ))
    .await;
    let received = existing.profile.received_grants().unwrap().len();
    assert!(received > 0, "precondition: the account received grants");
    let mut linking = new_device_at(&address).await;

    let receipt = existing.send_to(&linking).await.expect("E9");

    assert_eq!(receipt.grants_total, u32::try_from(1 + received).unwrap());
    assert_eq!(receipt.grants_sent, 1 + received);
    assert_eq!(linking.poll().await, Ok(Watch::Accepted));
    assert_eq!(linking.carried_grant_count(), 1 + received);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_standby_device_is_refused_before_the_first_ticket_and_puts_no_provisioning() {
    let (_node, address) = node();
    let existing = Existing::published_at(&address).await;
    // Another device of the account lists a larger key at the id of this
    // device, and this device keeps the join behind its password: its own key
    // is then on standby.
    let own_key = existing.profile.device_public_key().unwrap();
    let rival = loop {
        let candidate = DeviceAuthKey::generate_for_tests()
            .unwrap()
            .public_key()
            .unwrap();
        if candidate.serialize() > own_key.serialize() {
            break candidate;
        }
    };
    let mut other = DeviceSet::new();
    other.add(DeviceId::new(1).unwrap(), rival).unwrap();
    let other_list = support::signed_device_list(&existing.account, 2, &other);
    let mut directory =
        DirectoryClient::new(Libp2pConnector.connect_directory(&address).await.unwrap());
    directory
        .publish_record(
            RecordKind::DeviceList,
            other_list.clone(),
            support::TestSender::new().permit(),
        )
        .await
        .unwrap();
    existing
        .profile
        .reconcile_device_list(
            existing.profile.authorize(PASSWORD.as_bytes()).unwrap(),
            &mut directory,
            &[&other_list],
        )
        .await
        .unwrap();
    let standing = existing
        .profile
        .own_device_rows()
        .unwrap()
        .into_iter()
        .find(|row| *row.key() == own_key)
        .map(|row| row.state());
    assert_eq!(
        standing,
        Some(OwnDeviceState::Standby),
        "precondition: standby"
    );
    let mut linking = new_device_at(&address).await;

    let refused = existing.send_to(&linking).await;

    assert_eq!(refused, Err(SendError::OwnKeyStandby));
    assert_eq!(
        linking.poll().await,
        Ok(Watch::Waiting),
        "no provisioning blob reached the temporary queue"
    );
    assert!(
        existing.profile.linking().lock().await.pending().is_none(),
        "no linking is pending"
    );
}
