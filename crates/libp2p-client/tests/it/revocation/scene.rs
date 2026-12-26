// SPDX-License-Identifier: AGPL-3.0-only
//! The world of the tests of a revocation that no node confirmed: one real
//! `pigeon-node`, the account of the profile under test with the keys `B`, `C`
//! and `E` of other devices, and the calls the tests of `kept` and
//! `counterexamples` share. The faults come from the tests, as rules of a
//! `FaultPlan`.

use crate::support::faulty::{FaultPlan, Faulty, Op};
use crate::support::ids::{lower_devices, lower_key, sdk_account, sdk_device, sdk_key};
use crate::support::only_node::OnlyNode;
use pigeon_core::account::Account;
use pigeon_crypto::{
    device_auth::DeviceAuthPublicKey,
    identity_records::device_list::{DeviceSet, VerifiedDeviceList},
    registration_id::RegistrationId,
};
use pigeon_libp2p_client::Libp2pConnector;
use pigeon_platform::clock::SystemClock;
use pigeon_proto::directory::RecordKind as WireRecordKind;
use pigeon_sdk::{
    AccountId, DeviceIdentity, OwnDeviceState, OwnExitError, Profile, PublishRequest,
    ReconcileError, Reconciled, RecordKind, RevocationError, Revoked, VerifiedIdentityDoc,
    directory::DirectoryClient, own_recheck::check_own_device_list, port::DirectoryConnector,
};

use super::{NETWORK, device, new_key};
use crate::support::through;
use crate::support::{self, displayed_seed::confirm_new_identity, node_process::NodeProcess};

pub(super) const PASSWORD: &str = "kept revocation test password";

pub(super) const LIST_PUBLISH: Op = Op::PublishRecord(WireRecordKind::DeviceList);
pub(super) const LIST_FETCH: Op = Op::FetchRecord(WireRecordKind::DeviceList);

pub(super) async fn directory_of(
    address: &str,
) -> DirectoryClient<<Libp2pConnector as DirectoryConnector>::Node> {
    DirectoryClient::new(
        crate::support::connector()
            .connect_directory(pigeon_sdk::port::NetworkEntry::public(), address)
            .await
            .unwrap(),
    )
}

/// The first device of a new account, created and published the way F01 does,
/// with its identity still open.
pub(super) struct Founded {
    pub(super) _node: NodeProcess,
    pub(super) address: String,
    pub(super) account: Account,
    pub(super) doc: VerifiedIdentityDoc,
    pub(super) key_a: DeviceAuthPublicKey,
    /// The devices of the published version 1, each key under the `added_at`
    /// it carries: a later list of the account starts from them, as a writer
    /// copies each `added_at` (spec §3.10.4 point 7.1).
    pub(super) first_devices: DeviceSet,
    pub(super) identity: DeviceIdentity,
    pub(super) folder: tempfile::TempDir,
}

impl Founded {
    pub(super) async fn new() -> Self {
        let (node, address) = NodeProcess::busy_identities();
        let (confirmed, texts) = confirm_new_identity();
        let folder = tempfile::tempdir().unwrap();
        let mut identity = confirmed
            .open_profile_in(
                &folder.path().join("a.db"),
                PASSWORD.as_bytes(),
                &support::test_cost_environment(),
            )
            .unwrap();
        identity
            .publish(
                &crate::support::connector(),
                &PublishRequest {
                    node_address: address.clone(),
                    networks: vec![NETWORK.to_vec()],
                    one_time_prekeys: 2,
                },
                &SystemClock,
            )
            .await
            .unwrap();
        let records = identity.published_records().unwrap().unwrap();
        let account =
            Account::from_seed_bytes(texts.canonical.as_bytes(), RegistrationId::generate())
                .unwrap();
        let key_a = lower_key(
            &records
                .device_list()
                .devices()
                .active_key(sdk_device(device(1)))
                .unwrap(),
        );
        let first_devices = lower_devices(records.kept_list(), &account);
        Self {
            _node: node,
            address,
            account,
            doc: records.identity_doc().clone(),
            key_a,
            first_devices,
            identity,
            folder,
        }
    }

    /// Publishes `devices` at `version` as another device of the account.
    pub(super) async fn sibling_publishes(&self, version: u64, devices: &DeviceSet) {
        directory_of(&self.address)
            .await
            .publish_record(
                RecordKind::DeviceList,
                support::signed_device_list(&self.account, version, devices),
                support::TestSender::new().permit(),
            )
            .await
            .unwrap();
    }
}

/// The account of four devices (`A`, the profile under test, and the keys
/// `B`, `C` and `E`, which other devices of the account listed in version 2),
/// a real node, and `A` having learned the served list: its held list is
/// version 2, so `A` can revoke `B`.
pub(super) struct Scene {
    pub(super) _node: NodeProcess,
    pub(super) address: String,
    pub(super) account: Account,
    pub(super) account_id: AccountId,
    pub(super) profile: Profile,
    pub(super) key_a: DeviceAuthPublicKey,
    pub(super) key_b: DeviceAuthPublicKey,
    pub(super) key_c: DeviceAuthPublicKey,
    pub(super) key_e: DeviceAuthPublicKey,
    /// The version-2 list the node serves at the start.
    pub(super) listed: DeviceSet,
    pub(super) _folder: tempfile::TempDir,
}

impl Scene {
    pub(super) async fn start() -> Self {
        let founded = Founded::new().await;
        let (key_b, key_c, key_e) = (new_key(), new_key(), new_key());
        let mut listed = founded.first_devices.clone();
        listed.add(device(2), key_b).unwrap();
        listed.add(device(3), key_c).unwrap();
        listed.add(device(4), key_e).unwrap();
        founded.sibling_publishes(2, &listed).await;
        let Founded {
            _node: node,
            address,
            account,
            doc,
            key_a,
            first_devices: _,
            identity,
            folder,
        } = founded;
        drop(identity);
        let profile = Profile::open_existing_in(
            &folder.path().join("a.db"),
            PASSWORD.as_bytes(),
            &support::test_cost_environment(),
        )
        .unwrap();
        let account_id = sdk_account(&account);
        check_own_device_list(
            &profile,
            &crate::support::connector(),
            &OnlyNode,
            &pigeon_sdk::NetworkId::public(),
            std::slice::from_ref(&address),
            &account_id,
            doc.keys(),
        )
        .await
        .unwrap();
        let scene = Self {
            _node: node,
            address,
            account,
            account_id,
            profile,
            key_a,
            key_b,
            key_c,
            key_e,
            listed,
            _folder: folder,
        };
        assert_eq!(scene.kept_version(), 2, "precondition: A holds version 2");
        assert_eq!(scene.served().await.version(), 2, "precondition: node v2");
        scene
    }

    pub(super) fn authorization(&self) -> pigeon_sdk::UserAuthorization {
        self.profile.authorize(PASSWORD.as_bytes()).unwrap()
    }

    /// The `DeviceList` this profile kept.
    pub(super) fn kept(&self) -> pigeon_sdk::VerifiedDeviceList {
        self.profile
            .published_records(&self.account_id)
            .unwrap()
            .expect("the profile kept a list")
            .device_list()
            .clone()
    }

    /// The whole device set of the `DeviceList` this profile kept, read back
    /// through the lower verifier from the kept bytes: every key, `added_at`
    /// and the checkpoint.
    pub(super) fn kept_devices(&self) -> DeviceSet {
        let records = self
            .profile
            .published_records(&self.account_id)
            .unwrap()
            .expect("the profile kept a list");
        lower_devices(records.kept_list(), &self.account)
    }

    /// The version of the `DeviceList` this profile kept.
    pub(super) fn kept_version(&self) -> u64 {
        self.kept().version()
    }

    /// The bytes of the `DeviceList` the node serves now, as an account
    /// with no device in it reads them.
    pub(super) async fn served_bytes(&self) -> Vec<u8> {
        directory_of(&self.address)
            .await
            .fetch_device_list(*self.account_id.as_bytes())
            .await
            .unwrap()
            .of_contact(crate::support::another_account())
            .unwrap()
    }

    /// The `DeviceList` the node serves now, verified.
    pub(super) async fn served(&self) -> VerifiedDeviceList {
        VerifiedDeviceList::verify(
            &self.served_bytes().await,
            self.account.keys().unwrap(),
            None,
        )
        .unwrap()
    }

    /// Asserts what the node serves: its version, the keys it lists active and
    /// the keys it lists revoked.
    pub(super) async fn assert_served(
        &self,
        version: u64,
        active: &[&DeviceAuthPublicKey],
        revoked: &[&DeviceAuthPublicKey],
    ) {
        super::assert_served(&self.served().await, version, active, revoked);
    }

    /// The state this device shows for `key`.
    pub(super) fn row_state(&self, key: &DeviceAuthPublicKey) -> Option<OwnDeviceState> {
        self.profile
            .own_device_rows()
            .unwrap()
            .into_iter()
            .find(|row| row.key() == &sdk_key(key))
            .map(|row| row.state())
    }

    /// `A` revokes `key` through the fault in force: the first half of every
    /// kept state.
    pub(super) async fn revoke(
        &self,
        key: &DeviceAuthPublicKey,
        plan: &FaultPlan,
    ) -> Result<Revoked, RevocationError> {
        let connector = Faulty::new(support::connector(), plan.clone());
        let nodes = support::public_node(&self.address);
        self.profile
            .revoke_device_in_networks(self.authorization(), &connector, &nodes, &sdk_key(key))
            .await
            .map(|reach| reach.revoked)
    }

    /// `A` revokes its own key through the fault in force.
    pub(super) async fn revoke_own_key(&self, plan: &FaultPlan) -> Result<Revoked, OwnExitError> {
        let connector = Faulty::new(support::connector(), plan.clone());
        let nodes = support::public_node(&self.address);
        self.profile
            .revoke_own_key_in_networks(self.authorization(), &connector, &nodes)
            .await
            .map(|reach| reach.revoked)
    }

    /// `A` reconciles behind a fresh authorization through the fault in force.
    pub(super) async fn reconcile(&self, plan: &FaultPlan) -> Result<Reconciled, ReconcileError> {
        let mut directory = through(&self.address, plan).await;
        self.profile
            .reconcile_device_list(self.authorization(), &mut directory, &[])
            .await
    }
}
