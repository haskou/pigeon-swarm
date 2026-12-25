// SPDX-License-Identifier: AGPL-3.0-only
//! The other account of a unit test: a [`Correspondent`] with a real profile (Argon2id at the test
//! cost), real keys, real signed records and real bundles that the shared in-memory network serves.
//! [`serve_device`] is the part of one device, which the siblings of the own account use too, and
//! the two role functions choose between the two nodes a scene talks to.

use pigeon_core::{
    account::Account,
    registration::{
        FIRST_VERSION, FirstRecords, PublicationRoom, network_ids, test_support::first_batch,
    },
};
use pigeon_crypto::{
    account::AccountId,
    clock::Clock,
    device::DeviceId,
    device_auth::{DeviceAuthKey, DeviceAuthPublicKey},
    identity_records::{RecordSigner, device_list::DeviceSet},
    registration_id::RegistrationId,
};

use super::{
    mesh::{Mesh, MeshEvent},
    seed, signing,
};
use crate::{node_roles::NodeRoles, profile::Profile, test_profile_net};

const PASSWORD: &str = "correspondent test password";

/// The class U node of the roles of a test, and its class N node: canonical node addresses.
pub(crate) const OWN_NODE: &str = test_profile_net::ADDRESS_ONE;
pub(crate) const NAMED_NODE: &str = test_profile_net::ADDRESS_TWO;

/// Two nodes: the own mailbox on one, every class N request on the other.
pub(crate) fn two_node_roles() -> NodeRoles {
    NodeRoles::choose(&[OWN_NODE.to_owned(), NAMED_NODE.to_owned()]).unwrap()
}

/// One node that takes both classes.
pub(crate) fn one_node_roles() -> NodeRoles {
    NodeRoles::choose(&[NAMED_NODE.to_owned()]).unwrap()
}

/// The first records of the device of `account` whose key is `key`, listing `networks` and signed on
/// `clock`; `mesh` serves its bundle and three one-time prekeys under the account `served_as`. The
/// private prekeys are in the records: a device that opens a first message keeps them in its profile.
pub(crate) fn serve_device<E: From<MeshEvent> + Clone>(
    mesh: &Mesh<E>,
    served_as: [u8; 32],
    account: &Account,
    key: &DeviceAuthKey,
    networks: &[Vec<u8>],
    clock: &dyn Clock,
) -> FirstRecords {
    let mut records =
        signing::first_records(account, key, network_ids(networks).unwrap(), clock).unwrap();
    let batch = first_batch(
        &account.batch_signer(key).unwrap(),
        &mut records.private_prekeys,
        b"mesh node",
        FIRST_VERSION,
        PublicationRoom::check(0, 3).unwrap(),
    )
    .unwrap();
    mesh.serve_bundle(
        served_as,
        account.device_id().get(),
        records.device_bundle.clone(),
        batch.one_time_prekeys,
    );
    records
}

/// An account with a real profile on its first device and a list of devices.
pub(crate) struct Correspondent {
    _directory: tempfile::TempDir,
    pub(crate) profile: Profile,
    pub(crate) account: Account,
    /// The active devices of the first list, ascending by id.
    pub(crate) devices: Vec<(DeviceId, DeviceAuthPublicKey)>,
    pub(crate) identity_doc: Vec<u8>,
    pub(crate) device_list: Vec<u8>,
}

impl Correspondent {
    /// The account of `seed` with `device_count` devices (at least one), each with a bundle and
    /// three one-time prekeys at the nodes of `mesh`, listing `networks` and signed on `clock`. The
    /// profile is on device 1, the only one that can open a blob; the nodes serve the records it
    /// keeps.
    pub(crate) fn new<E: From<MeshEvent> + Clone>(
        mesh: &Mesh<E>,
        clock: &dyn Clock,
        seed: &'static [u8; 64],
        device_count: u8,
        networks: &[Vec<u8>],
    ) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let profile = Profile::open_or_create(
            &directory.path().join("profile.db"),
            PASSWORD.as_bytes(),
            seed,
        )
        .unwrap();
        let account = profile.account(seed).unwrap();
        let id = account.account_id().unwrap();
        let first_key = profile.device_key_for_test();
        let first = serve_device(mesh, *id.as_bytes(), &account, first_key, networks, clock);
        profile
            .keep_private_prekeys(&first.private_prekeys)
            .unwrap();

        let mut devices = vec![(account.device_id(), first_key.public_key().unwrap())];
        for number in 2..=device_count {
            let other = Account::for_device(
                seed::from_provisioning(seed).unwrap(),
                DeviceId::new(number).unwrap(),
                RegistrationId::generate(),
            );
            let key = DeviceAuthKey::generate_for_tests().unwrap();
            serve_device(mesh, *id.as_bytes(), &other, &key, networks, clock);
            devices.push((other.device_id(), key.public_key().unwrap()));
        }

        let mut listed = DeviceSet::new();
        for (device_id, key) in &devices {
            listed.add(*device_id, *key).unwrap();
        }
        let (identity, identity_pq) = (account.identity().unwrap(), account.identity_pq().unwrap());
        let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
        let device_list = signing::device_list(&signer, FIRST_VERSION, &listed).unwrap();
        profile
            .keep_published_records(&id, &first.identity_doc, &device_list)
            .unwrap();
        mesh.serve_records(
            *id.as_bytes(),
            first.identity_doc.clone(),
            device_list.clone(),
        );
        Self {
            _directory: directory,
            profile,
            account,
            devices,
            identity_doc: first.identity_doc,
            device_list,
        }
    }

    pub(crate) fn id(&self) -> AccountId {
        self.account.account_id().unwrap()
    }

    /// The account as a node names it.
    pub(crate) fn bytes(&self) -> [u8; 32] {
        *self.id().as_bytes()
    }

    /// The key of device `device_id`.
    pub(crate) fn key(&self, device_id: u8) -> DeviceAuthPublicKey {
        self.devices
            .iter()
            .find(|(id, _)| id.get() == device_id)
            .map(|(_, key)| *key)
            .expect("a device of the list")
    }
}
