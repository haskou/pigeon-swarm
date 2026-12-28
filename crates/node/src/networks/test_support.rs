// SPDX-License-Identifier: AGPL-3.0-only
//! A node with two private networks on real files, for the tests of what an account
//! proof opens.

use std::{
    num::{NonZeroU64, NonZeroUsize},
    path::{Path, PathBuf},
    sync::Arc,
};

use clap::Parser as _;
use libp2p::PeerId;
use pigeon_crypto::{clock::Clock, network_access_proof::ProvenDevice};
use pigeon_platform::clock::ManualClock;
use pigeon_proto::{
    directory::{DirectoryResponse, ProveAccess, RecordKind},
    identity_records::NetworkId,
};

use super::{ClientNetworks, NETWORKS_FOLDER, open_networks};
use crate::{
    config::Config,
    directory::{
        DIRECTORY_DB_FILE, DirectoryStores,
        test_support::{Account, Device, Fixture, answer, publish, roomy_limits, users_limits},
    },
    mailbox_v1::wiring::NodeShared,
    nonce_source::tests::test_source,
    records::{
        handle_entry::HandleStoreSetup,
        identity_doc::{IdentityAdmission, NetworkAdmission},
        members::test_support::proof_of,
        verification_gate::roomy_gate_for_tests,
    },
};

pub(crate) const ONE: &str = "one";
pub(crate) const TWO: &str = "two";
/// A third one, of a node with the flags [`THREE_NETWORKS`].
pub(super) const THREE: &str = "three";
/// The flags of a node with the networks [`ONE`], [`TWO`] and [`THREE`], in
/// this order.
pub(super) const THREE_NETWORKS: [&str; 2] = ["--private-network", "6f6e65,74776f,7468726565"];
/// A network that the node does not have.
pub(crate) const ABSENT: &str = "absent";

pub(crate) fn id(network: &str) -> NetworkId {
    NetworkId::new(network.as_bytes().to_vec()).unwrap()
}

/// A node with the networks [`ONE`] and [`TWO`] on real files.
pub(crate) struct Scene {
    pub(super) config: Config,
    pub(super) shared: NodeShared,
    pub(super) public: DirectoryStores,
    peer: PeerId,
    /// Deleted with the scene; none for files that stay.
    _folder: Option<tempfile::TempDir>,
}

impl Scene {
    pub(crate) fn new() -> Self {
        let folder = tempfile::tempdir().unwrap();
        let scene = Self::in_folder(folder.path(), &["--private-network", "6f6e65,74776f"]);
        Self {
            _folder: Some(folder),
            ..scene
        }
    }

    /// A node with `flags` on the files in the data directory `data`, which
    /// stay.
    pub(super) fn in_folder(data: &Path, flags: &[&str]) -> Self {
        let place = ["pigeon-node", "--data-dir", data.to_str().unwrap()];
        let config = Config::try_parse_from([&place, flags].concat()).unwrap();
        let peer = PeerId::random();
        let clock: Arc<dyn Clock> = Arc::new(ManualClock::at_unix_secs(1_800_000_000));
        let shared = NodeShared::new(&config, &peer, &clock, test_source()).unwrap();
        let public = DirectoryStores::open_for(&config, &peer).unwrap();
        let scene = Self {
            config,
            shared,
            public,
            peer,
            _folder: None,
        };
        drop(scene.open());
        scene
    }

    pub(crate) fn open(&self) -> ClientNetworks {
        let networks = self.config.private_networks().unwrap();
        let networks: Vec<_> = networks.iter().collect();
        open_networks(&self.config, &self.shared, &self.public, &networks).unwrap()
    }

    /// The folder of the files of `network`.
    pub(super) fn set_folder(&self, network: &str) -> PathBuf {
        let networks = self.config.private_networks().unwrap();
        let found = networks.iter().find(|one| one.id() == &id(network));
        let name = found.unwrap().instance_name().clone();
        self.config
            .data_dir
            .join(NETWORKS_FOLDER)
            .join(name.as_str())
    }

    pub(crate) fn file(&self, network: &str) -> PathBuf {
        self.set_folder(network).join(DIRECTORY_DB_FILE)
    }

    /// Brings `account` with `device` into `network`, as the owner of the node does.
    pub(crate) fn bring_in(&self, network: &str, account: &Account, device: &Device) {
        self.bring_in_with(network, account, &[device]);
    }

    /// Like [`Scene::bring_in`] with each of `devices` in the list of `account`.
    pub(super) fn bring_in_with(&self, network: &str, account: &Account, devices: &[&Device]) {
        let admission = IdentityAdmission::Open {
            max_identities: NonZeroU64::MAX,
        };
        let stores = DirectoryStores::open(
            &self.file(network),
            &self.peer,
            NetworkAdmission::new(id(network), admission),
            users_limits(),
            HandleStoreSetup::for_tests(),
            &roomy_gate_for_tests(),
            roomy_limits(NonZeroUsize::MIN),
        )
        .unwrap();
        for (kind, record) in [
            (RecordKind::IdentityDoc, account.doc(1, &[network])),
            (RecordKind::DeviceList, account.list(1, devices)),
        ] {
            let said = answer(
                &stores.service(),
                &Fixture::requester(1),
                publish(kind, record),
            );
            assert_eq!(said, Some(DirectoryResponse::PublishRecord { version: 1 }));
        }
    }

    pub(crate) fn raw(&self, network: &str) -> rusqlite::Connection {
        rusqlite::Connection::open(self.file(network)).unwrap()
    }
}

/// The proof of `device` for a connection in the public network.
pub(crate) fn proof(account: &Account, device: &Device) -> (ProveAccess, ProvenDevice) {
    let public = NetworkId::public();
    proof_of(
        &public,
        account.keys().account_id(),
        device.id,
        device.key(),
    )
}

/// Makes the reads of the members of `raw` fail, with no damage.
pub(crate) fn unreadable(raw: &rusqlite::Connection) {
    raw.execute_batch("ALTER TABLE admitted_identities RENAME TO away")
        .unwrap();
}
