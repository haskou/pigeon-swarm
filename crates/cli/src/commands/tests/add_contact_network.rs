// SPDX-License-Identifier: AGPL-3.0-only
//! `add-contact --network` against a real `pigeon-node` that serves the public network and one
//! private network. Both accounts are published in the public network, so a command that asked
//! there after a refusal would find the contact.

use std::{
    path::PathBuf,
    thread,
    time::{Duration, Instant},
};

use pigeon_sdk::{
    AccountId, ContactCard, DeviceAccount, RegistrationId,
    directory::{DirectoryClient, FetchKind, OwnAccount},
    port::{DirectoryConnector as _, NetworkEntry},
};

use super::{super::CommandError, add_in, block_on};
use crate::notice_support::{
    self, PASSWORD, connector, create_first_device, identity_node_with,
    node_process::{NodeProcess, PRIVATE_NETWORK},
};

const PUBLIC: &[u8] = b"public";
/// The id of [`PRIVATE_NETWORK`].
const PRIVATE: &[u8] = b"n1";

/// How long the node may take to see an account that its owner added: it looks once a second.
const TAKEN_WITHIN: Duration = Duration::from_secs(30);

/// An account of one device, published in the public network, whose document lists both networks.
struct Party {
    profile: PathBuf,
    account_id: AccountId,
}

/// Two accounts at one node.
struct Scene {
    node: NodeProcess,
    address: String,
    folder: tempfile::TempDir,
    adder: Party,
    contact: Party,
}

impl Scene {
    fn new() -> Self {
        let (node, address) = identity_node_with(&["--private-network", PRIVATE_NETWORK]);
        let folder = tempfile::tempdir().unwrap();
        let party = |name: &str| {
            let profile = folder.path().join(name);
            let seed = block_on(create_first_device(
                &address,
                &profile,
                &crate::notice_fixture_environment(),
                &[PUBLIC, PRIVATE],
            ))
            .canonical;
            let account_id =
                DeviceAccount::from_seed_bytes(seed.as_bytes(), RegistrationId::generate())
                    .unwrap()
                    .account_id()
                    .unwrap();
            Party {
                profile,
                account_id,
            }
        };
        let (adder, contact) = (party("adder.db"), party("contact.db"));
        Self {
            node,
            address,
            folder,
            adder,
            contact,
        }
    }

    /// The owner of the node adds `party` to the private network, with the records that the
    /// public network serves to `reader`.
    fn admit(&self, party: &Party, reader: &Party) {
        let reader = OwnAccount::of_profile(&notice_support::reopen(
            &reader.profile,
            PASSWORD.as_bytes(),
        ));
        let account_id = *party.account_id.as_bytes();
        let records = block_on(async {
            let node = connector()
                .connect_directory(NetworkEntry::public(), &self.address)
                .await
                .unwrap();
            let mut directory = DirectoryClient::new(node);
            let document = directory
                .fetch_record(FetchKind::IdentityDoc, account_id)
                .await
                .unwrap();
            let list = directory.fetch_device_list(account_id).await.unwrap();
            [document, list.of_contact(&reader).unwrap()]
        });
        let mut member = Vec::new();
        for record in records {
            member.extend(u32::try_from(record.len()).unwrap().to_be_bytes());
            member.extend(record);
        }
        let file = self.folder.path().join("member");
        pigeon_test_support::files::write(&file, member).unwrap();
        self.node.add_member(&file);
    }

    /// `add-contact` of the adder in `network`, with a card that names the node.
    fn add(&self, network: &[u8]) -> (Result<(), CommandError>, String) {
        let node = std::slice::from_ref(&self.address);
        let card = ContactCard::new(&self.contact.account_id, node).unwrap();
        add_in(network, &self.adder.profile, &card)
    }
}

/// Whether the profile of the adder holds the contact.
fn holds_the_contact(scene: &Scene) -> bool {
    let profile = notice_support::reopen(&scene.adder.profile, PASSWORD.as_bytes());
    profile
        .contact(&scene.contact.account_id)
        .unwrap()
        .is_some()
}

#[test]
fn a_contact_is_added_in_the_private_network_that_the_command_names() {
    let scene = Scene::new();
    scene.admit(&scene.adder, &scene.contact);
    scene.admit(&scene.contact, &scene.adder);
    let admitted = Instant::now();

    let output = loop {
        match scene.add(PRIVATE) {
            (Ok(()), output) => break output,
            (Err(error), _) => assert!(admitted.elapsed() < TAKEN_WITHIN, "{error:?}"),
        }
        thread::sleep(Duration::from_millis(250));
    };

    assert!(output.contains("unverified"), "{output}");
    assert!(holds_the_contact(&scene));
}

/// The last add is the control: the public network of the same node serves the contact, so the
/// refused command would have stored it had it asked there.
#[test]
fn a_refusal_in_the_private_network_adds_nothing_from_the_public_one() {
    let scene = Scene::new();

    let (refused, output) = scene.add(PRIVATE);

    assert!(refused.is_err());
    assert_eq!(output, "");
    assert!(!holds_the_contact(&scene));
    scene.add(PUBLIC).0.unwrap();
    assert!(holds_the_contact(&scene));
}
