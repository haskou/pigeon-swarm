// SPDX-License-Identifier: AGPL-3.0-only
//! A removal reaches a node that served the account before, and the contact that asks that node:
//! the command `publish-device-list` with its address, then what `receive` and `contact-devices`
//! say to the contact. Two real nodes, and every command through the real binary.

use std::{path::Path, sync::Arc};

use pigeon_platform::clock::SystemClock;
use pigeon_sdk::{ContactCard, Messenger, RecordKind, directory::FetchKind};

use super::{
    DeviceStatus, Fixture, Input, Known, PASSWORD, Run, assert_served, confirmed, directory_of,
    holder, linked_account, open, revoke, run, runtime, served_list,
};
use crate::{
    NETWORK_HEX,
    kdf_slots::exclusive_memory_lock,
    notice_support::{OneDevice, account_with_one_device, connector, sdk_account_of},
};

/// How long `receive` waits when a message must come.
const LONG_ENOUGH: &str = "30";
/// How long it waits when none may be shown.
const SHORT: &str = "6";

/// The account of two devices, whose removals go to its own node (the node of the fixture), and a
/// contact on another node that served the account before.
struct TwoNodes {
    account: Fixture,
    known: Known,
    contact: OneDevice,
    /// The card of the account that names the other node.
    card: ContactCard,
    /// The account id, as `receive` prints it.
    account_hex: String,
}

impl TwoNodes {
    fn new() -> Self {
        let account = linked_account();
        let known = Known::of(&account);
        let contact = {
            let _slot = exclusive_memory_lock();
            account_with_one_device()
        };
        let id = sdk_account_of(&holder(&account));
        let card = ContactCard::new(&id, std::slice::from_ref(&contact.address)).unwrap();
        let nodes = Self {
            card,
            account_hex: pigeon_sdk::lowercase_hex(id.as_bytes()),
            account,
            known,
            contact,
        };
        nodes.serve_the_account_at_the_other_node();
        nodes
    }

    /// The path of `name` in the directory of the contact.
    fn path(&self, name: &str) -> String {
        let path = self.contact.directory.path().join(name);
        path.to_str().unwrap().to_owned()
    }

    /// The other node takes the records that the node of the account serves now, as it did while
    /// it served the account.
    fn serve_the_account_at_the_other_node(&self) {
        let device = open(&self.account.first_profile);
        let id = *sdk_account_of(&holder(&self.account)).as_bytes();
        runtime().block_on(async {
            let mut from = directory_of(&self.account.address).await;
            let identity_doc = from.fetch_record(FetchKind::IdentityDoc, id).await.unwrap();
            let list = from
                .fetch_device_list(id)
                .await
                .unwrap()
                .of_contact(&crate::another_account())
                .unwrap();
            let mut to = directory_of(&self.contact.address).await;
            for (kind, record) in [
                (RecordKind::IdentityDoc, identity_doc),
                (RecordKind::DeviceList, list),
            ] {
                to.publish_record(kind, record, device.send_permit_for_test().unwrap())
                    .await
                    .unwrap();
            }
        });
    }

    /// The contact adds the account from its card, whose node it typed (`add-contact --card` types
    /// none, and the client refuses the loopback address of a card).
    fn contact_adds_the_account(&self) {
        let profile = open(&self.contact.first_profile);
        runtime().block_on(async {
            Messenger::new(connector(), &profile, Arc::new(SystemClock))
                .unwrap()
                .add_contact(&pigeon_sdk::NetworkId::public(), &self.card)
                .await
                .unwrap();
        });
    }

    /// Whether the list of the account that the other node serves revokes the second device.
    fn the_other_node_shows_the_removal(&self) -> bool {
        let served = super::served_list_at(&self.contact.address, &self.account);
        let status = served.devices().status(&self.known.b_key);
        matches!(status, Some(DeviceStatus::Revoked(_)))
    }

    /// Runs `command` on the profile of the contact.
    fn as_contact(&self, command: &str, arguments: &[&str]) -> Run {
        let profile = self.contact.first_profile.to_string_lossy();
        let mut all = vec![command, "--profile", &profile];
        all.extend(arguments);
        run(&all, &format!("{PASSWORD}\n"), Input::Closed, "warn")
    }

    /// `receive` of the contact on the other node.
    fn receive(&self, timeout_secs: &str) -> Run {
        let card = self.path("contact.card");
        self.as_contact(
            "receive",
            &[
                "--node",
                &self.contact.address,
                "--network",
                NETWORK_HEX,
                "--card-out",
                &card,
                "--timeout-secs",
                timeout_secs,
            ],
        )
    }

    /// The device of `profile` writes `text` to the contact, through the other node.
    fn writes(&self, profile: &Path, text: &str) {
        run(
            &[
                "send",
                "--profile",
                &profile.to_string_lossy(),
                "--node",
                &self.contact.address,
                "--network",
                NETWORK_HEX,
                "--to",
                &self.path("contact.card"),
            ],
            &format!("{PASSWORD}\n{text}"),
            Input::Closed,
            "warn",
        )
        .expect_code(0);
    }

    /// `contact-devices` of the contact for the account, with the flags `more`.
    fn contact_devices(&self, more: &[&str]) -> Run {
        let mut arguments = vec!["--account", self.account_hex.as_str()];
        arguments.extend(more);
        self.as_contact("contact-devices", &arguments)
    }

    /// The line about one removed device of the account.
    fn removed_line(&self) -> String {
        let account = &self.account_hex;
        format!(
            "contact-device notice: account {account}: 1 device removed. To mark it as seen: \
             pigeon-cli contact-devices --profile <PROFILE> --account {account} --got-it removed \
             --count 1"
        )
    }
}

#[test]
fn a_removal_published_to_a_node_that_served_the_account_reaches_the_contact_that_asks_it() {
    let nodes = TwoNodes::new();
    let old = served_list(&nodes.account).version();
    let sender = format!(
        "sender: account {} device {}",
        nodes.account_hex, nodes.known.b_id
    );
    nodes.contact_adds_the_account();
    // The inbox of the contact, so that its card can be written to.
    nodes.receive("1").expect_code(1);

    revoke(
        &nodes.account.first_profile,
        &nodes.account.address,
        nodes.known.b_id,
        &confirmed(),
        Input::Closed,
    )
    .expect_code(0);
    assert_served(&nodes.account, old + 1, &[&nodes.known.b_key]);

    // Control: the other node still serves the old list, and the contact that asks it takes the
    // removed device for one of the account.
    assert!(!nodes.the_other_node_shows_the_removal());
    nodes.writes(&nodes.account.second_profile, "before");
    let before = nodes.receive(LONG_ENOUGH);
    before.expect_code(0);
    assert_eq!(before.stdout, "before", "stderr: {}", before.stderr);
    assert!(before.stderr.contains(&sender), "{}", before.stderr);
    let shown = nodes.contact_devices(&[]);
    shown.expect_code(0);
    assert_eq!(shown.stdout, "no device change to see\n");

    nodes.writes(&nodes.account.second_profile, "after");
    run(
        &[
            "publish-device-list",
            "--profile",
            &nodes.account.first_profile.to_string_lossy(),
            "--node",
            &nodes.contact.address,
            "--network",
            NETWORK_HEX,
        ],
        &format!("{PASSWORD}\n{PASSWORD}\n"),
        Input::Closed,
        "warn",
    )
    .expect_code(0);

    assert!(nodes.the_other_node_shows_the_removal());
    let after = nodes.receive(SHORT);
    after.expect_code(1);
    assert_eq!(after.stdout, "", "the device is refused");
    assert!(!after.stderr.contains(&sender), "{}", after.stderr);

    // A message of the device that stays brings the line, which printing does not end.
    nodes.writes(&nodes.account.first_profile, "later");
    let later = nodes.receive(LONG_ENOUGH);
    later.expect_code(0);
    assert_eq!(later.stdout, "later", "stderr: {}", later.stderr);
    let lines = format!(
        "sender: account {} device {}\n{}\n",
        nodes.account_hex,
        nodes.known.a_id,
        nodes.removed_line()
    );
    assert!(later.stderr.contains(&lines), "{}", later.stderr);
    let shown = nodes.contact_devices(&[]);
    shown.expect_code(0);
    assert_eq!(shown.stdout, format!("{}\n", nodes.removed_line()));

    // The line ends with its own number only.
    let other = nodes.contact_devices(&["--got-it", "removed", "--count", "2"]);
    other.expect_code(1);
    assert!(
        other.stderr.contains("the line counts 1 now"),
        "{}",
        other.stderr
    );
    let seen = nodes.contact_devices(&["--got-it", "removed", "--count", "1"]);
    seen.expect_code(0).expect_no_secret(&nodes.account);
    assert_eq!(seen.stdout, "seen: 1 device removed\n");
    let ended = nodes.contact_devices(&["--got-it", "removed", "--count", "1"]);
    ended.expect_code(1);
    assert!(
        ended.stderr.contains("there is no such line"),
        "{}",
        ended.stderr
    );
}
