// SPDX-License-Identifier: AGPL-3.0-only
//! What the commands do with the texts of a message request whose writer lost a device, against
//! real `pigeon-node`s: a thief with the second device of Alice writes to Bob, Alice revokes that
//! device and writes herself. `receive --expect-sender` prints neither text, because no list of the
//! run vouches for a text that waits with a request; and each command that accepts Alice says on
//! standard error that a text was deleted. A `send` of a text that no message can carry accepts
//! nobody: it ends before it dials.

use std::{
    error::Error as _,
    path::{Path, PathBuf},
};

use pigeon_sdk::{
    ContactCard, DeviceAccount, DeviceId, OutgoingText, OutgoingTextError, Profile, RegistrationId,
    error::SdkError,
};

use super::{
    super::{
        CommandError,
        contacts::add_contact_through,
        messaging::{send, send_through},
        receive,
        request_texts::DELETED_TEXTS,
        revoke_device,
    },
    resend_queued::{DEAD_NODE, NETWORK, card_file, profile_args},
    send_to_a_card::card_of,
    *,
};
use crate::{
    args::{
        AddContactArgs, ContactSource, DialArgs, NetworkIdBytes, ReceiveArgs, RevokeDeviceArgs,
        SendArgs,
    },
    input::read_input,
    notice_support::{
        Fixture, OneDevice, PASSWORD, account_with_a_second_device, account_with_one_device,
        connector, observe_own_list, reopen, second_device_id,
    },
    profile::notice_reporter,
    scripted::Scripted,
};

const OF_THE_THIEF: &[u8] = b"written on the second device";
const OF_ALICE: &[u8] = b"written on the first device";

/// Above the largest plaintext of a message and under the input limit: no copy of it is made.
const TOO_LARGE_FOR_A_MESSAGE: usize = 280 * 1024;

struct Scene {
    alice: Fixture,
    bob: OneDevice,
    folder: tempfile::TempDir,
}

impl Scene {
    /// Alice and Bob, who have never written to each other.
    fn new() -> Self {
        Self {
            alice: account_with_a_second_device(),
            bob: account_with_one_device(),
            folder: tempfile::tempdir().unwrap(),
        }
    }

    /// Bob holds the request of Alice with the text of her second device, which she revoked after
    /// it wrote.
    fn with_the_text_of_a_revoked_device() -> Self {
        let scene = Self::new();
        scene.alice_writes(&scene.alice.second_profile, OF_THE_THIEF);
        scene.bob_receives(OF_THE_THIEF, None).unwrap();
        scene.alice_revokes_the_second_device();
        scene
    }

    fn alice_card(&self) -> ContactCard {
        self.alice_card_naming(&self.alice.address)
    }

    /// The card of Alice with `node` as its one node.
    fn alice_card_naming(&self, node: &String) -> ContactCard {
        let account =
            DeviceAccount::from_seed_bytes(self.alice.seed.as_bytes(), RegistrationId::generate())
                .unwrap();
        let id = account.account_id().unwrap();
        ContactCard::new(&id, std::slice::from_ref(node)).unwrap()
    }

    fn alice_card_file(&self) -> PathBuf {
        card_file(self.folder.path(), "alice.card", &self.alice_card())
    }

    /// The node of Alice keeps the mailbox of Bob and his own node his intro queue. Bob types both:
    /// the address of a card alone never reaches loopback.
    fn nodes_of_bob(&self) -> Vec<String> {
        vec![self.alice.address.clone(), self.bob.address.clone()]
    }

    fn bob_opens(&self) -> Profile {
        reopen(&self.bob.first_profile, PASSWORD.as_bytes())
    }

    /// The device of Alice whose profile is at `from` sends `text` to Bob.
    fn alice_writes(&self, from: &Path, text: &[u8]) {
        let args = SendArgs {
            dial: DialArgs::default(),
            profile: ProfileArgs {
                profile: from.to_owned(),
                password_file: None,
            },
            node: vec![self.alice.address.clone()],
            network: NetworkIdBytes(NETWORK.to_vec()),
            to: card_file(self.folder.path(), "bob.card", &card_of(&self.bob)),
            card_out: None,
        };
        let input = read_input(text, false).unwrap();
        let profile = reopen(from, PASSWORD.as_bytes());
        block_on(send_typing_every_started_node(&args, &input, profile)).unwrap();
    }

    fn alice_revokes_the_second_device(&self) {
        let args = RevokeDeviceArgs {
            dial: DialArgs::default(),
            profile: ProfileArgs {
                profile: self.alice.first_profile.clone(),
                password_file: None,
            },
            node: self.alice.address.clone(),
            device: DeviceId::new(second_device_id(&self.alice)).unwrap(),
        };
        // The first device reads the served list, which names the second one.
        let (profile, _events) = observe_own_list(&self.alice);
        let mut stdin = Scripted::piped(format!("yes\n{PASSWORD}\n").as_bytes());
        let runtime = crate::notice_support::runtime();
        revoke_device(&args, &profile, &mut stdin, runtime.handle()).unwrap();
    }

    /// Bob runs `receive --expect-stdin` for `text`, with `--expect-sender` when a card is given.
    fn bob_receives(
        &self,
        text: &[u8],
        expect_sender: Option<PathBuf>,
    ) -> Result<(), CommandError> {
        let args = ReceiveArgs {
            dial: DialArgs::default(),
            profile: profile_args(&self.bob),
            node: self.nodes_of_bob(),
            network: NetworkIdBytes(NETWORK.to_vec()),
            card_out: self.folder.path().join("own.card"),
            timeout_secs: 30,
            expect_stdin: true,
            expect_sender,
        };
        let input = read_input(text, false).unwrap();
        let profile = self.bob_opens();
        let mut notices = notice_reporter(&profile).unwrap();
        block_on(receive(&args, &input, &profile, &mut notices))
    }

    /// Bob runs `add-contact` with the card of Alice: what it wrote to standard error.
    fn bob_adds_alice(&self) -> String {
        let args = AddContactArgs {
            dial: DialArgs::default(),
            profile: profile_args(&self.bob),
            contact: ContactSource::Card(self.alice_card_file()),
            network: NetworkIdBytes(NETWORK.to_vec()),
        };
        let (mut output, mut notes) = (Vec::new(), Vec::new());
        let profile = self.bob_opens();
        let adding = add_contact_through(connector(), &args, profile, &mut output, &mut notes);
        block_on(adding).unwrap();
        String::from_utf8(notes).unwrap()
    }

    /// Bob runs `send` of `text` to the card of Alice: its result and what it wrote to standard
    /// error.
    fn bob_writes(&self, text: &[u8]) -> (Result<(), CommandError>, String) {
        let args = SendArgs {
            dial: DialArgs::default(),
            profile: profile_args(&self.bob),
            node: self.nodes_of_bob(),
            network: NetworkIdBytes(NETWORK.to_vec()),
            to: self.alice_card_file(),
            card_out: None,
        };
        let input = read_input(text, false).unwrap();
        let mut notes = Vec::new();
        let profile = self.bob_opens();
        let sent = block_on(send_through(
            connector(),
            &args,
            &input,
            profile,
            &mut notes,
        ));
        (sent, String::from_utf8(notes).unwrap())
    }

    /// Bob runs the command `send` itself with `text` on its standard input, to a card of Alice and
    /// with an own node that nobody listens on.
    fn bob_writes_where_no_node_listens(&self, text: &[u8]) -> Result<(), CommandError> {
        let dead = DEAD_NODE.to_owned();
        let card = self.alice_card_naming(&dead);
        let args = SendArgs {
            dial: DialArgs::default(),
            profile: profile_args(&self.bob),
            node: vec![dead],
            network: NetworkIdBytes(NETWORK.to_vec()),
            to: card_file(self.folder.path(), "dead.card", &card),
            card_out: None,
        };
        let input = read_input(text, false).unwrap();
        block_on(send(&args, &input, self.bob_opens()))
    }

    /// The texts that wait in the request of Alice, oldest first.
    fn waiting(&self) -> Vec<Vec<u8>> {
        let profile = self.bob_opens();
        let alice = profile
            .held_contact_account(&self.alice_card())
            .unwrap()
            .unwrap();
        let kept = profile.message_request_texts(&alice).unwrap();
        kept.texts()
            .iter()
            .map(|text| text.text().to_vec())
            .collect()
    }
}

/// The line that says that one text was deleted.
fn one_deleted() -> String {
    format!("{DELETED_TEXTS} 1\n")
}

#[test]
fn expect_sender_refuses_the_texts_of_a_request_and_confirms_the_sender_once_it_is_a_contact() {
    let scene = Scene::with_the_text_of_a_revoked_device();
    scene.alice_writes(&scene.alice.first_profile, OF_ALICE);

    let refused = scene.bob_receives(OF_ALICE, Some(scene.alice_card_file()));

    assert!(
        matches!(refused, Err(CommandError::SenderNotConfirmed)),
        "{refused:?}"
    );
    assert_eq!(scene.waiting(), [OF_THE_THIEF, OF_ALICE], "nothing is lost");

    assert_eq!(scene.bob_adds_alice(), one_deleted());
    scene.alice_writes(&scene.alice.first_profile, b"to a contact");
    scene
        .bob_receives(b"to a contact", Some(scene.alice_card_file()))
        .unwrap();
}

#[test]
fn a_first_send_says_how_many_texts_of_the_request_it_deleted_also_when_it_sends_nothing() {
    let scene = Scene::with_the_text_of_a_revoked_device();
    let too_large = vec![b'x'; TOO_LARGE_FOR_A_MESSAGE];

    let (failed, notes) = scene.bob_writes(&too_large);

    assert!(
        matches!(
            failed,
            Err(CommandError::Sdk(SdkError::RequestAcceptedNotSent(_)))
        ),
        "{failed:?}"
    );
    assert_eq!(notes, one_deleted());
    let (sent, notes) = scene.bob_writes(b"the reply");
    assert!(sent.is_ok(), "{sent:?}");
    assert_eq!(notes, "", "the request is over");
}

#[test]
fn a_first_send_that_goes_out_says_how_many_texts_of_the_request_it_deleted() {
    let scene = Scene::with_the_text_of_a_revoked_device();

    let (sent, notes) = scene.bob_writes(b"the reply");

    assert!(sent.is_ok(), "{sent:?}");
    assert_eq!(notes, one_deleted());
}

#[test]
fn a_text_that_no_message_can_carry_is_refused_before_any_dial() {
    let scene = Scene::new();
    scene.alice_writes(&scene.alice.first_profile, OF_ALICE);
    scene.bob_receives(OF_ALICE, None).unwrap();
    let longest = vec![b'x'; OutgoingText::MAX_BYTES];
    let refused: [(Vec<u8>, OutgoingTextError); 3] = [
        (
            [longest.as_slice(), b"x"].concat(),
            OutgoingTextError::TooLong,
        ),
        (Vec::new(), OutgoingTextError::Empty),
        (b"xxxx\xFF".to_vec(), OutgoingTextError::NotUtf8),
    ];

    for (text, expected) in refused {
        let error = scene.bob_writes_where_no_node_listens(&text).unwrap_err();

        assert!(
            matches!(&error, CommandError::TextNotSendable(cause) if *cause == expected),
            "{error:?}"
        );
        assert_eq!(
            error.to_string(),
            "the text cannot be sent; no node was asked and nothing was sent"
        );
        let cause = error
            .source()
            .expect("the refusal of the text is the source");
        assert_eq!(cause.to_string(), expected.to_string());
        assert!(!format!("{error:?}{error}").contains("xxxx"), "{expected}");
        assert_eq!(scene.waiting(), [OF_ALICE], "{expected}");
    }

    let not_reached = scene.bob_writes_where_no_node_listens(&longest);
    assert!(
        matches!(not_reached, Err(CommandError::Sdk(SdkError::Transport(_)))),
        "a text of the limit goes as far as the node: {not_reached:?}"
    );
}
