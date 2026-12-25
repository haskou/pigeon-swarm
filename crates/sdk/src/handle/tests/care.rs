// SPDX-License-Identifier: AGPL-3.0-only
//! How far each command may be cut short (ADR 0028 section 2.9, "Caller cancels"): the table of
//! `Command::care`, the one place that classes it, and a dropped send that still completes.

use std::{future::pending, time::Duration};

use pigeon_crypto::clock::{Timer as _, timeout};
use pigeon_platform::timer::TokioTimer;

use super::{
    fixture::{Home, PASSWORD, network, no_unsent, roles, start, until, within},
    net::{Net, Script},
};
use crate::{
    ContactCard, MessagingTarget,
    handle::{
        ContactListPageSize, ConversationListPageSize, GatePassword, HistoryPageSize,
        LinkConfirmation, LinkingCodeText, MessageRequestPageSize, NewPassword, OutgoingText,
        OwnDeviceChangeId, PreviewLength, TypedSafetyNumber, TypedSeed,
        command::{Command, Reply},
        deletion::{self, DeletionRequest, Deletions},
        interrupts::{Care, Interrupts},
        lifecycle::lifecycle,
        linking::OfferId,
        receivers::{ReceiverId, ReceiverIds, Receivers},
        trust_calls::ClaimedAccount,
        username_command::UsernameCommand,
        wire::Slot,
    },
    identifiers::AccountId,
    messenger::{HistoryRowId, MessageId},
    profile::devices::own_observation::tests::Scene,
};

/// A change id of an owner thread that never ran: its command is built, not served.
fn own_device_change_id() -> OwnDeviceChangeId {
    OwnDeviceChangeId::of(0, crate::ChangeId::new(1))
}

fn receiver() -> ReceiverId {
    Receivers::<Net>::new(ReceiverIds::of_a_new_owner())
        .admit(&network(b"public"))
        .unwrap()
}

type Row = (&'static str, Command, Care);

/// The commands of the messenger that name no receiver id but a card or a node.
fn messenger_rows(card: &ContactCard) -> Vec<Row> {
    let (network, roles, receiver) = (network(b"public"), roles(), receiver());
    let card = || card.clone();
    let target = || MessagingTarget::from(card());
    vec![
        (
            "ContactCard",
            Command::ContactCard {
                roles: Slot::new(roles.clone()),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "PublishInbox",
            Command::PublishInbox {
                network: Slot::new(network.clone()),
                roles: Slot::new(roles.clone()),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "AddContact",
            Command::AddContact {
                card: Slot::new(card()),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "Send",
            Command::Send {
                receiver: Slot::new(receiver),
                target: Slot::new(target()),
                network: Slot::new(network.clone()),
                text: Slot::new(OutgoingText::new(b"text".to_vec()).unwrap()),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "SendUnsent",
            Command::SendUnsent {
                receiver: Slot::new(receiver),
                target: Slot::new(target()),
                row: Slot::new(HistoryRowId::from_bytes([7; 16])),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "Accept",
            Command::Accept {
                receiver: Slot::new(receiver),
                target: Slot::new(target()),
                network: Slot::new(network.clone()),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "ConfirmSenders",
            Command::ConfirmSenders {
                target: Slot::new(target()),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "TargetOfContact",
            Command::TargetOfContact {
                account: Slot::new(AccountId::from_crypto(
                    *pigeon_crypto::mothers::account_keys_b()
                        .unwrap()
                        .account_id(),
                )),
                roles: Slot::new(roles.clone()),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "RunDueRotations",
            Command::RunDueRotations {
                network: Slot::new(network),
                roles: Slot::new(roles),
                reply: Reply::channel().0,
            },
            Care::Interruptible,
        ),
    ]
}

/// The commands of the profile of the account: the own one and a contact's.
fn profile_rows(card: &ContactCard) -> Vec<Row> {
    let card = || card.clone();
    vec![
        (
            "OwnProfile",
            Command::OwnProfile {
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "StoredNode",
            Command::StoredNode {
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "KeepNode",
            Command::KeepNode {
                node: Slot::new(super::fixture::known_node(1)),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "PublishOwnProfile",
            Command::PublishOwnProfile {
                roles: Slot::new(roles()),
                edit: Slot::new(crate::ProfileEdit::default()),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "FetchContactProfile",
            Command::FetchContactProfile {
                target: Slot::new(MessagingTarget::from(card())),
                reply: Reply::channel().0,
            },
            Care::Interruptible,
        ),
        (
            "ChangePassword",
            Command::ChangePassword {
                current: Slot::new(GatePassword::new("password").unwrap()),
                new: Slot::new(NewPassword::new("a different long passphrase 42").unwrap()),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "CheckPaperSeed",
            Command::CheckPaperSeed {
                typed: Slot::new(TypedSeed::new("0").unwrap()),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "ContactProfile",
            Command::ContactProfile {
                account: Slot::new(crate::identifiers::AccountId::from_crypto(
                    *pigeon_crypto::mothers::account_keys_b()
                        .unwrap()
                        .account_id(),
                )),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
    ]
}

/// The commands on usernames and the add of a contact from a found entry.
fn username_rows() -> Vec<Row> {
    let (network, roles) = (network(b"public"), roles());
    let name =
        || Slot::new(pigeon_crypto::handle::name::HandleName::from_canonical(b"alice").unwrap());
    let entry = crate::profile::username::AccountHandle {
        account_id: [7; 32],
        name: pigeon_crypto::handle::name::HandleName::from_canonical(b"alice").unwrap(),
        version: 1,
        published_at: 1,
    };
    vec![
        (
            "AddContactFromEntry",
            Command::Username(UsernameCommand::AddFound {
                entry: Slot::new(entry),
                roles: Slot::new(roles.clone()),
                reply: Reply::channel().0,
            }),
            Care::Whole,
        ),
        (
            "PublishUsername",
            Command::Username(UsernameCommand::Publish {
                network: Slot::new(network.clone()),
                roles: Slot::new(roles.clone()),
                wanted: Slot::new(pigeon_core::handle_publication::Published {
                    name: pigeon_crypto::handle::name::HandleName::from_canonical(b"alice")
                        .unwrap(),
                    state: pigeon_core::handle_publication::PublicationState::FindableByName,
                }),
                reply: Reply::channel().0,
            }),
            Care::Whole,
        ),
        (
            "WithdrawUsername",
            Command::Username(UsernameCommand::Withdraw {
                network: Slot::new(network.clone()),
                roles: Slot::new(roles.clone()),
                reply: Reply::channel().0,
            }),
            Care::Whole,
        ),
        (
            "RenameUsername",
            Command::Username(UsernameCommand::Rename {
                network: Slot::new(network.clone()),
                roles: Slot::new(roles.clone()),
                name: name(),
                reply: Reply::channel().0,
            }),
            Care::Whole,
        ),
        (
            "RenewUsernameIfDue",
            Command::Username(UsernameCommand::Renew {
                network: Slot::new(network.clone()),
                roles: Slot::new(roles.clone()),
                reply: Reply::channel().0,
            }),
            Care::Whole,
        ),
        (
            "UsernameStatus",
            Command::Username(UsernameCommand::Status {
                network: Slot::new(network.clone()),
                reply: Reply::channel().0,
            }),
            Care::Whole,
        ),
        (
            "FindUsername",
            Command::Username(UsernameCommand::Find {
                network: Slot::new(network.clone()),
                roles: Slot::new(roles.clone()),
                name: name(),
                suffix: Slot::new(pigeon_crypto::handle::index_key::HandleSuffix::from_bytes(
                    [1; 10],
                )),
                reply: Reply::channel().0,
            }),
            Care::Interruptible,
        ),
        (
            "SearchUsernames",
            Command::Username(UsernameCommand::Search {
                network: Slot::new(network),
                roles: Slot::new(roles),
                name: name(),
                reply: Reply::channel().0,
            }),
            Care::Interruptible,
        ),
    ]
}

/// The commands on the trust of a contact: they ask no node.
fn trust_rows() -> Vec<Row> {
    let account = || {
        Slot::new(crate::identifiers::AccountId::from_crypto(
            *pigeon_crypto::mothers::account_keys_b()
                .unwrap()
                .account_id(),
        ))
    };
    let typed = || Slot::new(TypedSafetyNumber::new("0").unwrap());
    vec![
        (
            "HeldAccountOfClaim",
            Command::HeldAccountOfClaim {
                claim: Slot::new(ClaimedAccount::new(&[7; 32])),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "ContactTrust",
            Command::ContactTrust {
                peer: account(),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "ContactSafetyNumber",
            Command::ContactSafetyNumber {
                peer: account(),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "VerifyContact",
            Command::VerifyContact {
                peer: account(),
                typed: typed(),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "ReconfirmContact",
            Command::ReconfirmContact {
                peer: account(),
                typed: typed(),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
    ]
}

/// The commands on one stored contact: the delete is one store transaction, which must not stop
/// half way; the name the user gave it is one store call, and its row is a run of store reads and
/// signature checks with no await.
fn contact_rows(account: &AccountId) -> Vec<Row> {
    vec![
        (
            "ContactDeviceChanges",
            Command::ContactDeviceChanges {
                account: Slot::new(*account),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "AcknowledgeContactDeviceChange",
            Command::AcknowledgeContactDeviceChange {
                change: Slot::new(super::contact_device_notices::a_line()),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "DeleteContact",
            Command::DeleteContact {
                account: Slot::new(*account),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "SetContactLocalName",
            Command::SetContactLocalName {
                account: Slot::new(*account),
                name: Slot::new(None),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "ContactLocalName",
            Command::ContactLocalName {
                account: Slot::new(*account),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "ContactRow",
            Command::ContactRow {
                account: Slot::new(*account),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
    ]
}

/// The reads of the contact list: store reads and signature checks on the owner thread, with no
/// await and no node, so nothing could cut it.
fn contact_list_rows() -> Vec<Row> {
    vec![
        (
            "ContactList",
            Command::ContactList {
                cursor: Slot::new(None),
                size: Slot::new(ContactListPageSize::default()),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "ContactNames",
            Command::ContactNames {
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
    ]
}

/// The commands of the message requests: two reads, two deletes and the setting that refuses
/// strangers, each one store call or transaction on the owner thread with no await and no node, so
/// nothing could cut them.
fn message_request_rows(account: &AccountId) -> Vec<Row> {
    vec![
        (
            "MessageRequests",
            Command::MessageRequests {
                cursor: Slot::new(None),
                size: Slot::new(MessageRequestPageSize::new(1).unwrap()),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "MessageRequestTexts",
            Command::MessageRequestTexts {
                account: Slot::new(*account),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "DeleteMessageRequest",
            Command::DeleteMessageRequest {
                account: Slot::new(*account),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "DeleteMessageRequests",
            Command::DeleteMessageRequests {
                requests: Slot::new(Vec::new()),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "RefusesStrangers",
            Command::RefusesStrangers {
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "SetRefuseStrangers",
            Command::SetRefuseStrangers {
                refuse: Slot::new(true),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
    ]
}

/// The commands of the local history: reads, a mark and one delete, each a short store call.
fn history_rows(account: &AccountId) -> Vec<Row> {
    vec![
        (
            "HistoryPage",
            Command::HistoryPage {
                account: Slot::new(*account),
                cursor: Slot::new(None),
                size: Slot::new(HistoryPageSize::default()),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "Conversations",
            Command::Conversations {
                cursor: Slot::new(None),
                size: Slot::new(ConversationListPageSize::default()),
                preview: Slot::new(PreviewLength::default()),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "MarkConversationRead",
            Command::MarkConversationRead {
                account: Slot::new(*account),
                place: Slot::new(super::read_place::a_place()),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "DeleteConversation",
            Command::DeleteConversation {
                account: Slot::new(*account),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "HistoryUsage",
            Command::HistoryUsage {
                account: Slot::new(*account),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "SetHistoryRetention",
            Command::SetHistoryRetention {
                retention: Slot::new(None),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "HistoryRetention",
            Command::HistoryRetention {
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
    ]
}

/// The commands of the durable outbox: four store reads and one resend, which is a `Whole` command
/// because a copy must not stop between the node taking it and its row saying so.
fn outbox_rows(account: &AccountId, card: &ContactCard) -> Vec<Row> {
    vec![
        (
            "KeepText",
            Command::KeepText {
                account: Slot::new(*account),
                row: Slot::new(HistoryRowId::from_bytes([7; 16])),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "OutboxState",
            Command::OutboxState {
                id: Slot::new(MessageId::from_bytes([7; 16])),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "OutboxStates",
            Command::OutboxStates {
                ids: Slot::new(vec![MessageId::from_bytes([7; 16])]),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "DeliveryOfRows",
            Command::DeliveryOfRows {
                ids: Slot::new(Vec::new()),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "ContactsToSend",
            Command::ContactsToSend {
                cursor: Slot::new(None),
                size: Slot::new(ContactListPageSize::default()),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "UnsentTexts",
            Command::UnsentTexts {
                account: Slot::new(*account),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "AccountsWithUnsent",
            Command::AccountsWithUnsent {
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "ResendQueued",
            Command::ResendQueued {
                receiver: Slot::new(receiver()),
                account: Slot::new(*account),
                target: Slot::new(MessagingTarget::from(card)),
                network: Slot::new(network(b"public")),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
    ]
}

/// The commands that run no request: the re-check and the linking state.
fn state_rows() -> Vec<Row> {
    vec![
        (
            "RotationStatus",
            Command::RotationStatus {
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "StartRecheck",
            Command::StartRecheck {
                networks: Slot::new(Vec::new()),
                settings: Slot::new(crate::RecheckSettings::default()),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "StopRecheck",
            Command::StopRecheck {
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "OwnDevices",
            Command::OwnDevices {
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "OwnDeviceNotices",
            Command::OwnDeviceNotices {
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "AnswerOwnDeviceChange",
            Command::AnswerOwnDeviceChange {
                change: Slot::new(own_device_change_id()),
                answer: Slot::new(crate::NoticeAnswer::Mine),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "LinkingStatus",
            Command::LinkingStatus {
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "CancelLinking",
            Command::CancelLinking {
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
    ]
}

/// The commands of the existing device's side of device linking.
fn linking_rows() -> Vec<Row> {
    let offer = OfferId::first(0);
    vec![
        (
            "LinkOffer",
            Command::LinkOffer {
                code: Slot::new(LinkingCodeText::new("PSW1".to_owned()).unwrap()),
                reply: Reply::channel().0,
            },
            Care::Interruptible,
        ),
        (
            "LinkConfirm",
            Command::LinkConfirm {
                offer: Slot::new(offer),
                how: Slot::new(LinkConfirmation::DisplayedMatch),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "LinkSend",
            Command::LinkSend {
                offer: Slot::new(offer),
                password: Slot::new(GatePassword::new("password").unwrap()),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "LinkConfirmAccountNumber",
            Command::LinkConfirmAccountNumber {
                offer: Slot::new(offer),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "LinkApplyReply",
            Command::LinkApplyReply {
                offer: Slot::new(offer),
                roles: Slot::new(roles()),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
    ]
}

/// The commands that name a receiver.
fn receiver_rows() -> Vec<Row> {
    let (receiver, wait) = (receiver(), std::time::Duration::from_secs(1));
    vec![
        (
            "Poll",
            Command::Poll {
                receiver: Slot::new(receiver),
                reply: Reply::channel().0,
            },
            Care::Interruptible,
        ),
        (
            "PollLinking",
            Command::PollLinking {
                receiver: Slot::new(receiver),
                reply: Reply::channel().0,
            },
            Care::Interruptible,
        ),
        (
            "Receive",
            Command::Receive {
                receiver: Slot::new(receiver),
                timeout: Slot::new(wait),
                interval: Slot::new(wait),
                reply: Reply::channel().0,
            },
            Care::Interruptible,
        ),
        (
            "ConfirmDelivered",
            Command::ConfirmDelivered {
                receiver: Slot::new(receiver),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "LastMailboxError",
            Command::LastMailboxError {
                receiver: Slot::new(receiver),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "LastIntroError",
            Command::LastIntroError {
                receiver: Slot::new(receiver),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "InboxReads",
            Command::InboxReads {
                receiver: Slot::new(receiver),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
        (
            "CloseReceiver",
            Command::CloseReceiver {
                receiver: Slot::new(receiver),
                reply: Reply::channel().0,
            },
            Care::Whole,
        ),
    ]
}

/// One command of every kind, with the care the table of ADR 0028 section 2.9 gives it.
fn every_command(account: pigeon_crypto::account::AccountId, card: &ContactCard) -> Vec<Row> {
    let mut rows = messenger_rows(card);
    rows.extend(profile_rows(card));
    rows.extend(username_rows());
    rows.extend(trust_rows());
    rows.extend(contact_rows(&AccountId::from_crypto(account)));
    rows.extend(contact_list_rows());
    rows.extend(message_request_rows(&AccountId::from_crypto(account)));
    rows.extend(history_rows(&AccountId::from_crypto(account)));
    rows.extend(outbox_rows(&AccountId::from_crypto(account), card));
    rows.extend(state_rows());
    rows.extend(linking_rows());
    rows.extend(receiver_rows());
    rows
}

#[test]
fn every_command_has_the_care_of_the_table() {
    let scene = Scene::new();
    let card = super::fixture::card_of(&scene.account_id());

    let table = every_command(scene.account_id(), &card);

    assert_eq!(table.len(), 80, "one row per command");
    for (name, command, care) in table {
        assert_eq!(command.care(), care, "{name}");
    }
}

#[test]
fn only_the_reads_the_rotation_run_and_the_offer_may_be_cut_short() {
    let scene = Scene::new();
    let card = super::fixture::card_of(&scene.account_id());

    let cut: Vec<&str> = every_command(scene.account_id(), &card)
        .into_iter()
        .filter(|(_, command, _)| command.care() == Care::Interruptible)
        .map(|(name, _, _)| name)
        .collect();

    assert_eq!(
        cut,
        [
            "RunDueRotations",
            "FetchContactProfile",
            "FindUsername",
            "SearchUsernames",
            "LinkOffer",
            "Poll",
            "PollLinking",
            "Receive"
        ]
    );
}

#[tokio::test]
async fn a_send_whose_caller_left_still_completes_at_the_node() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let handle = start(&home, &script).await;
        let receiver = handle
            .publish_inbox(&network(b"public"), &roles())
            .await
            .unwrap();
        let scene = Scene::new();
        let card = super::fixture::card_of(&scene.account_id());
        // The publication dialled the directory once already: only the dials at the address of
        // the card are the send's own.
        let passed_before = Script::count(&script.directory_passed);
        let send_dials = || {
            let at_card = super::fixture::card_address();
            let dialled = script.dialled_at("directory");
            dialled
                .iter()
                .filter(|address| **address == at_card)
                .count()
        };
        script.hold_directory();
        let sending = handle.send(
            receiver,
            &card,
            &network(b"public"),
            OutgoingText::new(b"never read".to_vec()).unwrap(),
        );
        until(|| send_dials() == 1).await;

        drop(sending);
        TokioTimer.sleep(STILL_RUNNING).await;
        script.directory_gate.open();

        until(|| Script::count(&script.directory_passed) == passed_before + 1).await;
        assert!(
            handle.rotation_status().await.is_ok(),
            "the owner finished the send and serves on"
        );
    })
    .await;
}

#[tokio::test]
async fn the_outbox_commands_reach_the_messenger_and_answer_what_it_answers() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let handle = start(&home, &script).await;
        let receiver = handle
            .publish_inbox(&network(b"public"), &roles())
            .await
            .unwrap();
        let scene = Scene::new();
        let account = AccountId::from_crypto(scene.account_id());
        let card = super::fixture::card_of(&scene.account_id());

        let state = handle.outbox_state(MessageId::from_bytes([7; 16])).await;
        let states = handle
            .outbox_states(vec![MessageId::from_bytes([7; 16])])
            .await;
        let resent = handle
            .resend_queued(receiver, &account, &card, &network(b"public"))
            .await;

        assert_eq!(state.unwrap(), None, "no copy has this id");
        let states: Vec<_> = states.unwrap().into_iter().map(Result::unwrap).collect();
        assert_eq!(
            states,
            [None],
            "the page of one id has the answer of the single read"
        );
        assert_eq!(
            resent.unwrap(),
            crate::ResendReport::default(),
            "nothing is queued for that account: the messenger counts nothing"
        );
    })
    .await;
}

/// How long a command that must not end is given before the test calls it still running.
const STILL_RUNNING: Duration = Duration::from_millis(100);

/// The reasons that may cut a command short.
#[derive(Clone, Copy)]
enum Reason {
    Shutdown,
    CallerLeft,
    /// A request to delete the profile with the right password.
    AllowedDeletion,
}

/// A held operation (a run of due rotations behind a stalling node never ends by itself) driven
/// under the signals of the session: `Some(None)` when it was cut short, `None` when it still ran
/// after the time given.
async fn drive_a_held_operation(care: Care, reason: Reason) -> Option<Option<()>> {
    let home = Home::new();
    let profile = (home.opener())().unwrap();
    let (shared, shutdown, _end) = lifecycle();
    let (ask, asked) = deletion::requests();
    let mut interrupts = Interrupts::new(
        shutdown,
        Deletions::new(asked, &profile),
        no_unsent(&profile),
    );
    let (mut reply, answer) = Reply::<Duration>::channel();
    let (deletion_reply, _waiting) = Reply::<()>::channel();
    match reason {
        Reason::Shutdown => shared.request_shutdown(),
        Reason::CallerLeft => drop(answer),
        Reason::AllowedDeletion => ask
            .try_send(DeletionRequest::DeleteThisDeviceProfile {
                password: Slot::new(
                    GatePassword::new(std::str::from_utf8(PASSWORD).unwrap()).unwrap(),
                ),
                reply: deletion_reply,
            })
            .ok()
            .unwrap(),
    }
    timeout(
        &TokioTimer,
        STILL_RUNNING,
        interrupts.drive(care, &mut reply, pending::<()>()),
    )
    .await
    .ok()
}

#[tokio::test]
async fn a_shutdown_an_allowed_deletion_or_a_caller_that_left_cuts_a_held_interruptible_command() {
    within(async {
        for reason in [
            Reason::Shutdown,
            Reason::CallerLeft,
            Reason::AllowedDeletion,
        ] {
            assert_eq!(
                drive_a_held_operation(Care::Interruptible, reason).await,
                Some(None),
                "the held command is dropped at once, so close() returns without waiting for it"
            );
        }
    })
    .await;
}

#[tokio::test]
async fn a_shutdown_an_allowed_deletion_or_a_caller_that_left_never_cuts_a_whole_command() {
    within(async {
        for reason in [
            Reason::Shutdown,
            Reason::CallerLeft,
            Reason::AllowedDeletion,
        ] {
            assert_eq!(
                drive_a_held_operation(Care::Whole, reason).await,
                None,
                "the command still runs after the signal"
            );
        }
    })
    .await;
}
