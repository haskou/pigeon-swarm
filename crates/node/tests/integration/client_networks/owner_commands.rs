// SPDX-License-Identifier: AGPL-3.0-only
//! The commands of the owner beside a running node: who they bring into a private network,
//! who they take out, and where a token of one network is good.

use std::{
    path::PathBuf,
    time::{Duration, Instant},
};

use pigeon_node::{
    admission_cli::{self, AdmissionCommand},
    admission_tokens::TokenId,
    intro::{IntroStore, QueueKind, wiring::INTRO_DB_FILE},
    network_member_cli::{self, MemberAction, MemberCommand},
    store::MAILBOX_DB_FILE,
};
use pigeon_platform::clock::SystemClock;
use pigeon_proto::{
    directory::{DirectoryRequest, DirectoryResponse, ErrorCode, RecordKind},
    mailbox_v1::{ErrorCode as MailboxError, Response},
};

use super::support::{
    ONE, TWO, admitted_register, client_in, fill_account, flags, folder, id, intro_blob, node,
    opens, prove, proven_in, rows_in, with_tokens,
};
use crate::common::{
    intro_node::{IntroNode, queue_key_of},
    mailbox_owner::Owner,
    records::{Account, Device},
};

/// How long an account may wait for the node after `add`.
const TAKEN_WITHIN: Duration = Duration::from_secs(2);

/// Ends a test whose node never does what it waits for.
const HANG_GUARD: Duration = Duration::from_secs(30);

/// The time of the clock of the test node, in seconds.
const STORED_AT: i64 = 1_800_000_000;

/// Runs `action` in [`ONE`] as the command does, and returns what it prints.
fn member_command(node: &IntroNode, action: MemberAction) -> String {
    let command = MemberCommand {
        network: id(ONE),
        action,
    };
    let mut out = Vec::new();
    network_member_cli::run(&command, &node.config, &mut out).unwrap();
    String::from_utf8(out).unwrap()
}

/// The file with `doc` and `list`, in the folder `outside`.
fn member_file(outside: &tempfile::TempDir, doc: Vec<u8>, list: Vec<u8>) -> PathBuf {
    let mut bytes = Vec::new();
    for record in [doc, list] {
        bytes.extend(u32::try_from(record.len()).unwrap().to_be_bytes());
        bytes.extend(record);
    }
    let path = outside.path().join("member");
    std::fs::write(&path, bytes).unwrap();
    path
}

fn fetch(account: &Account) -> DirectoryRequest {
    DirectoryRequest::FetchRecord {
        kind: RecordKind::IdentityDoc,
        account_id: account.account_id_bytes(),
    }
}

fn not_found() -> DirectoryResponse {
    DirectoryResponse::error(ErrorCode::NotFound)
}

/// The device proved itself before it was in the network: a connection takes one proof.
#[tokio::test]
async fn an_account_added_beside_the_running_node_gets_in_within_two_seconds() {
    let node = node();
    let looks = tokio::spawn(node.networks.as_ref().unwrap().member_looks());
    let served = node.serve().await;
    let (account, device) = (Account::alice(), Device::new(1));
    let (mut client, peer) = client_in(&served, ONE).await;
    let proof = prove(&mut client, peer, ONE, (&account, &device)).await;
    assert_eq!(proof, opens(&[]));
    let refused = client.directory_request(peer, fetch(&account)).await;
    assert_eq!(refused.unwrap(), not_found());

    let outside = tempfile::tempdir().unwrap();
    let file = member_file(&outside, account.doc(1, &[ONE]), account.list(1, &device));
    member_command(&served.node, MemberAction::Add { file });
    let added = Instant::now();
    loop {
        let answer = client.directory_request(peer, fetch(&account)).await;
        assert!(added.elapsed() < TAKEN_WITHIN, "the node did not take it");
        if answer.unwrap() != not_found() {
            break;
        }
    }
    looks.abort();
}

/// No look runs here: the grant is read from the file.
#[tokio::test]
async fn a_removal_ends_the_access_at_the_next_request() {
    let mut node = node();
    let (account, device) = (Account::alice(), Device::new(1));
    fill_account(&node, ONE, &account, &device);
    node.networks = None;
    let served = node.with_networks().serve().await;
    let (mut client, peer) = proven_in(&served, ONE, (&account, &device)).await;
    let before = client.directory_request(peer, fetch(&account)).await;
    assert!(matches!(before, Ok(DirectoryResponse::FetchRecord { .. })));

    let account_id = account.account_id_bytes();
    member_command(&served.node, MemberAction::Remove { account_id });

    let after = client.directory_request(peer, fetch(&account)).await;
    assert_eq!(after.unwrap(), not_found());
}

/// The files are read beside the running node, as an owner could.
#[tokio::test]
async fn the_look_deletes_the_intro_queue_of_a_revoked_device_and_of_a_removed_account() {
    let mut node = node();
    let (account, [first, second]) = (Account::alice(), [Device::new(1), Device::new(2)]);
    fill_account(&node, ONE, &account, &first);
    let outside = tempfile::tempdir().unwrap();
    let add = |node: &IntroNode, version, list| {
        let file = member_file(&outside, account.doc(version, &[ONE]), list);
        member_command(node, MemberAction::Add { file });
    };
    add(&node, 2, account.list_of(2, &[&first, &second]));
    let queues = IntroStore::open(&folder(&node, ONE).join(INTRO_DB_FILE)).unwrap();
    let blob = intro_blob(ONE);
    let queue = queue_key_of(&account, &second);
    queues
        .insert(&queue, QueueKind::Stranger, STORED_AT, &blob)
        .unwrap();
    let waiting = || {
        [&first, &second].map(|device| {
            let queue = queue_key_of(&account, device);
            queues.read(&queue, 0, 10, usize::MAX).unwrap().len()
        })
    };
    let becomes = async |expected: [usize; 2]| {
        let deadline = Instant::now() + HANG_GUARD;
        while waiting() != expected {
            assert!(Instant::now() < deadline, "{:?}", waiting());
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    node.networks = None;
    let node = node.with_networks();
    let looks = tokio::spawn(node.networks.as_ref().unwrap().member_looks());
    assert_eq!(waiting(), [1, 1]);

    add(&node, 3, account.list_revoking(3, &[&first], &[&second]));
    becomes([1, 0]).await;

    let account_id = account.account_id_bytes();
    member_command(&node, MemberAction::Remove { account_id });
    becomes([0, 0]).await;
    looks.abort();
}

#[tokio::test]
async fn a_token_of_one_network_opens_nothing_in_another() {
    let flags = flags().join(" ");
    let flags = flags.replace("--mailbox-admission open", "--mailbox-admission token");
    let flags: Vec<&str> = flags.split(' ').collect();
    let served = with_tokens(IntroNode::new(&flags), 1).serve().await;
    let owner = Owner::new();
    for (network, expected) in [
        ("public", Response::Error(MailboxError::RegistrationClosed)),
        (TWO, Response::Error(MailboxError::RegistrationClosed)),
        (ONE, Response::Register),
    ] {
        let (mut client, peer) = client_in(&served, network).await;
        let register = admitted_register(&served.node, ONE, &owner);
        let answer = client.request_v1(peer, register).await.unwrap();
        assert_eq!(answer, expected, "{network}");
    }
}

#[test]
fn the_token_commands_work_on_the_registry_of_their_network_alone() {
    let flags = flags();
    let flags: Vec<&str> = flags.iter().map(String::as_str).collect();
    let node = with_tokens(IntroNode::new(&flags), 2);
    let run = |network: Option<&str>, command: &AdmissionCommand| {
        let mut out = Vec::new();
        let network = network.map(id);
        admission_cli::run(
            command,
            &node.config,
            network.as_ref(),
            MAILBOX_DB_FILE,
            &SystemClock,
            &mut out,
        )
        .unwrap();
        String::from_utf8(out).unwrap()
    };
    let list = |network| run(network, &AdmissionCommand::List);
    assert_eq!(list(None), "");
    let (in_one, in_two) = (list(Some(ONE)), list(Some(TWO)));
    assert_eq!((in_one.lines().count(), in_two.lines().count()), (2, 2));
    let two = rows_in(&folder(&node, TWO));

    let (first, _) = in_one.split_once(' ').unwrap();
    let revoke = AdmissionCommand::Revoke {
        id: TokenId::parse(first).unwrap(),
    };
    assert_eq!(run(Some(ONE), &revoke), format!("revoked {first}\n"));

    let left: Vec<_> = in_one.lines().skip(1).collect();
    assert_eq!(list(Some(ONE)).lines().collect::<Vec<_>>(), left);
    assert_eq!(rows_in(&folder(&node, TWO)), two);
}
