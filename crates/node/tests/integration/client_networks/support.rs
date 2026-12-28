// SPDX-License-Identifier: AGPL-3.0-only
//! A node with two private networks, and the same account in each of its sets.

use std::{
    num::{NonZeroU8, NonZeroU64, NonZeroUsize},
    path::{Path, PathBuf},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use libp2p::PeerId;
use pigeon_crypto::{
    admission_token::AdmissionToken,
    handle::{
        index_key::{HandleIndexKey, HandleSuffix, IndexKind},
        name::HandleName,
    },
    identity_records::handle_entry::HandleEntryDraft,
    network_access_proof::AccessConnection,
    signature_gate::VerificationGate,
};
use pigeon_node::{
    admission_tokens::TokenId,
    connection_gate::{SourceKeys, SourcePrefix},
    directory::{
        Admitted, DIRECTORY_DB_FILE, DirectoryService, DirectoryStores, PublishLimits, Requester,
    },
    intro::{IntroStore, QueueKind, wiring::INTRO_DB_FILE},
    mailbox_v1::Peers,
    networks::NetworkSet,
    records::{
        handle_entry::HandleStoreSetup,
        identity_doc::{IdentityAdmission, NetworkAdmission},
    },
    store::{AdmissionTokenFile, MAILBOX_DB_FILE},
};
use pigeon_platform::clock::SystemClock;
use pigeon_proto::{
    challenge::ChallengeNonce,
    directory::{
        DirectoryRequest, DirectoryResponse, HandleIndexKind, HandlePublishOutcome, ProveAccess,
        RecordKind,
    },
    handle_entry::HandleKind,
    identity_records::NetworkId,
    mailbox_v1::{
        AdmissionTokenBytes, ChallengeRequest, Request, Response, limits::ADMISSION_TOKEN_BYTES,
    },
};

use rusqlite::Connection;

use crate::common::{
    TestClient,
    intro_node::{INTRO_BLOB_BYTES, IntroNode, ServedIntro, queue_key_of},
    mailbox_owner::{Owner, register_request_with_token},
    records::{Account, Device},
};

/// The first private network of the tests, and its flag form.
pub const ONE: &str = "one";
const ONE_HEX: &str = "6f6e65";
/// The second one.
pub const TWO: &str = "two";
const TWO_HEX: &str = "74776f";
/// The time of the clock of every node of the tests.
pub const NOW_MS: u64 = 1_800_000_000_000;
/// A network that no node of the tests has.
pub const ABSENT: &str = "absent";

/// The flags of a node that serves [`ONE`] and [`TWO`] beside an open public
/// network.
pub fn flags() -> Vec<String> {
    [
        // One request after the other from one client: no rate is under test.
        "--mailbox-admission",
        "open",
        "--max-mailboxes",
        "8",
        "--private-network",
        &format!("{ONE_HEX},{TWO_HEX}"),
        "--private-max-mailboxes",
        &format!("{ONE_HEX}=4,{TWO_HEX}=4"),
        "--requests-per-second",
        "1000",
        "--request-burst",
        "1000",
    ]
    .map(str::to_owned)
    .to_vec()
}

/// A node of [`flags`] with its sets open and empty.
pub fn node() -> IntroNode {
    let flags = flags();
    let flags: Vec<&str> = flags.iter().map(String::as_str).collect();
    with_tokens(IntroNode::new(&flags), 4)
}

/// The token number `n` of `network` on the nodes of the tests.
fn token(network: &str, n: u8) -> AdmissionToken {
    let mut bytes = [n; ADMISSION_TOKEN_BYTES];
    bytes[0] = network.as_bytes()[0];
    AdmissionToken::from_wire(&AdmissionTokenBytes::from_array(&bytes))
}

/// The admission tokens of the private `network` on `node`, as the commands of the
/// owner open them.
fn token_file(node: &IntroNode, network: &str) -> AdmissionTokenFile {
    AdmissionTokenFile::open(&folder(node, network).join(MAILBOX_DB_FILE)).unwrap()
}

/// `node` with its sets open and `tokens` admission tokens for [`ONE`] and for [`TWO`].
/// The tokens are issued between two starts: a node that runs gets none.
pub fn with_tokens(node: IntroNode, tokens: u8) -> IntroNode {
    drop(node.open_networks().unwrap());
    for network in [ONE, TWO] {
        let mut file = token_file(&node, network);
        for n in 0..tokens {
            let most = NonZeroU64::from(NonZeroU8::MAX);
            file.issue(&token(network, n).hash(), NOW_MS + 3_600_000, NOW_MS, most)
                .unwrap();
        }
    }
    node.with_networks()
}

pub fn id(network: &str) -> NetworkId {
    NetworkId::new(network.as_bytes().to_vec()).unwrap()
}

/// The folder of the files of `network` on `node`: the data directory for the
/// public one.
pub fn folder(node: &IntroNode, network: &str) -> PathBuf {
    if network == "public" {
        return node.data_dir().to_owned();
    }
    let networks = node.config.private_networks().unwrap();
    let found = networks.iter().find(|one| one.id() == &id(network));
    let name = found.unwrap().instance_name().clone();
    node.data_dir().join("networks").join(name.as_str())
}

/// The folder of the empty set of `node`.
pub fn empty_folder(node: &IntroNode) -> PathBuf {
    node.data_dir().join("networks/none")
}

/// `request` answered by `service`, whose gate is never full here.
pub fn answer(service: &DirectoryService, request: DirectoryRequest) -> DirectoryResponse {
    let requester = Requester {
        source: Some(SourceKeys::single_level(SourcePrefix::V4(1))),
        at: std::time::Instant::now(),
    };
    let Admitted { request, share } = service.admit(&requester, request).unwrap();
    let response = service.handle(&requester, request).unwrap();
    drop(share);
    response
}

pub fn publish(kind: RecordKind, record: Vec<u8>) -> DirectoryRequest {
    DirectoryRequest::PublishRecord { kind, record }
}

/// The username entry of `account` in `network` for the index `kind`.
pub fn username(account: &Account, network: &str, kind: HandleIndexKind) -> DirectoryRequest {
    let name = HandleName::from_canonical(b"alice").unwrap();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let index = match kind {
        HandleIndexKind::FullHandle => IndexKind::FullHandle,
        HandleIndexKind::Name => IndexKind::Name,
    };
    let record = account
        .signer()
        .handle_entry(&HandleEntryDraft {
            kind: HandleKind::Entry,
            index,
            name: &name,
            network_id: &id(network),
            version: 1,
            clock_now: now.as_secs(),
            supersedes: None,
        })
        .unwrap();
    DirectoryRequest::PublishHandle {
        index_kind: kind,
        index_key: username_key(account, kind),
        record,
    }
}

pub fn username_key(account: &Account, kind: HandleIndexKind) -> [u8; 32] {
    let name = HandleName::from_canonical(b"alice").unwrap();
    let suffix = HandleSuffix::of(account.keys().account_id());
    match kind {
        HandleIndexKind::FullHandle => *HandleIndexKey::full_handle(&name, &suffix).as_bytes(),
        HandleIndexKind::Name => *HandleIndexKey::name(&name).as_bytes(),
    }
}

/// The directory of `network` on `node` through its own files, with an open
/// admission: how the tests put the first records of an account there, as an
/// open node would have.
pub fn filling_directory(node: &IntroNode, network: &str) -> DirectoryService {
    let gate = Arc::new(VerificationGate::for_tests(
        NonZeroUsize::new(4).unwrap(),
        NonZeroUsize::new(4).unwrap(),
    ));
    let config = &node.config;
    let admission = NetworkAdmission::new(
        id(network),
        IdentityAdmission::Open {
            max_identities: NonZeroU64::new(10).unwrap(),
        },
    );
    DirectoryStores::open(
        &folder(node, network).join(DIRECTORY_DB_FILE),
        &node.peer,
        admission,
        config.prekey_limits().unwrap(),
        HandleStoreSetup {
            config: config.handles.config(config.max_total_bytes).unwrap(),
            clock: Arc::new(SystemClock),
        },
        &gate,
        PublishLimits::of_config(config).unwrap(),
    )
    .unwrap()
    .service()
}

/// The profile name of the account in the set of `network`.
pub fn profile_name(network: &str) -> String {
    format!("Alice in {network}")
}

/// Puts `account` with `device` whole into the set of `network`: each record, a
/// username and a message in the intro queue, all of them other bytes than in any
/// other set.
pub fn fill_account(node: &IntroNode, network: &str, account: &Account, device: &Device) {
    let service = filling_directory(node, network);
    let batch = account.batch(&node.peer, device, 1, 5);
    for request in [
        publish(RecordKind::IdentityDoc, account.doc(1, &[network])),
        publish(RecordKind::DeviceList, account.list(1, device)),
        publish(
            RecordKind::Profile,
            account.profile(1, &profile_name(network)),
        ),
        DirectoryRequest::PublishBundle(Box::new(account.bundle(device, 1))),
        DirectoryRequest::PublishPrekeys(Box::new(batch)),
        username(account, network, HandleIndexKind::FullHandle),
        username(account, network, HandleIndexKind::Name),
    ] {
        let response = answer(&service, request.clone());
        assert!(
            !matches!(
                response,
                DirectoryResponse::Error { .. }
                    | DirectoryResponse::PublishHandle(HandlePublishOutcome::Refused { .. })
            ),
            "{request:?} gave {response:?}"
        );
    }
    IntroStore::open(&folder(node, network).join(INTRO_DB_FILE))
        .unwrap()
        .insert(
            &queue_key_of(account, device),
            QueueKind::Stranger,
            1_800_000_000,
            &intro_blob(network),
        )
        .unwrap();
}

/// The message that [`fill_account`] leaves in the intro queue of a set.
pub fn intro_blob(network: &str) -> Vec<u8> {
    let fill = network.as_bytes()[0];
    vec![fill; INTRO_BLOB_BYTES]
}

/// A client whose connection to `served` is in `network`; the public one is the
/// network of a connection that opens none.
pub async fn client_in(served: &ServedIntro, network: &str) -> (TestClient, PeerId) {
    connected_in(TestClient::new(), served, network).await
}

/// As [`client_in`], for a `client` with an identity of its own.
pub async fn connected_in(
    mut client: TestClient,
    served: &ServedIntro,
    network: &str,
) -> (TestClient, PeerId) {
    let node = client.connect(&served.addr).await;
    if network != "public" {
        let request = DirectoryRequest::OpenNetwork {
            network_id: id(network),
        };
        assert_eq!(
            client.directory_request(node, request).await.unwrap(),
            DirectoryResponse::OpenNetwork
        );
    }
    (client, node)
}

/// The challenge for a proof of `account` on the connection of `client` to `node`.
pub async fn access_challenge(
    client: &mut TestClient,
    node: PeerId,
    account: &Account,
) -> ChallengeNonce {
    let challenge = ChallengeRequest::NetworkAccess(account.account_id_bytes());
    let answer = client.request_v1(node, Request::Challenge(challenge)).await;
    match answer.unwrap() {
        Response::Challenge { nonce } => nonce,
        other => panic!("no challenge: {other:?}"),
    }
}

/// The proof of `device` of `account` for the connection of `client` to `node` in
/// `network`, over `nonce`.
pub fn access_proof(
    client: &TestClient,
    node: PeerId,
    network: &str,
    (account, device): (&Account, &Device),
    nonce: &ChallengeNonce,
) -> ProveAccess {
    let connection = AccessConnection {
        network_id: &id(network),
        node_peer_id: &client.authenticated_peer(node).to_bytes(),
        client_peer_id: &client.local_peer_id().to_bytes(),
    };
    account.access_proof(device, &connection, nonce)
}

/// Proves `device` of `account` on the connection of `client` to `node`, which is in
/// `network`, and returns the answer.
pub async fn prove(
    client: &mut TestClient,
    node: PeerId,
    network: &str,
    who: (&Account, &Device),
) -> DirectoryResponse {
    let nonce = access_challenge(client, node, who.0).await;
    let proof = access_proof(client, node, network, who, &nonce);
    let request = DirectoryRequest::ProveAccess(Box::new(proof));
    client.directory_request(node, request).await.unwrap()
}

/// The answer to a proof that opens `networks`.
pub fn opens(networks: &[&str]) -> DirectoryResponse {
    DirectoryResponse::ProveAccess {
        networks: networks.iter().map(|network| id(network)).collect(),
        incomplete: false,
    }
}

/// A client whose connection to `served` is in `network` and proved that it is `device`
/// of `account`, whatever the node made of it.
pub async fn proven_in(
    served: &ServedIntro,
    network: &str,
    who: (&Account, &Device),
) -> (TestClient, PeerId) {
    let (mut client, node) = client_in(served, network).await;
    prove(&mut client, node, network, who).await;
    (client, node)
}

/// Asks the mailboxes of `set` from a source of its own, as the job of a request does.
pub fn ask_set(node: &IntroNode, set: &NetworkSet, request: &Request) -> Response {
    let peers = Peers {
        local: &node.peer,
        remote: &PeerId::random(),
        source: Some(SourceKeys::single_level(SourcePrefix::V4(7))),
        replica_treatment: false,
    };
    set.mailbox().handle(peers, request)
}

/// A `Register` of `owner` with a token of the private `network` that nobody spent.
pub fn admitted_register(node: &IntroNode, network: &str, owner: &Owner) -> Request {
    let unspent = token_file(node, network).list(NOW_MS).unwrap();
    let token = (0..=u8::MAX)
        .map(|n| token(network, n))
        .find(|token| {
            let id = TokenId::of(&token.hash());
            unspent.iter().any(|entry| entry.id == id)
        })
        .expect("a token nobody spent");
    register_request_with_token(&owner.record(1), &token)
}

/// Registers `owner` in the private `network` over `client`, with an admission
/// token of that network.
pub async fn register_in(
    served: &ServedIntro,
    network: &str,
    client: &mut TestClient,
    peer: PeerId,
    owner: &Owner,
) {
    let request = admitted_register(&served.node, network, owner);
    assert_eq!(
        client.request_v1(peer, request).await.unwrap(),
        Response::Register
    );
}

/// Every row of every table in the files of `folder`, as text.
pub fn rows_in(folder: &Path) -> Vec<String> {
    let mut found = Vec::new();
    for file in [DIRECTORY_DB_FILE, MAILBOX_DB_FILE, INTRO_DB_FILE] {
        let database = Connection::open(folder.join(file)).unwrap();
        let tables: Vec<String> = database
            .prepare(
                "SELECT name FROM sqlite_master
                 WHERE type = 'table' AND substr(name, 1, 7) <> 'sqlite_' ORDER BY name",
            )
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        for table in tables {
            let mut statement = database
                .prepare(&format!("SELECT * FROM \"{table}\""))
                .unwrap();
            let columns = statement.column_count();
            let rows = statement
                .query_map([], |row| {
                    (0..columns)
                        .map(|column| row.get_ref(column).map(|value| format!("{value:?}")))
                        .collect::<Result<Vec<_>, _>>()
                })
                .unwrap();
            found.extend(rows.map(|row| format!("{file} {table} {:?}", row.unwrap())));
        }
    }
    found
}
