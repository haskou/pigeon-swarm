// SPDX-License-Identifier: AGPL-3.0-only
//! `pigeon-node`: runs a node of the public network and of the private networks
//! its owner lists.
//!
//! Prints one `LISTEN <multiaddr>` line on stdout per active listen address
//! (the harness and the tests read them); everything else goes to the log on
//! stderr, which never contains blobs, proofs or keys.
//!
//! `pigeon-node operator-key create` makes the operator key file on the host (ADR 0031
//! section 5.1) and runs no node; `pigeon-node admission-token` issues, lists and
//! revokes the admission tokens of the node on a data directory and runs no node;
//! `pigeon-node network-member` adds, removes and lists the accounts of a private
//! network, also beside the running node; `pigeon-node object` stores, lists and removes
//! the objects of the node, also beside it, and orders the running node to pull one;
//! `pigeon-node invitation create` makes the public invitation of a stopped node.
//!
//! `pigeon-node health` does not run a node: it exits 0 only if the node on the
//! same data directory is listening and its store is writable (see
//! `pigeon_node::health`).

// A release build of this binary is compiled through `clippy-driver`
// (`bash tools/dev/product-artifact-check.sh build --release -p pigeon-node`; a release test or
// measurement build: `bash tools/dev/product-artifact-check.sh wrap cargo test --release -p pigeon-node`),
// so the shipped program is the linted program. A plain release build stops here.
#[cfg(all(not(clippy), not(debug_assertions)))]
compile_error!("release build without clippy-driver: use tools/dev/product-artifact-check.sh");

use std::{process::ExitCode, sync::Arc};

use clap::Parser as _;
use pigeon_crypto::{
    clock::Clock,
    node_keys::NodeInstance,
    node_pow::{OWN_DIFFICULTY, PowDifficulty},
};
use pigeon_node::{
    admission_cli::{self, AdmissionCommand},
    config::{Command, Config, operator_key},
    directory::DirectoryStores,
    health,
    identity::{
        KeyFiles, OpenedIdentity, open_identity,
        proof::{OwnProof, ensure_proof, grind_target},
    },
    intro::sweep::run_expiry_sweep,
    invitation_cli::{self, InvitationRequest},
    invitation_input::refuse_invitation_in_input,
    invitation_intake, logging,
    mailbox_v1::wiring::{NodeShared, build_public},
    network_member_cli::{self, MemberCommand},
    networks::open_networks,
    node::{Node, NodeError, NodeEvent},
    nonce_source::{NonceSource, SystemNonceSource},
    object_cli::{self, ObjectCommand},
    objects::{self, ObjectServing, ObjectStoreError},
    peer_cache::{self, PeerCache},
    private_network::{
        InstanceEnded, OpenedNetwork, PrivateInstance, RunningNetworks, open_private_networks,
    },
    status::unix_now,
    status_file::remove_status,
    status_publisher::StatusPublisher,
    store::{MAILBOX_DB_FILE, SqliteMailboxStore, StoreError},
};
use pigeon_node_charter::NodeCharter;
use pigeon_platform::{
    Hardening,
    clock::SystemClock,
    data_dir::{DataDirLock, prepare_locked},
    error_chain::chain_text,
    secure_process,
    terminal::UnbufferedStdout,
};
use pigeon_proto::identity_records::NetworkId;
use tokio::{
    signal::unix::{SignalKind, signal},
    sync::mpsc,
    task::JoinSet,
};

/// The status file of a previous run could not be removed.
#[derive(Debug, thiserror::Error)]
#[error("cannot remove the status file left by a previous run")]
struct StaleStatusError(#[source] std::io::Error);

/// Not `#[tokio::main]`: the process guards run before the runtime starts its
/// worker threads (see [`secure_process`]).
fn main() -> ExitCode {
    let hardening = match secure_process(
        pigeon_crypto::random::check_generator,
        pigeon_crypto::self_test::run,
    ) {
        Ok(hardening) => hardening,
        Err(err) => {
            eprintln!("pigeon-node: {}", chain_text(&err));
            return ExitCode::FAILURE;
        }
    };
    // Before the parser: it echoes a value it cannot read, and an invitation
    // given as a value would be echoed with its token.
    if let Err(err) = refuse_invitation_in_input(std::env::args_os(), std::env::vars_os()) {
        eprintln!("pigeon-node: {err}");
        return ExitCode::FAILURE;
    }
    let config = Config::parse();
    match &config.command {
        // Quiet on purpose: a healthcheck runs every few seconds.
        Some(Command::Health) => return run_health(&config),
        Some(Command::AdmissionToken { network, command }) => {
            return run_admission_token(&config, network.as_ref(), command);
        }
        Some(Command::NetworkMember(command)) => return run_network_member(&config, command),
        Some(Command::Object(command)) => return run_object(&config, command),
        Some(Command::InvitationCreate(request)) => return run_invitation_create(&config, request),
        Some(Command::OperatorKeyCreate) => return run_operator_key_create(&config),
        None => {}
    }
    // Not `.init()`: that would also bridge the `log` crate. The node drops
    // those records for now (yamux prints frame bodies at `trace`); see
    // `pigeon_node::logging`.
    let filter = std::env::var("RUST_LOG").ok();
    let installed = tracing::subscriber::set_global_default(logging::subscriber(
        std::io::stderr,
        filter.as_deref(),
    ));
    if let Err(err) = installed {
        eprintln!("pigeon-node: cannot install the log filter: {err}");
        return ExitCode::FAILURE;
    }
    if hardening == Hardening::Unsupported {
        tracing::warn!("this platform cannot disable core dumps for the node process");
    }
    // The runtime is built before `run` validates the configuration, and its
    // blocking-thread cap depends on validated values: the directory and mailbox
    // job bounds and the sweep (spec 4.5). The tokio default of 512 would let a
    // job past its bound wait in an unbounded pending queue.
    let blocking_threads = match config.blocking_threads() {
        Ok(threads) => threads,
        Err(err) => {
            eprintln!("pigeon-node: {err}");
            return ExitCode::FAILURE;
        }
    };
    let outcome = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .max_blocking_threads(blocking_threads)
        .build()
        .map_err(Box::<dyn std::error::Error>::from)
        .and_then(|runtime| runtime.block_on(run(config)));
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("pigeon-node: {}", chain_text(err.as_ref()));
            ExitCode::FAILURE
        }
    }
}

/// The standard output for a secret that is shown once (an admission token, an
/// invitation that holds one): written straight to its descriptor, so no buffer
/// of `std` keeps a copy that is never wiped.
fn secret_output(command: &str) -> Result<UnbufferedStdout, ExitCode> {
    UnbufferedStdout::new().map_err(|err| {
        eprintln!("pigeon-node {command}: cannot open the standard output: {err}");
        ExitCode::FAILURE
    })
}

/// `pigeon-node admission-token`: the answer on stdout, the reason on stderr.
/// It never starts the node, never creates the registry and never makes a key.
fn run_admission_token(
    config: &Config,
    network: Option<&NetworkId>,
    command: &AdmissionCommand,
) -> ExitCode {
    if let Err(err) = config.validate() {
        eprintln!("pigeon-node admission-token: {err}");
        return ExitCode::FAILURE;
    }
    let mut out = match secret_output("admission-token") {
        Ok(out) => out,
        Err(code) => return code,
    };
    let outcome = admission_cli::run(
        command,
        config,
        network,
        MAILBOX_DB_FILE,
        &SystemClock,
        &mut out,
    );
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("pigeon-node admission-token: {}", chain_text(&err));
            ExitCode::FAILURE
        }
    }
}

/// `pigeon-node network-member`: the answer on stdout, the reason on stderr. It never
/// starts the node and makes no file.
fn run_network_member(config: &Config, command: &MemberCommand) -> ExitCode {
    if let Err(err) = config.validate() {
        eprintln!("pigeon-node network-member: {err}");
        return ExitCode::FAILURE;
    }
    match network_member_cli::run(command, config, &mut std::io::stdout().lock()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("pigeon-node network-member: {}", chain_text(&err));
            ExitCode::FAILURE
        }
    }
}

/// `pigeon-node object`: the answer on stdout, the reason on stderr. It never starts the node.
fn run_object(config: &Config, command: &ObjectCommand) -> ExitCode {
    if let Err(err) = config.validate() {
        eprintln!("pigeon-node object: {err}");
        return ExitCode::FAILURE;
    }
    match object_cli::run(command, config, &mut std::io::stdout().lock()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("pigeon-node object: {}", chain_text(&err));
            ExitCode::FAILURE
        }
    }
}

/// `pigeon-node invitation create`: the invitation on stdout, or in the new file
/// of `--out`; the expiry and the id of the token, never the invitation, on
/// stderr. It never starts the node and never makes a key.
fn run_invitation_create(config: &Config, request: &InvitationRequest) -> ExitCode {
    if let Err(err) = config.validate() {
        eprintln!("pigeon-node invitation create: {err}");
        return ExitCode::FAILURE;
    }
    let mut out = match secret_output("invitation create") {
        Ok(out) => out,
        Err(code) => return code,
    };
    let outcome = invitation_cli::run(request, config, MAILBOX_DB_FILE, &SystemClock, &mut out);
    match outcome {
        Ok(made) => {
            eprintln!("expires_at_ms {}", made.expires_at_ms);
            if let Some(id) = made.token_id {
                eprintln!("token id {id}");
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("pigeon-node invitation create: {}", chain_text(&err));
            ExitCode::FAILURE
        }
    }
}

/// `pigeon-node health`: one line on stdout when healthy, the reason on stderr
/// otherwise; the exit code is what a container healthcheck reads.
fn run_health(config: &Config) -> ExitCode {
    if let Err(err) = config.validate() {
        eprintln!("pigeon-node health: {err}");
        return ExitCode::FAILURE;
    }
    // The same rule as the start (spec section 4.1), without creating anything:
    // a status file planted in a directory the node refuses must not read healthy.
    let data_dir = match pigeon_platform::data_dir::check(&config.data_dir) {
        Ok(data_dir) => data_dir,
        Err(err) => {
            eprintln!("pigeon-node health: unhealthy: {}", chain_text(&err));
            return ExitCode::FAILURE;
        }
    };
    let now = unix_now(&SystemClock);
    match health::check_report(data_dir.path(), now, config.status_max_age_secs) {
        Ok(status) => {
            println!("healthy {}", status.admission_summary());
            ExitCode::SUCCESS
        }
        Err(reason) => {
            eprintln!("pigeon-node health: unhealthy: {}", chain_text(&reason));
            ExitCode::FAILURE
        }
    }
}

/// `pigeon-node operator-key create`: makes the file of the operator key. It
/// takes no lock of the data directory, so it may run beside a serving node;
/// it prints the path and never the key.
fn run_operator_key_create(config: &Config) -> ExitCode {
    match operator_key::create(config, &NodeCharter::mint()) {
        Ok(path) => {
            println!("operator key file made: {}", path.display());
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("pigeon-node operator-key create: {}", chain_text(&err));
            ExitCode::FAILURE
        }
    }
}

/// Step 7 on a blocking thread, so the grind of a new proof never runs on the
/// runtime that will carry the swarm. The held lock of the data directory moves
/// in and out; a start that fails drops it with the process.
async fn ensure_own_proof(
    mut lock: DataDirLock,
    key: [u8; 32],
    target: PowDifficulty,
) -> Result<(DataDirLock, OwnProof), Box<dyn std::error::Error>> {
    let (lock, outcome) = tokio::task::spawn_blocking(move || {
        let outcome = ensure_proof(&mut lock, &key, target);
        (lock, outcome)
    })
    .await?;
    Ok((lock, outcome?))
}

/// The addresses of the invitation that `--invitation-file` names, or none. The
/// invitation is read, parsed whole and reduced to its addresses at once; the
/// token it may hold is dropped inside the intake.
fn read_invitation(config: &Config) -> Result<Vec<libp2p::Multiaddr>, Box<dyn std::error::Error>> {
    let Some(source) = &config.invitation_file else {
        return Ok(Vec::new());
    };
    let entries = invitation_intake::read_entries(source, &SystemClock)?;
    tracing::info!(addresses = entries.len(), "the invitation was read");
    Ok(entries)
}

/// The limits that no flag gives as they are, for the operator to read in the log.
fn log_derived_limits(config: &Config, store: &SqliteMailboxStore) {
    // The share of one mailbox follows from the total, the mailboxes held and
    // `--max-mailboxes` (spec section 4.5): the reason of a Put refused for it.
    tracing::info!(
        mailbox_byte_cap = store.mailbox_byte_cap(),
        "bytes one mailbox may hold at most"
    );
    if let Some(intro_budget_bytes) = config.raised_intro_budget() {
        tracing::info!(
            intro_budget_bytes,
            "the default intro budget is raised for the private networks"
        );
    }
}

/// The mailboxes of the public network. The log then names the limits that follow from them.
fn open_mailbox_store(config: &Config) -> Result<Arc<SqliteMailboxStore>, StoreError> {
    let path = config.data_dir.join(MAILBOX_DB_FILE);
    let store = SqliteMailboxStore::open(&path, config.store_limits())?;
    log_derived_limits(config, &store);
    Ok(Arc::new(store))
}

/// Before the node listens: no file of an object without a row stays (ADR 0009 section 2.10).
fn sweep_objects(config: &Config) -> Result<(), ObjectStoreError> {
    if let Some(files) = objects::sweep_at_start(&config.data_dir)? {
        tracing::info!(files, "the files of objects without a row were deleted");
    }
    Ok(())
}

/// The publisher, which reports what the relay and the forwarders of the node pass on.
fn counting_traffic(
    publisher: StatusPublisher,
    node: &Node,
    private_instances: &[PrivateInstance],
) -> StatusPublisher {
    let private = private_instances
        .iter()
        .map(PrivateInstance::forwarding_counts);
    let forwarding = private.chain([node.forwarding_counts()]).collect();
    publisher
        .counting_relayed(node.relayed_bytes())
        .counting_forwarded(forwarding)
}

/// What serves the objects of the node, when its owner set a store cap.
fn open_objects(config: &Config) -> Result<Option<ObjectServing>, Box<dyn std::error::Error>> {
    if config.data_plane()?.store_cap.is_none() {
        return Ok(None);
    }
    let limits = config.serve_limits()?;
    Ok(Some(ObjectServing::open(&config.data_dir, limits)?))
}

/// Makes the pulls that the owner orders, on a node that stores objects. After every instance is
/// there: an order of a network that is not ends as failed. They end when the set is dropped.
fn start_pulls(
    config: &Config,
    objects: Option<&ObjectServing>,
    nonces: Arc<dyn NonceSource>,
) -> Result<JoinSet<()>, Box<dyn std::error::Error>> {
    let mut pulls = JoinSet::new();
    if let Some((objects, cap)) = objects.zip(config.data_plane()?.store_cap) {
        pulls.spawn(objects.pulls(cap, nonces));
    }
    Ok(pulls)
}

/// The instances of the private networks `opened`, each with its own objects.
fn private_instances(
    config: &Config,
    opened: Vec<OpenedNetwork>,
    objects: Option<&ObjectServing>,
) -> Result<Vec<PrivateInstance>, NodeError> {
    let instances = PrivateInstance::build_all(config, opened)?.into_iter();
    Ok(instances
        .map(|instance| instance.serving_objects(objects))
        .collect())
}

/// Refuses the end of a run that a private network caused, `ended`: the error names the network,
/// so the program exits with a failure that a supervisor sees.
fn require_none_ended(ended: Option<InstanceEnded>) -> Result<(), Box<dyn std::error::Error>> {
    ended.map_or(Ok(()), |ended| Err(ended.into()))
}

async fn run(mut config: Config) -> Result<(), Box<dyn std::error::Error>> {
    config.validate()?;
    // Before anything is created: a refused invitation makes no data directory.
    let invitation_entries = read_invitation(&config)?;
    let charter = NodeCharter::mint();
    // ADR 0031 section 5.3 rule 2, step 1: the operator key is checked and read
    // before anything is created, so a refused key makes no data directory.
    let operator_key = operator_key::load(&config, &charter)?;
    // Step 2: created `0700` when missing, refused when another local user
    // could reach it (spec section 4.1), and locked for the life of the process
    // (one process per data directory). Before `remove_status`, which deletes
    // inside it. Everything below opens its file through the resolved path.
    let (data_dir, mut data_dir_lock) = prepare_locked(&config.data_dir)?;
    config.data_dir = data_dir.path().to_owned();
    // A status left by a crashed predecessor must not vouch for this process
    // while the store opens: discard it before anything else.
    remove_status(&config.data_dir).map_err(StaleStatusError)?;
    // Steps 3 to 6: the identity is opened, or made on the first start, before
    // any store: the stores bind data to this node's peer id (ADR 0014 section
    // 2.6), and the first start stores its files, mailboxes.db included, only
    // after the identity exists. A refused file leaves no store behind.
    let mut key_files = KeyFiles {
        charter: &charter,
        operator_key: &operator_key,
        lock: &mut data_dir_lock,
        directory: &config.data_dir,
        clock: &SystemClock,
    };
    let identity = open_identity(&mut key_files, &NodeInstance::Public)?;
    // The networks with a key file; one that does not open stops the node here.
    let mut private_networks = open_private_networks(&mut key_files, &config.private_networks()?)?;
    // The operator key is held only while the files are opened or sealed.
    drop(operator_key);
    // The node hedge key of the network is derived once, here, from its node
    // secret (ADR 0013 rows 11 and 12); the nonce source is its one holder and
    // the node secret is dropped at once.
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let nonce_source: Arc<dyn NonceSource> = Arc::new(SystemNonceSource::new(
        &charter,
        &identity.node_secret,
        clock.clone(),
    ));
    let OpenedIdentity {
        keypair: identity,
        node_secret,
    } = identity;
    drop(node_secret);
    // Step 7: the proof of work of the identity key is read from its file, or
    // ground and written, before any store opens and before the node listens
    // (ADR 0031 section 5.3 rule 2, ADR 0034 section 2.6).
    let target = grind_target(config.node_proof_policy()?.accepted, OWN_DIFFICULTY);
    let (_data_dir_lock, own_proof) =
        ensure_own_proof(data_dir_lock, identity.public_bytes(), target).await?;
    tracing::info!(
        origin = ?own_proof.origin(),
        bits = target.bits(),
        "the proof of work of the node key is ready"
    );
    let store = open_mailbox_store(&config)?;
    sweep_objects(&config)?;
    let publisher = StatusPublisher::new(
        config.data_dir.clone(),
        store.clone(),
        store.clone(),
        config.admission_policy(),
        config.status_interval(),
        Arc::new(SystemClock),
    );
    // Opening the directory stores is part of the start: a bad admission setting
    // or an unusable database file stops the node here.
    let node_peer_id = identity.peer_id();
    let directory = DirectoryStores::open_for(&config, &node_peer_id)?;
    let shared = NodeShared::new(&config, &node_peer_id, &clock, Arc::clone(&nonce_source))?;
    let mailbox_v1 = build_public(&config, &shared, &store, &directory)?;
    // The stores of the other networks. One whose files cannot be trusted is left
    // out here, so neither its instance nor its clients are served.
    let networks: Vec<_> = private_networks
        .iter()
        .map(|opened| &opened.network)
        .collect();
    let networks = open_networks(&config, &shared, &directory, &networks)?;
    private_networks.retain(|opened| networks.served(opened.network.id()).is_some());
    let cache_file = config.data_dir.join(peer_cache::FILE_NAME);
    let cache = PeerCache::load(&cache_file, config.peer_cache_cap()?, config.dial_policy());
    let sweep_interval = config.intro_expiry_sweep_interval()?.get();
    let sweeping_networks = tokio::spawn(networks.expiry_sweeps(sweep_interval));
    let looking_for_members = tokio::spawn(networks.member_looks());
    let objects = open_objects(&config)?;
    let node = Node::with_identity(&config, &identity, &own_proof)?
        .starting_from(cache, cache_file, invitation_entries)
        .serving_directory(directory.service())
        .serving_mailbox_v1(mailbox_v1.service)
        .serving_networks(networks)
        .serving_objects(objects.as_ref());
    let private_instances = private_instances(&config, private_networks, objects.as_ref())?;
    let _pulls = start_pulls(&config, objects.as_ref(), nonce_source)?;
    // Frees the budget of expired intro blobs in queues nobody writes to or
    // reads; an expired blob is never served whether or not this ran.
    let sweeping = tokio::spawn(run_expiry_sweep(mailbox_v1.intro, sweep_interval));

    let (events, report) = mpsc::unbounded_channel();
    let publisher = counting_traffic(publisher, &node, &private_instances);
    let publishing = tokio::spawn(publisher.run(report, |event| {
        if let NodeEvent::Listening(addr) = event {
            println!("LISTEN {addr}");
        }
    }));

    let mut terminate = signal(SignalKind::terminate())?;
    let mut private_networks = RunningNetworks::start(private_instances);
    tracing::info!(
        networks = private_networks.networks().len(),
        "private networks running"
    );
    let mut failed = None;
    let shutdown = async {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = terminate.recv() => {}
            ended = private_networks.ended() => failed = Some(ended),
        }
    };
    Box::pin(node.run(shutdown, events)).await;
    sweeping.abort();
    sweeping_networks.abort();
    looking_for_members.abort();
    // The node dropped its sender: the publisher removes the status file and ends.
    publishing.await?;
    require_none_ended(failed)
}

#[cfg(test)]
mod tests {
    use std::error::Error as _;

    use pigeon_platform::key_files::NodeInstanceName;

    use super::*;

    #[test]
    fn a_private_network_that_ended_is_an_error_with_its_name() {
        let name = "0a".repeat(32);
        let ended = InstanceEnded::ListenerClosed {
            network: NodeInstanceName::new(&name).unwrap(),
            reason: Some(std::io::Error::other("interface gone")),
        };
        let error = require_none_ended(Some(ended)).unwrap_err();
        assert_eq!(
            chain_text(error.as_ref()),
            format!("the listener of the private network {name} closed: interface gone")
        );
    }

    #[test]
    fn a_run_that_no_private_network_ended_is_no_error() {
        assert!(require_none_ended(None).is_ok());
    }

    #[test]
    fn a_status_file_that_cannot_be_removed_names_itself_and_leaves_the_io_error_to_the_source() {
        let error = StaleStatusError(std::io::Error::other("disk gone"));
        assert_eq!(
            error.to_string(),
            "cannot remove the status file left by a previous run"
        );
        assert_eq!(error.source().unwrap().to_string(), "disk gone");
        assert_eq!(
            chain_text(&error),
            "cannot remove the status file left by a previous run: disk gone"
        );
    }
}
