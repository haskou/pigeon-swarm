// SPDX-License-Identifier: AGPL-3.0-only
//! `pigeon-node`: runs a node of the public network.
//!
//! Prints one `LISTEN <multiaddr>` line on stdout per active listen address
//! (the harness and the tests read them); everything else goes to the log on
//! stderr, which never contains blobs, proofs or keys.
//!
//! `pigeon-node health` does not run a node: it exits 0 only if the node on the
//! same data directory is listening and its store is writable (see
//! `pigeon_node::health`).

mod startup;

use std::{process::ExitCode, sync::Arc};

use clap::Parser as _;
use libp2p::{PeerId, identity::Keypair};
use pigeon_node::{
    auth::DenyAll,
    challenge::ChallengeBook,
    config::{Command, Config},
    directory::DirectoryStores,
    health, logging,
    mailbox_v1::MailboxV1Service,
    node::{Node, NodeEvent},
    read_auth::MailboxReadAuth,
    registration::RegistrationService,
    status::unix_now,
    status_file::remove_status,
    status_publisher::StatusPublisher,
    store::SqliteMailboxStore,
};
use pigeon_platform::{Hardening, clock::SystemClock};
use tokio::{
    signal::unix::{SignalKind, signal},
    sync::mpsc,
};

const DB_FILE: &str = "mailboxes.db";

/// The status file of a previous run could not be removed.
#[derive(Debug, thiserror::Error)]
#[error("cannot remove the status file left by a previous run: {0}")]
struct StaleStatusError(std::io::Error);

/// Not `#[tokio::main]`: the process guards run before the runtime starts its
/// worker threads (see [`startup`]).
fn main() -> ExitCode {
    let hardening = match startup::secure_process() {
        Ok(hardening) => hardening,
        Err(err) => {
            eprintln!("pigeon-node: {err}");
            return ExitCode::FAILURE;
        }
    };
    let config = Config::parse();
    if config.command == Some(Command::Health) {
        // Quiet on purpose: a healthcheck runs every few seconds.
        return run_health(&config);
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
    let outcome = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(Box::<dyn std::error::Error>::from)
        .and_then(|runtime| runtime.block_on(run(config)));
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("pigeon-node: {err}");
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
    let now = unix_now(&SystemClock);
    match health::check_report(&config.data_dir, now, config.status_max_age_secs) {
        Ok(status) => {
            println!("healthy {}", status.admission_summary());
            ExitCode::SUCCESS
        }
        Err(reason) => {
            eprintln!("pigeon-node health: unhealthy: {reason}");
            ExitCode::FAILURE
        }
    }
}

/// The service of `/pigeon/mailbox/1`: `Register` under the owner's admission
/// policy (closed unless `--allow-new-mailboxes`) and `Get` under the mailbox
/// key, over the challenge book that `--challenge-*` and `--max-challenges*`
/// size.
fn mailbox_v1_service(
    config: &Config,
    store: &Arc<SqliteMailboxStore>,
) -> Result<MailboxV1Service, Box<dyn std::error::Error>> {
    let clock = Arc::new(SystemClock);
    let challenges = Arc::new(ChallengeBook::new(
        config.challenge_limits(),
        clock.clone(),
    )?);
    let reads = MailboxReadAuth::new(store.clone(), challenges, clock.as_ref())?;
    Ok(MailboxV1Service::new(
        RegistrationService::new(store.clone(), config.admission_policy()),
        Arc::new(reads),
        store.clone(),
    ))
}

async fn run(config: Config) -> Result<(), Box<dyn std::error::Error>> {
    config.validate()?;
    std::fs::create_dir_all(&config.data_dir)?;
    // A status left by a crashed predecessor must not vouch for this process
    // while the store opens (PS-099, PS-097): discard it before anything else.
    remove_status(&config.data_dir).map_err(StaleStatusError)?;
    let store: Arc<SqliteMailboxStore> = Arc::new(SqliteMailboxStore::open(
        &config.data_dir.join(DB_FILE),
        config.store_limits(),
    )?);
    let publisher = StatusPublisher::new(
        config.data_dir.clone(),
        store.clone(),
        store.clone(),
        config.admission_policy(),
        config.status_interval(),
        Arc::new(SystemClock),
    );
    // `/pigeon/mailbox/0` has no reader left: its device-key registry was
    // dropped with schema 2 (PS-498, ADR 0021 section 2.12), so its `Get` and
    // `Register` stay denied (`DenyAll`). `/pigeon/mailbox/1` is served by the
    // service below.
    // The identity is made first: the directory stores bind the one-time
    // prekey batches they accept to this node's peer id (ADR 0014 section 2.6).
    // Opening them is part of the start: a bad admission setting or an
    // unusable database file stops the node here.
    let keypair = Keypair::generate_ed25519();
    let directory = DirectoryStores::open_for(&config, &PeerId::from(keypair.public()))?;
    let node = Node::with_identity(&config, store.clone(), Arc::new(DenyAll), keypair)?
        .serving_directory(directory.service())
        .serving_mailbox_v1(mailbox_v1_service(&config, &store)?);

    let (events, report) = mpsc::unbounded_channel();
    let publishing = tokio::spawn(publisher.run(report, |event| {
        if let NodeEvent::Listening(addr) = event {
            println!("LISTEN {addr}");
        }
    }));

    let mut terminate = signal(SignalKind::terminate())?;
    let shutdown = async {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = terminate.recv() => {}
        }
    };
    node.run(shutdown, events).await;
    // The node dropped its sender: the publisher removes the status file and ends.
    publishing.await?;
    Ok(())
}
