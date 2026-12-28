// SPDX-License-Identifier: AGPL-3.0-only
//! The test tool of flow F09 (`e2e/flows/f09_verify_fingerprint`, spec section 3.2 "Verification"):
//! it plays the holder of the seed of one account, which signs the records a real user never signs,
//! and stands in for the hostile node that serves them. It is never a product artifact: the tool
//! image of the flow builds it from the `test-support` signers of `pigeon-crypto`
//! (`tools/dev/product-artifact-check.sh` refuses those symbols in every product image), and
//! nothing else builds it.
//!
//! Each of the three modes reads standard input only for its secrets: line 1 is the 64-character
//! seed of the throwaway account of the flow, line 2 a password. No secret is an argument, an
//! environment variable, a file or an output; the tool prints public data and outcome words only.
//! - `publish-conflict`: publishes the conflict `IdentityDoc` of the account (its identity key with
//!   the PQ key of another seed) and expects the node to refuse it as invalid: under `AccountId` v2
//!   its keys do not hash to its account;

use pigeon_sdk::new_device_draft::ProfileEnvironment;
use std::{
    fmt::Write as _,
    io::{self, BufRead, Read},
    path::{Path, PathBuf},
    process::ExitCode,
};

use pigeon_crypto::{
    error::RecordError,
    identity::IdentityPrivateKey,
    identity_pq::IdentityPqKey,
    identity_records::{AccountKeys, RecordSigner, device_list::VerifiedDeviceList},
    mothers,
    seed::Seed,
};
use pigeon_libp2p_client::Libp2pConnector;
use pigeon_platform::key_files::write_user_file;
use pigeon_proto::identity_records::NetworkId;
use pigeon_sdk::{
    AccountId, ContactCard, IdentityPqPublicKey, IdentityPublicKey, Profile, RecordKind,
    directory::{DirectoryClient, FetchKind, OwnAccount},
    error::{SdkError, TransportError},
    node_address::{ThirdPartyAddresses, TypedNodes},
    port::DirectoryConnector,
};
use zeroize::Zeroizing;

/// The network the flow's nodes serve, as text.
const NETWORK_NAME: &[u8] = b"public";
/// The version of a conflict `IdentityDoc`: above the version 1 that
/// `create-identity` published, so a node that holds the real document reaches
/// the account check and not the version floor.
const CONFLICT_VERSION: u64 = 2;
/// The version of the mode (b) records: the first of an account no node holds.
const SHARED_VERSION: u64 = 1;
/// The most the tool reads from one line of standard input: a seed is 64
/// characters, a password a few more.
const MAX_LINE_BYTES: u64 = 512;

/// Why the tool stopped. No variant carries a secret.
#[derive(Debug, thiserror::Error)]
enum ToolError {
    /// The command line is wrong; the text says how.
    #[error("usage: {0}")]
    Usage(&'static str),
    /// A line of standard input is missing, too long or not text.
    #[error("standard input must hold the seed line and the password line")]
    Input,
    /// The seed does not give an account.
    #[error("the seed is not a canonical seed")]
    Seed,
    /// A step of the tool failed; the text names the step and holds no secret.
    #[error("{0}")]
    Step(String),
}

/// The account of the seed on standard input, with the keys that sign for it.
struct Holder {
    identity: IdentityPrivateKey,
    keys: AccountKeys,
}

impl Holder {
    fn of(seed_bytes: &[u8]) -> Result<Self, ToolError> {
        let seed = Seed::from_provisioning(seed_bytes).map_err(|_| ToolError::Seed)?;
        let identity = seed.identity().map_err(|_| ToolError::Seed)?;
        let identity_pq = seed.identity_pq().map_err(|_| ToolError::Seed)?;
        let keys = RecordSigner::new(&identity, &identity_pq)
            .map_err(|_| ToolError::Seed)?
            .keys()
            .clone();
        Ok(Self { identity, keys })
    }
}

/// The two lines of standard input: the seed and the password.
struct Secrets {
    seed: Zeroizing<String>,
    password: Zeroizing<String>,
}

impl Secrets {
    fn read(mut input: impl BufRead) -> Result<Self, ToolError> {
        Ok(Self {
            seed: read_line(&mut input)?,
            password: read_line(&mut input)?,
        })
    }
}

/// One line of at most [`MAX_LINE_BYTES`], without its line end.
fn read_line(input: &mut impl BufRead) -> Result<Zeroizing<String>, ToolError> {
    let mut line = Zeroizing::new(String::new());
    let read = input
        .by_ref()
        .take(MAX_LINE_BYTES)
        .read_line(&mut line)
        .map_err(|_| ToolError::Input)?;
    if read == 0 || !line.ends_with('\n') {
        return Err(ToolError::Input);
    }
    let kept = line.trim_end_matches(['\n', '\r']).len();
    line.truncate(kept);
    Ok(line)
}

/// The value of `flag` in `args`.
fn flag_value<'a>(
    args: &'a [String],
    flag: &str,
    usage: &'static str,
) -> Result<&'a str, ToolError> {
    let position = args
        .iter()
        .position(|argument| argument == flag)
        .ok_or(ToolError::Usage(usage))?;
    args.get(position + 1)
        .map(String::as_str)
        .ok_or(ToolError::Usage(usage))
}

/// The network of the flow.
fn network() -> Result<NetworkId, ToolError> {
    NetworkId::new(NETWORK_NAME.to_vec()).map_err(|_| ToolError::Step("the network id".into()))
}

/// The post-quantum key of test account C of the shared mothers, which no
/// account of the flow is: the key a conflict or a shared-classical-key account
/// carries.
fn foreign_pq() -> Result<IdentityPqKey, ToolError> {
    let foreign = || ToolError::Step("the foreign post-quantum key".into());
    mothers::seed_c()
        .map_err(|_| foreign())?
        .identity_pq()
        .map_err(|_| foreign())
}

/// The lowercase hexadecimal of an account id.
fn hex_of(account: &AccountId) -> String {
    account
        .as_bytes()
        .iter()
        .fold(String::new(), |mut hex, byte| {
            let _ = write!(hex, "{byte:02x}");
            hex
        })
}

/// The directory of the node at `address`, which the operator of the tool typed as a `--node` or
/// `--list-from` value: the connector types exactly that node.
async fn directory_at(
    address: &str,
) -> Result<DirectoryClient<<Libp2pConnector as DirectoryConnector>::Node>, ToolError> {
    Libp2pConnector::new(TypedNodes::new([address]), ThirdPartyAddresses::PublicOnly)
        .connect_directory(pigeon_sdk::port::NetworkEntry::public(), address)
        .await
        .map(DirectoryClient::new)
        .map_err(|_| ToolError::Step("cannot reach the node".into()))
}

/// The conflict `IdentityDoc` of the account of `holder` (mode (a)).
fn conflict_doc(holder: &Holder) -> Result<Vec<u8>, ToolError> {
    RecordSigner::conflicting_identity_doc_for_tests(
        &holder.identity,
        &holder.keys,
        &foreign_pq()?,
        CONFLICT_VERSION,
        vec![network()?],
    )
    .map_err(|_| ToolError::Step("cannot sign the conflict document".into()))
}

/// A scratch profile of the account of `seed`, under `password`, in a directory
/// that goes away with the tool (keep the directory alive as long as the
/// profile): the one thing that makes the permit a publication needs.
fn scratch_profile(
    seed: &[u8],
    password: &[u8],
) -> Result<(tempfile::TempDir, Profile), ToolError> {
    let failure = || ToolError::Step("cannot open the scratch profile".into());
    let directory = tempfile::tempdir().map_err(|_| failure())?;
    let profile = Profile::open_or_create(&directory.path().join("scratch.db"), password, seed)
        .map_err(|_| failure())?;
    Ok((directory, profile))
}

/// Whether the node refused with the code named `word` (the Debug name of the
/// directory error code, which the SDK does not re-export).
fn refused_with<T>(outcome: &Result<T, TransportError>, word: &str) -> bool {
    matches!(
        outcome,
        Err(TransportError::DirectoryRefused { code, .. }) if format!("{code:?}") == word
    )
}

async fn publish_conflict(args: &[String], secrets: &Secrets) -> Result<(), ToolError> {
    let usage = "publish-conflict --node <address> [--expect-absent]";
    let node = flag_value(args, "--node", usage)?;
    let holder = Holder::of(secrets.seed.as_bytes())?;
    let (_scratch, profile) =
        scratch_profile(secrets.seed.as_bytes(), secrets.password.as_bytes())?;
    let mut directory = directory_at(node).await?;
    let refused = publish(
        &mut directory,
        &profile,
        RecordKind::IdentityDoc,
        conflict_doc(&holder)?,
    )
    .await?;
    if !refused_with(&refused, "Invalid") {
        return Err(ToolError::Step(
            "the node did not refuse the conflict document as invalid".into(),
        ));
    }
    println!("refused: invalid");
    if args.iter().any(|argument| argument == "--expect-absent") {
        let held = directory
            .fetch_record(FetchKind::IdentityDoc, *holder.keys.account_id().as_bytes())
            .await;
        if !refused_with(&held, "NotFound") {
            return Err(ToolError::Step(
                "the node holds a document of the account".into(),
            ));
        }
        println!("absent: the node holds no document of the account");
    }
    Ok(())
}

/// The mode (b) account of the identity key of `holder` and the foreign key.
fn shared_account(holder: &Holder) -> Result<AccountId, ToolError> {
    let foreign_public = foreign_pq()?
        .public_key()
        .map_err(|_| ToolError::Step("the foreign post-quantum key".into()))?;
    let step = |what: &str| ToolError::Step(what.into());
    let identity =
        IdentityPublicKey::from_serialized(&holder.keys.identity_public_key().serialize())
            .map_err(|_| step("the identity key"))?;
    let foreign = IdentityPqPublicKey::from_bytes(foreign_public.as_bytes())
        .map_err(|_| step("the foreign post-quantum key"))?;
    Ok(AccountId::of(&identity, &foreign))
}

/// The account of the keys of `holder`, as the SDK names it.
fn holder_account(holder: &Holder) -> Result<AccountId, ToolError> {
    let step = |what: &str| ToolError::Step(what.into());
    let identity =
        IdentityPublicKey::from_serialized(&holder.keys.identity_public_key().serialize())
            .map_err(|_| step("the identity key"))?;
    let pq = IdentityPqPublicKey::from_bytes(holder.keys.identity_pq_public_key().as_bytes())
        .map_err(|_| step("the post-quantum key"))?;
    Ok(AccountId::of(&identity, &pq))
}

async fn share_classical(args: &[String], secrets: &Secrets) -> Result<(), ToolError> {
    let usage = "share-classical --node <address> --list-from <address> --card-out <path>";
    let node = flag_value(args, "--node", usage)?;
    let list_from = flag_value(args, "--list-from", usage)?;
    let card_out = PathBuf::from(flag_value(args, "--card-out", usage)?);
    let holder = Holder::of(secrets.seed.as_bytes())?;
    let shared = shared_account(&holder)?;
    let foreign = foreign_pq()?;
    // Test account D of the shared mothers: no seed of the flow is this one.
    let (_reader_directory, reader_profile) =
        scratch_profile(mothers::provisioning_d(), secrets.password.as_bytes())?;
    let reader = OwnAccount::of_profile(&reader_profile);

    // The devices of the account's own list at `list_from`: the same devices
    // the contact trusts under the real account.
    let served = directory_at(list_from)
        .await?
        .fetch_device_list(*holder.keys.account_id().as_bytes())
        .await
        .map_err(|_| ToolError::Step("cannot fetch the device list".into()))?
        // A reader account other than the holder stands as the "own" account:
        // `of_contact` refuses a list of the own account, and the holder's is a
        // contact's list here.
        .of_contact(&reader)
        .map_err(|_| ToolError::Step("the served list is not of the account".into()))?;
    let own_list = VerifiedDeviceList::verify(&served, &holder.keys, None)
        .map_err(|_| ToolError::Step("the device list does not verify".into()))?;

    let doc = RecordSigner::shared_classical_key_identity_doc_for_tests(
        &holder.identity,
        &foreign,
        SHARED_VERSION,
        vec![network()?],
    )
    .map_err(|_| ToolError::Step("cannot sign the document".into()))?;
    let list = RecordSigner::shared_classical_key_device_list_for_tests(
        &holder.identity,
        &foreign,
        SHARED_VERSION,
        own_list.devices(),
    )
    .map_err(|_| ToolError::Step("cannot sign the list".into()))?;

    let (_scratch, profile) =
        scratch_profile(secrets.seed.as_bytes(), secrets.password.as_bytes())?;
    let mut directory = directory_at(node).await?;
    for (kind, record) in [
        (RecordKind::IdentityDoc, doc),
        (RecordKind::DeviceList, list),
    ] {
        if publish(&mut directory, &profile, kind, record)
            .await?
            .is_err()
        {
            return Err(ToolError::Step(
                "node2 refused a record of account B".into(),
            ));
        }
    }

    let card = ContactCard::new(&shared, &[node.to_owned()])
        .map_err(|_| ToolError::Step("cannot make the card".into()))?;
    write_card(&card_out, &card)?;
    println!("published: account {}", hex_of(&shared));
    Ok(())
}

/// Publishes `record` of `kind` on `directory`, with the permit of `profile`;
/// the answer of the node is the caller's to judge.
async fn publish(
    directory: &mut DirectoryClient<<Libp2pConnector as DirectoryConnector>::Node>,
    profile: &Profile,
    kind: RecordKind,
    record: Vec<u8>,
) -> Result<Result<u64, TransportError>, ToolError> {
    let permit = profile
        .send_permit_for_test()
        .map_err(|_| ToolError::Step("the scratch profile cannot publish".into()))?;
    Ok(directory.publish_record(kind, record, permit).await)
}

fn write_card(path: &Path, card: &ContactCard) -> Result<(), ToolError> {
    write_user_file(path, &card.encode())
        .map_err(|_| ToolError::Step("cannot write the card".into()))
}

async fn serve_conflict(args: &[String], secrets: &Secrets) -> Result<(), ToolError> {
    let usage = "serve-conflict --node <address> --profile <path>";
    let node = flag_value(args, "--node", usage)?;
    let profile_path = PathBuf::from(flag_value(args, "--profile", usage)?);
    let holder = Holder::of(secrets.seed.as_bytes())?;
    let account = holder_account(&holder)?;
    let profile = Profile::open_existing_in(
        &profile_path,
        secrets.password.as_bytes(),
        &ProfileEnvironment::for_open(),
    )
    .map_err(|_| ToolError::Step("cannot open the profile".into()))?;

    let honest_list = directory_at(node)
        .await?
        .fetch_device_list(*account.as_bytes())
        .await
        .map_err(|_| ToolError::Step("cannot fetch the device list".into()))?
        .of_contact(&OwnAccount::of_profile(&profile))
        .map_err(|_| ToolError::Step("the served list is not of a contact".into()))?;

    let served = profile.accept_contact(&account, &conflict_doc(&holder)?, &honest_list);
    if served.err() != Some(SdkError::from(RecordError::WrongAccount)) {
        return Err(ToolError::Step(
            "the contact rules did not refuse the document as another account".into(),
        ));
    }
    let trust = profile
        .contact_trust(&account)
        .map_err(|_| ToolError::Step("cannot read the trust state".into()))?;
    if !trust.changed() {
        return Err(ToolError::Step("the contact is not marked changed".into()));
    }
    println!("marked: account {} changed", hex_of(&account));
    Ok(())
}

fn run(args: &[String]) -> Result<(), ToolError> {
    let mode = args
        .first()
        .ok_or(ToolError::Usage(
            "publish-conflict | share-classical | serve-conflict",
        ))?
        .as_str();
    let secrets = Secrets::read(io::stdin().lock())?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|_| ToolError::Step("no async runtime".into()))?;
    match mode {
        "publish-conflict" => runtime.block_on(publish_conflict(args, &secrets)),
        "share-classical" => runtime.block_on(share_classical(args, &secrets)),
        "serve-conflict" => runtime.block_on(serve_conflict(args, &secrets)),
        _ => Err(ToolError::Usage(
            "publish-conflict | share-classical | serve-conflict",
        )),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("f09-tool: {error}");
            ExitCode::FAILURE
        }
    }
}
