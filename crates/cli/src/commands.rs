// SPDX-License-Identifier: AGPL-3.0-only
//! The commands, over the `sdk`.

use std::{fs, path::Path, sync::Arc, time::Duration};

use pigeon_platform::{clock::SystemClock, key_files::write_user_file};
use pigeon_sdk::{
    ChangeId, ContactCard, DeviceIdentity, InboxOutcome, Libp2pConnector, Messenger, NetworkId,
    NodeRoles, NoticeAnswer, Profile, ProfileError, PublishRequest, RecoveryCandidate,
    RecoveryError, error::SdkError, messenger::MIN_RECEIVE_POLL_INTERVAL,
};
use zeroize::Zeroizing;

use crate::{
    args::{AnswerChangeArgs, CreateIdentityArgs, ReceiveArgs, RecoverArgs, RecoverMode, SendArgs},
    hex,
    input::Input,
    notices::{NoticeReporter, SEED_SENTENCE},
    profile::OpenedProfile,
};

mod error;
pub use error::CommandError;
mod resume;
mod settle;
pub use resume::resume;
pub use settle::{finish, give_up};

/// How often `receive` asks the node for new blobs: the shortest the SDK
/// accepts (spec section 4.5, "Reading the own mailbox").
const POLL_INTERVAL: Duration = MIN_RECEIVE_POLL_INTERVAL;

/// The messenger of this run, on the device of the profile.
///
/// The registration id of every bundle and session comes from the profile's
/// `DeviceState` (spec §3.2); the mailbox key and write key of every mailbox
/// come from the profile's sealed store, one pair per network (ADR 0021 section
/// 2.1). The same device on the next run uses the same ones.
fn messenger(profile: OpenedProfile) -> Messenger<Libp2pConnector> {
    Messenger::new(
        Libp2pConnector,
        profile.account,
        profile.vault,
        Arc::new(SystemClock),
    )
}

/// The network of `bytes`.
fn network(bytes: &[u8]) -> Result<NetworkId, CommandError> {
    NetworkId::new(bytes.to_vec()).map_err(|_| CommandError::InvalidNetwork)
}

fn write_card(path: &Path, card: &ContactCard) -> Result<(), CommandError> {
    let bytes = card.encode().map_err(SdkError::from)?;
    write_card_bytes(path, &bytes)
}

/// Writes the encoded card at the path the user typed. `write_user_file`
/// refuses a path that is a key file, a database or a link to one before any
/// file operation, so `--card-out` cannot truncate a profile (card PS-868,
/// SL-HOLD-PS868 A4).
fn write_card_bytes(path: &Path, bytes: &[u8]) -> Result<(), CommandError> {
    write_user_file(path, bytes).map_err(|source| CommandError::File {
        path: path.display().to_string(),
        source,
    })
}

fn read_card(path: &Path) -> Result<ContactCard, CommandError> {
    let bytes = fs::read(path).map_err(|source| CommandError::File {
        path: path.display().to_string(),
        source,
    })?;
    Ok(ContactCard::decode(&bytes).map_err(SdkError::from)?)
}

/// `send`: publish an inbox of our own, then write the message to the card's
/// mailbox.
///
/// Writing needs the write key of the contact's mailbox, and only a grant from
/// the contact gives it (ADR 0021 section 2.5). This build receives no grants
/// yet, so after the inbox is registered the command stops with
/// [`CommandError::NoWriteGrant`].
///
/// # Errors
/// [`CommandError`] for a bad card, a node that cannot be used, or a
/// contact whose write key this device does not hold, or a profile that cannot
/// be opened with the password.
pub async fn send(args: &SendArgs, profile: OpenedProfile) -> Result<(), CommandError> {
    let messenger = messenger(profile);
    let _card = read_card(&args.to)?;
    let roles = NodeRoles::choose(&args.node)?;
    let (_receiver, own_card) = messenger
        .publish_inbox(&network(&args.network.0)?, &roles)
        .await?;
    tracing::info!("inbox registered");
    if let Some(path) = &args.card_out {
        write_card(path, &own_card)?;
    }
    Err(CommandError::NoWriteGrant)
}

/// `receive`: publish an inbox, write its card, wait for one message.
///
/// # Errors
/// [`CommandError`] for a node that cannot be used, a timeout, or
/// (with `--expect-stdin`) a message that differs.
pub async fn receive(
    args: &ReceiveArgs,
    input: &Input,
    profile: OpenedProfile,
    notices: &mut NoticeReporter,
) -> Result<(), CommandError> {
    let messenger = messenger(profile);
    let roles = NodeRoles::choose(&args.node)?;
    let (mut receiver, card) = messenger
        .publish_inbox(&network(&args.network.0)?, &roles)
        .await?;
    write_card(&args.card_out, &card)?;
    tracing::info!("inbox registered, contact card written, waiting for a message");
    // This command links nothing, so the linking state of the profile has
    // nothing pending and asks nobody's blob to be the linking handler's; the
    // Receiver still asks it first (rule A1 of ADR 0025 section 2.8.4). The
    // state is the profile's own: the command cannot pass another (card PS-730).
    let outcome = receiver
        .receive(Duration::from_secs(args.timeout_secs), POLL_INTERVAL)
        .await?;
    let InboxOutcome::Message(plaintext) = outcome else {
        return Err(CommandError::UnexpectedLinkingBlob);
    };
    tracing::info!(bytes = plaintext.len(), "message received and decrypted");
    deliver(
        args,
        input.message(),
        &plaintext,
        notices,
        (&mut std::io::stderr().lock(), &mut std::io::stdout().lock()),
    )
}

/// Hands the received `plaintext` to the user: checks it against `expected`
/// with `--expect-stdin`, or writes it to `output`. A notice raised while the
/// command waited is printed to `notes` first, before any output (ADR 0027
/// section 2.5).
fn deliver(
    args: &ReceiveArgs,
    expected: &[u8],
    plaintext: &[u8],
    notices: &mut NoticeReporter,
    (notes, output): (&mut impl std::io::Write, &mut impl std::io::Write),
) -> Result<(), CommandError> {
    notices.report_best_effort(notes);
    if args.expect_stdin {
        if plaintext != expected {
            return Err(CommandError::PayloadMismatch);
        }
        return writeln!(output, "payload matches").map_err(CommandError::Output);
    }
    output.write_all(plaintext).map_err(CommandError::Output)
}

/// `answer-change`: answers one own-device change of `profile`, `mine` or
/// `not-mine` (ADR 0027 section 2.4). The answer is local: nothing is signed,
/// revoked or sent. Standard output gets one line, and for `not-mine` the
/// pointer to the seed-exposure guidance.
///
/// # Errors
/// [`CommandError::Answer`] when no notice has the change id or it was
/// answered already; a notices record that does not decode.
pub fn answer_change(args: &AnswerChangeArgs, profile: &Profile) -> Result<(), CommandError> {
    profile.answer_own_device_list_change(ChangeId::new(args.change), args.answer)?;
    let mut out = std::io::stdout().lock();
    write_answer(&mut out, args.change, args.answer).map_err(CommandError::Output)
}

/// What `answer-change` prints once the answer is stored.
fn write_answer(
    out: &mut impl std::io::Write,
    change: u64,
    answer: NoticeAnswer,
) -> std::io::Result<()> {
    let word = match answer {
        NoticeAnswer::Mine => "mine",
        NoticeAnswer::NotMine => "not-mine",
    };
    writeln!(out, "change {change} answered: {word}")?;
    writeln!(
        out,
        "The answer is local: nothing was signed, revoked or sent, and the account did not change."
    )?;
    if answer == NoticeAnswer::NotMine {
        writeln!(out, "{SEED_SENTENCE}")?;
    }
    Ok(())
}

/// What `recover` says on `notes` once the account is found and before anything
/// is made or changed: the account the seed derives, so the user can check that
/// it is theirs (spec section 3.5; the safety number belongs to F09). A typo seed
/// never gets here: no node holds its account.
fn found_account_note(mode: RecoverMode, account_id: &str) -> String {
    let next = match mode {
        RecoverMode::Recover => {
            "If this is not your account, stop now (Ctrl-C): nothing has been made yet.\n\
             Making the profile of this device takes about a second."
        }
        RecoverMode::Finish => "Settling the unconfirmed profile of this device on it.",
        RecoverMode::GiveUp => "Giving up the unconfirmed profile of this device on it.",
        RecoverMode::Resume => {
            "Publishing the bundle and the one-time prekeys of the profile of this device; \
             no device list is signed."
        }
    };
    format!("Account found on the node: {account_id}\n{next}\n")
}

/// The first half of every `recover` mode: derives the account of `typed_seed`,
/// finds it on the node, and shows it on `notes` before the profile is touched.
/// Returns the candidate and the account id as hexadecimal.
///
/// The seed is held by the SDK from here on; the typed copy is wiped before
/// this returns, not when the command ends.
///
/// # Errors
/// [`CommandError::SeedNotText`] for a seed line that is not text;
/// [`CommandError::Recovery`] when the node does not know the account (a typo
/// seed), serves a record that does not verify, or holds no device list;
/// [`CommandError::Terminal`] when `notes` cannot be written.
async fn find_account(
    args: &RecoverArgs,
    typed_seed: Zeroizing<Vec<u8>>,
    notes: &mut impl std::io::Write,
) -> Result<(RecoveryCandidate, String), CommandError> {
    let text = std::str::from_utf8(&typed_seed).map_err(|_| CommandError::SeedNotText)?;
    let candidate = pigeon_sdk::begin_recovery(&Libp2pConnector, &args.node, text).await?;
    drop(typed_seed);
    let account_id = hex::encode(candidate.account_id().as_bytes());
    tracing::info!(account_id = %account_id, "account found on the node");
    notes.write_all(found_account_note(args.mode, &account_id).as_bytes())?;
    notes.flush()?;
    Ok((candidate, account_id))
}

/// `recover`: find the account of `typed_seed` on the node, show it, make the
/// profile at `args.profile` under `password`, list this device and publish its
/// bundle and one-time prekeys (flow F08, identity part).
///
/// The seed is held by the SDK only until the profile has sealed it; this
/// function keeps no copy. `notes` gets the account id before the profile is
/// made; standard output gets the account id and the device id, as two lines,
/// once the device is listed; the log gets the same ids and the version of the
/// new `DeviceList`.
///
/// # Errors
/// [`CommandError::SeedNotText`] for a seed line that is not text;
/// [`CommandError::Recovery`] when the node does not know the account, serves a
/// record that does not verify, or refuses the listing;
/// [`CommandError::UnconfirmedProfile`] when the recovery stopped and left its
/// profile on disk; [`CommandError::Sdk`] for the transport.
pub async fn recover(
    args: &RecoverArgs,
    password: &[u8],
    typed_seed: Zeroizing<Vec<u8>>,
    notes: &mut impl std::io::Write,
) -> Result<(), CommandError> {
    let (candidate, account_id) = find_account(args, typed_seed, notes).await?;
    // The lowest free id of the fetched list: the id `activate` gives the
    // device, read before the candidate is consumed.
    let device_id = candidate.device_id()?;
    let recovered = candidate
        .activate_with_choice(
            &Libp2pConnector,
            (&args.profile.profile, password),
            args.one_time_prekeys,
            &SystemClock,
            args.first_run,
        )
        .await
        .map_err(|error| settled_or_failed(error, &args.profile.profile))?;
    tracing::info!(
        device_id = device_id.get(),
        device_list_version = recovered.device_list_version,
        one_time_prekeys = recovered.published.one_time_prekeys_stored,
        "device listed and published"
    );
    println!("account-id {account_id}");
    println!("device-id {}", device_id.get());
    Ok(())
}

/// The reason `recover` gives when the node's list no longer lets this device
/// keep the id it chose. The SDK reports two causes under one error
/// (`RecoveryError::DeviceIdTaken`): the list the node serves already revokes
/// this device's key, or another device took its id. Both end the same way, so
/// the text names both and points to the operation that settles them.
const KEY_CANNOT_STAY_LISTED: &str = "the list the node serves revokes this device's key, or another device took the device \
     id this device chose";

/// What a failed `activate` is to the user. One fact decides, never the error
/// (ADR 0025 2.8.4, the recovery paragraph): whether the profile is still on
/// disk. A profile the recovery left behind is unconfirmed, whatever stopped the
/// recovery (a refusal, a timeout, a list not served back), and the message tells
/// the user to keep it and to settle it with `--finish` or `--give-up`, or with
/// `--resume` when only the bundle and the prekeys are missing. Without a profile
/// nothing left the device and the error is passed on as it is.
fn settled_or_failed(error: RecoveryError, profile: &Path) -> CommandError {
    // A path that already held a profile is refused before anything is made: that
    // profile is not one this recovery left.
    let refused_existing = matches!(error, RecoveryError::Profile(ProfileError::AlreadyExists));
    if refused_existing || !profile.exists() {
        return CommandError::Recovery(error);
    }
    let reason = match error {
        RecoveryError::DeviceIdTaken => KEY_CANNOT_STAY_LISTED.to_owned(),
        // The SDK text ends in "try again", which a plain `recover` cannot do on
        // a path that holds the kept profile (it is refused).
        RecoveryError::VersionFloorNotReached => {
            "the node kept reporting a newer device list than this device could sign above"
                .to_owned()
        }
        other => other.to_string(),
    };
    CommandError::UnconfirmedProfile {
        reason,
        profile: profile.to_path_buf(),
    }
}

/// `create-identity`, second half: publish the records and the one-time
/// prekeys of a confirmed identity on the node.
///
/// The profile of `identity` keeps the device key and the registration id the
/// records carry, the ids of the published one-time prekeys and, sealed under
/// its root key, their private halves, written before anything is sent. The
/// copy of the private halves in the returned value is dropped (and wiped) when
/// the command ends. The account id is public and goes to standard output as
/// one line.
///
/// # Errors
/// [`CommandError`] for a node that cannot be reached, refuses a record or does
/// not serve the records back.
pub async fn publish_identity(
    args: &CreateIdentityArgs,
    identity: &DeviceIdentity,
) -> Result<(), CommandError> {
    let request = PublishRequest {
        node_address: args.node.clone(),
        networks: args.networks.clone(),
        one_time_prekeys: args.one_time_prekeys,
    };
    let published = identity
        .publish(&Libp2pConnector, &request, &SystemClock)
        .await?;
    let account_id = hex::encode(&published.account_id);
    tracing::info!(
        account_id = %account_id,
        one_time_prekeys = published.one_time_prekeys_stored,
        "identity published and read back"
    );
    if published.one_time_prekeys_rejected > 0 {
        tracing::warn!(
            rejected = published.one_time_prekeys_rejected,
            "the node did not add some one-time prekeys"
        );
    }
    println!("account-id {account_id}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::args::ProfileArgs;
    use pigeon_sdk::error::TransportError;

    /// The fixture of the `deliver` tests (`tests/notice_support`) builds the
    /// node binary with a nested cargo once and starts the node.
    /// `tools/dev/nextest-groups-check.py` does not follow a `#[path]` module, so
    /// this module names the tool itself and lands in the group `nested-cargo`.
    #[expect(dead_code, reason = "a marker for the group check, read by no code")]
    const FIXTURE_NESTED_TOOL: &str = "cargo";

    #[test]
    fn a_seed_line_that_is_not_text_is_refused_before_any_node_is_asked() {
        let args = RecoverArgs {
            profile: ProfileArgs {
                profile: "/nonexistent/profile.db".into(),
                password_file: None,
            },
            node: "not an address".to_owned(),
            one_time_prekeys: 1,
            mode: RecoverMode::Recover,
            first_run: pigeon_sdk::profile::FirstRunChoice::FollowSelection,
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();

        let error = runtime
            .block_on(recover(
                &args,
                b"password",
                Zeroizing::new(vec![0xFF, 0xFE, 0x80]),
                &mut Vec::new(),
            ))
            .err()
            .unwrap();

        assert!(matches!(error, CommandError::SeedNotText), "{error}");
    }

    /// A directory that holds a file named `phone.db`: the profile a recovery
    /// left behind, as far as `settled_or_failed` can tell (it looks at the path).
    fn directory_with_a_profile() -> (tempfile::TempDir, std::path::PathBuf) {
        let directory = tempfile::tempdir().unwrap();
        let profile = directory.path().join("phone.db");
        crate::test_files::write(&profile, b"stands for the profile").unwrap();
        (directory, profile)
    }

    /// `--card-out` at a key file of a profile must not truncate it (card
    /// PS-868, SL-HOLD-PS868 case 26).
    #[test]
    fn a_card_out_at_a_key_file_is_refused_and_the_key_file_stays() {
        let directory = tempfile::tempdir().unwrap();
        let key_file = directory.path().join("phone.db.rootkey");
        crate::test_files::write(&key_file, b"the wrapped keys").unwrap();

        let error = write_card_bytes(&key_file, b"a contact card").unwrap_err();

        assert!(matches!(error, CommandError::File { .. }), "{error}");
        assert_eq!(fs::read(&key_file).unwrap(), b"the wrapped keys");
    }

    #[test]
    fn a_card_out_at_an_ordinary_path_is_written() {
        let directory = tempfile::tempdir().unwrap();
        let card = directory.path().join("card.bin");

        write_card_bytes(&card, b"a contact card").unwrap();

        assert_eq!(fs::read(&card).unwrap(), b"a contact card");
    }

    #[test]
    fn a_key_that_cannot_stay_listed_says_so_and_points_to_finish_not_to_recover_again() {
        let (_directory, profile) = directory_with_a_profile();

        let error = settled_or_failed(RecoveryError::DeviceIdTaken, &profile);

        assert_eq!(
            error.to_string(),
            format!(
                "the list the node serves revokes this device's key, or another device took \
                 the device id this device chose; the profile at {} is kept: leave the file \
                 where it is and, with the same --profile and --node, the password and the \
                 seed, settle it with `recover --finish` (list this device and publish its \
                 keys) or `recover --give-up` (revoke this device and remove the profile) \
                 while the node does not show this device listed, or with `recover --resume` \
                 (publish its bundle and keys; signs no device list) once it does",
                profile.display()
            )
        );
        assert!(!error.to_string().contains("recover again"), "{error}");
    }

    #[test]
    fn a_refusal_that_leaves_a_kept_profile_names_the_file_and_the_three_ways_to_go_on() {
        let (_directory, profile) = directory_with_a_profile();
        for (refusal, reason) in [
            (
                RecoveryError::DeviceListConflict,
                "the node refused the device list as a conflict with a revocation it holds",
            ),
            (
                RecoveryError::VersionFloorNotReached,
                "the node kept reporting a newer device list than this device could sign above",
            ),
            (
                RecoveryError::Sdk(SdkError::Transport(TransportError::TimedOut)),
                "the node did not answer in time",
            ),
        ] {
            let text = settled_or_failed(refusal, &profile).to_string();

            assert!(
                text.starts_with(&format!("{reason}; the profile at ")),
                "{text}"
            );
            assert!(
                text.contains("is kept: leave the file where it is"),
                "{text}"
            );
            assert!(text.contains("`recover --finish`"), "{text}");
            assert!(text.contains("`recover --give-up`"), "{text}");
            assert!(text.contains("`recover --resume`"), "{text}");
            assert!(!text.contains("remove the file"), "{text}");
            assert!(!text.contains("try again"), "{text}");
        }
    }

    #[test]
    fn a_refusal_before_any_profile_exists_is_passed_on_unchanged() {
        let directory = tempfile::tempdir().unwrap();

        let error = settled_or_failed(
            RecoveryError::DeviceListMissing,
            &directory.path().join("absent.db"),
        );

        assert!(matches!(error, CommandError::Recovery(_)), "{error}");
    }

    #[test]
    fn a_path_that_already_held_a_profile_is_not_called_a_leftover_of_this_recovery() {
        let (_directory, profile) = directory_with_a_profile();

        let error = settled_or_failed(
            RecoveryError::Profile(ProfileError::AlreadyExists),
            &profile,
        );

        assert!(matches!(error, CommandError::Recovery(_)), "{error}");
    }

    #[test]
    fn a_node_that_holds_the_identity_but_no_device_list_says_to_try_another_node() {
        let error = CommandError::Recovery(RecoveryError::DeviceListMissing);

        assert_eq!(
            error.to_string(),
            "this node holds the identity but not its device list; try another node"
        );
    }

    #[test]
    fn the_account_is_shown_with_what_comes_next_for_each_mode() {
        let account = "ab".repeat(32);

        let recover = found_account_note(RecoverMode::Recover, &account);
        let finish = found_account_note(RecoverMode::Finish, &account);
        let give_up = found_account_note(RecoverMode::GiveUp, &account);
        let resume = found_account_note(RecoverMode::Resume, &account);

        assert!(recover.starts_with(&format!("Account found on the node: {account}\n")));
        assert!(recover.contains("not your account, stop now (Ctrl-C): nothing has been made yet"));
        assert!(
            finish.contains(&account) && finish.contains("Settling"),
            "{finish}"
        );
        assert!(
            give_up.contains(&account) && give_up.contains("Giving up"),
            "{give_up}"
        );
        assert!(
            resume.contains(&account) && resume.contains("no device list is signed"),
            "{resume}"
        );
        assert!(!finish.contains("nothing has been made yet"), "{finish}");
        assert!(!resume.contains("nothing has been made yet"), "{resume}");
    }

    #[test]
    fn the_messages_about_a_profile_that_is_not_finished_name_both_ways_out() {
        let profile = Path::new("/data/phone.db");
        for error in [
            CommandError::ProfileUnconfirmed {
                profile: profile.to_path_buf(),
            },
            CommandError::RecoverPathTaken {
                profile: profile.to_path_buf(),
            },
        ] {
            let text = error.to_string();

            assert!(text.contains("/data/phone.db"), "{text}");
            assert!(text.contains("`recover --finish`"), "{text}");
            assert!(text.contains("`recover --give-up`"), "{text}");
        }
        let taken = CommandError::RecoverPathTaken {
            profile: profile.to_path_buf(),
        }
        .to_string();
        assert!(taken.contains("`recover --resume`"), "{taken}");
    }

    fn answer_text(change: u64, answer: NoticeAnswer) -> String {
        let mut out = Vec::new();
        write_answer(&mut out, change, answer).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn the_mine_answer_names_the_change_and_says_it_is_local_without_the_seed_warning() {
        let text = answer_text(5, NoticeAnswer::Mine);

        assert!(text.starts_with("change 5 answered: mine\n"), "{text}");
        assert!(
            text.contains("nothing was signed, revoked or sent"),
            "{text}"
        );
        assert!(!text.contains("SE-01"), "{text}");
    }

    #[test]
    fn the_not_mine_answer_points_to_the_seed_exposure_guidance() {
        let text = answer_text(5, NoticeAnswer::NotMine);

        assert!(text.starts_with("change 5 answered: not-mine\n"), "{text}");
        assert!(
            text.contains("someone else holds the recovery seed"),
            "{text}"
        );
        assert!(text.contains("SE-01"), "{text}");
    }

    /// One buffer that two writers append to, so a test sees the order of
    /// what standard error and standard output got.
    #[derive(Clone, Default)]
    struct Shared(std::rc::Rc<std::cell::RefCell<Vec<u8>>>);

    impl Shared {
        fn text(&self) -> String {
            String::from_utf8(self.0.borrow().clone()).unwrap()
        }
    }

    impl std::io::Write for Shared {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.borrow_mut().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn receive_args(expect_stdin: bool) -> ReceiveArgs {
        ReceiveArgs {
            profile: ProfileArgs {
                profile: "/nonexistent/profile.db".into(),
                password_file: None,
            },
            node: vec![],
            network: crate::args::NetworkIdBytes(b"public".to_vec()),
            card_out: "/nonexistent/card".into(),
            timeout_secs: 1,
            expect_stdin,
        }
    }

    #[test]
    fn the_notices_raised_while_receive_waited_come_before_the_payload() {
        let _lock = crate::profile::kdf_slots::exclusive_memory_lock();
        let fixture = crate::notice_support::account_with_a_second_device();
        let (profile, events) = crate::notice_support::open_first_device(&fixture);
        crate::notice_support::check_own_list(&profile, &fixture);
        let mut notices = NoticeReporter::new(events);
        let sink = Shared::default();

        deliver(
            &receive_args(false),
            b"",
            b"the decrypted payload",
            &mut notices,
            (&mut sink.clone(), &mut sink.clone()),
        )
        .unwrap();

        let text = sink.text();
        let notice = text.find("own-device notice (change ").unwrap();
        let payload = text.find("the decrypted payload").unwrap();
        assert!(notice < payload, "{text}");
    }

    #[test]
    fn a_payload_that_differs_from_the_expected_one_prints_no_match() {
        let _lock = crate::profile::kdf_slots::exclusive_memory_lock();
        let fixture = crate::notice_support::account_with_a_second_device();
        let (_profile, events) = crate::notice_support::open_first_device(&fixture);
        let mut notices = NoticeReporter::new(events);
        let output = Shared::default();

        let error = deliver(
            &receive_args(true),
            b"expected",
            b"another",
            &mut notices,
            (&mut Shared::default(), &mut output.clone()),
        )
        .unwrap_err();

        assert!(matches!(error, CommandError::PayloadMismatch));
        assert_eq!(output.text(), "");
    }

    #[test]
    fn a_payload_that_equals_the_expected_one_prints_only_that_it_matches() {
        let _lock = crate::profile::kdf_slots::exclusive_memory_lock();
        let fixture = crate::notice_support::account_with_a_second_device();
        let (_profile, events) = crate::notice_support::open_first_device(&fixture);
        let mut notices = NoticeReporter::new(events);
        let output = Shared::default();

        deliver(
            &receive_args(true),
            b"same",
            b"same",
            &mut notices,
            (&mut Shared::default(), &mut output.clone()),
        )
        .unwrap();

        assert_eq!(output.text(), "payload matches\n");
    }

    mod real_node;
}
