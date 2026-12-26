// SPDX-License-Identifier: AGPL-3.0-only
//! `recover`, `recover --finish`, `recover --give-up` and `recover --resume`
//! against a real `pigeon-node`, with real seeds, records, signatures and
//! profiles (Argon2id at the test cost of the commands, `profile_environment`).
//! The giving up of a leftover and of a stuck profile is in `settle_exits`,
//! `send` in `send_to_a_card`, `resend` in `resend_queued`, the warning of
//! `create-identity` about rejected prekeys in `prekey_warning`, its failed first send in
//! `first_send_failure`, the re-check of
//! the own device list that `receive` drives in `receive_recheck`, the read of a
//! message at its notice in `receive_notice`, and the rotation of the own
//! mailbox that it drives in `receive_rotation`. The fixture is
//! `tests/notice_support`, which starts the prebuilt node (`PIGEON_NODE_BIN`)
//! and makes its profiles at the same cost.

use pigeon_crypto::{
    error::LocalProtectionError,
    log_forms::{self, Watched},
};
use pigeon_platform::clock::FixedClock;
use pigeon_sdk::{DeviceAccount, RegistrationId};

use super::{
    super::{CommandError, finish, give_up, identity::recover_at, recover, resume},
    block_on,
};
use crate::args::DialArgs;
use crate::{
    args::{ProfileArgs, RecoverArgs, RecoverMode},
    notice_support::{OneDevice, PASSWORD, account_with_one_device},
};
use pigeon_sdk::{ProfileError, RecoveryError, error::SdkError};
use zeroize::Zeroizing;

/// `send` as the party of a test that typed every node it started: the card of the recipient names
/// a node that `--node` does not, and an address written by someone else never reaches loopback.
async fn send_typing_every_started_node(
    args: &crate::args::SendArgs,
    input: &crate::input::Input,
    profile: pigeon_sdk::Profile,
) -> Result<(), CommandError> {
    super::messaging::send_through(
        crate::notice_support::connector(),
        args,
        input,
        profile,
        &mut std::io::stderr(),
    )
    .await
}

/// `resend` as the party of [`send_typing_every_started_node`].
async fn resend_typing_every_started_node(
    args: &crate::args::ResendArgs,
    profile: &pigeon_sdk::Profile,
) -> Result<(), CommandError> {
    super::messaging::resend_through(
        crate::notice_support::connector(),
        args,
        profile,
        &mut std::io::stderr(),
    )
    .await
}

/// The password of the profiles these tests make. Distinct from the fixture's
/// own, so a test that uses the wrong one is plain to see.
const NEW_PASSWORD: &[u8] = b"recovered device password";

fn args(account: &OneDevice, profile: std::path::PathBuf, mode: RecoverMode) -> RecoverArgs {
    RecoverArgs {
        dial: DialArgs::default(),
        profile: ProfileArgs {
            profile,
            password_file: None,
        },
        node: account.address.clone(),
        one_time_prekeys: 2,
        mode,
        accept_data_loss: false,
        first_run: pigeon_sdk::profile::FirstRunChoice::FollowSelection,
    }
}

fn seed_bytes(account: &OneDevice) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(account.seed.clone().into_bytes())
}

/// The seed of `account` as `create-identity` showed it: with its check letters.
fn checked_seed_bytes(account: &OneDevice) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(account.checked_seed.clone().into_bytes())
}

/// The seed of `account` with its last character swapped for another character
/// of the seed: still a well-formed seed, of another account.
fn seed_with_a_typo(account: &OneDevice) -> Zeroizing<Vec<u8>> {
    let mut seed = account.seed.clone().into_bytes();
    let last = seed.len() - 1;
    let other = *seed.iter().find(|byte| **byte != seed[last]).unwrap();
    seed[last] = other;
    Zeroizing::new(seed)
}

/// The account id of the fixture's seed, as the CLI prints it.
fn account_id_text(account: &OneDevice) -> String {
    let account =
        DeviceAccount::from_seed_bytes(account.seed.as_bytes(), RegistrationId::generate())
            .unwrap();
    pigeon_sdk::lowercase_hex(account.account_id().unwrap().as_bytes())
}

fn files_in(directory: &tempfile::TempDir) -> Vec<String> {
    std::fs::read_dir(directory.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect()
}

#[test]
fn a_seed_with_a_typo_finds_no_account_shows_nothing_and_makes_no_profile() {
    let account = account_with_one_device();
    let directory = tempfile::tempdir().unwrap();
    let recovering = args(
        &account,
        directory.path().join("phone.db"),
        RecoverMode::Recover,
    );
    let mut notes = Vec::new();

    let error = block_on(recover(
        &recovering,
        NEW_PASSWORD,
        seed_with_a_typo(&account),
        &mut notes,
    ))
    .unwrap_err();

    assert!(
        matches!(error, CommandError::Recovery(RecoveryError::NoIdentity)),
        "{error}"
    );
    assert!(notes.is_empty(), "no account was found, so none is shown");
    assert!(files_in(&directory).is_empty(), "no profile was made");
}

#[test]
fn the_account_is_shown_before_the_profile_is_made_even_when_making_it_fails() {
    let account = account_with_one_device();
    let directory = tempfile::tempdir().unwrap();
    // A profile in a folder that does not exist cannot be made, after the
    // account was found.
    let unmakeable = directory.path().join("no-such-folder").join("phone.db");
    let recovering = args(&account, unmakeable, RecoverMode::Recover);
    let mut notes = Vec::new();

    let error = block_on(recover(
        &recovering,
        NEW_PASSWORD,
        seed_bytes(&account),
        &mut notes,
    ))
    .unwrap_err();

    let shown = String::from_utf8(notes).unwrap();
    assert!(shown.contains(&account_id_text(&account)), "{shown}");
    // The store error names the missing folder by its kind only.
    assert!(
        matches!(
            &error,
            CommandError::Recovery(RecoveryError::Profile(ProfileError::Store(refused)))
                if refused.to_string() == "file system error: NotFound"
        ),
        "{error}"
    );
    assert!(files_in(&directory).is_empty(), "no profile was made");
}

#[test]
fn a_recovery_shows_the_account_and_makes_a_profile_that_opens_with_the_password() {
    let account = account_with_one_device();
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("phone.db");
    let recovering = args(&account, profile.clone(), RecoverMode::Recover);
    let mut notes = Vec::new();

    // The seed as it was written down at creation, with its check letters.
    block_on(recover(
        &recovering,
        NEW_PASSWORD,
        checked_seed_bytes(&account),
        &mut notes,
    ))
    .unwrap();

    let shown = String::from_utf8(notes).unwrap();
    assert!(shown.contains(&account_id_text(&account)), "{shown}");
    log_forms::assert_no_leaks(
        &shown,
        &[
            Watched::text("the seed", &account.seed),
            Watched::text("the seed with its letters", &account.checked_seed),
        ],
    );
    crate::notice_support::reopen(&profile, NEW_PASSWORD);
}

#[test]
fn finishing_and_giving_up_a_profile_that_is_confirmed_are_refused_and_keep_it() {
    let account = account_with_one_device();
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("phone.db");
    block_on(recover(
        &args(&account, profile.clone(), RecoverMode::Recover),
        NEW_PASSWORD,
        seed_bytes(&account),
        &mut Vec::new(),
    ))
    .unwrap();

    let finishing = block_on(finish(
        &args(&account, profile.clone(), RecoverMode::Finish),
        NEW_PASSWORD,
        seed_bytes(&account),
        &mut Vec::new(),
    ))
    .unwrap_err();
    let giving_up = block_on(give_up(
        &args(&account, profile.clone(), RecoverMode::GiveUp),
        NEW_PASSWORD,
        seed_bytes(&account),
        &mut Vec::new(),
    ))
    .unwrap_err();

    for error in [finishing, giving_up] {
        assert!(matches!(error, CommandError::ListingConfirmed), "{error}");
    }
    crate::notice_support::reopen(&profile, NEW_PASSWORD);
}

/// Runs a recovery on `profile` that stops at the bundle step and returns the
/// error `recover` gave. The listing needs no clock, so it is published and
/// confirmed; the bundle is then signed at a clock one second before the epoch,
/// which the SDK refuses before anything of it is sent. The node holds the
/// list; the profile is kept with the listing confirmed and no key published.
fn recovery_that_stopped_at_the_bundle_step(
    account: &OneDevice,
    profile: &std::path::Path,
) -> CommandError {
    let recovering = args(account, profile.to_path_buf(), RecoverMode::Recover);
    block_on(recover_at(
        &recovering,
        NEW_PASSWORD,
        seed_bytes(account),
        &mut Vec::new(),
        &FixedClock::at(std::time::UNIX_EPOCH - std::time::Duration::from_secs(1)),
    ))
    .unwrap_err()
}

#[test]
fn recover_resume_ends_a_recovery_whose_bundle_step_stopped() {
    let account = account_with_one_device();
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("phone.db");
    let stopped = recovery_that_stopped_at_the_bundle_step(&account, &profile);
    assert!(
        matches!(stopped, CommandError::UnconfirmedProfile { .. }),
        "{stopped}"
    );
    let mut notes = Vec::new();

    block_on(resume(
        &args(&account, profile.clone(), RecoverMode::Resume),
        NEW_PASSWORD,
        seed_bytes(&account),
        &mut notes,
    ))
    .unwrap();

    let shown = String::from_utf8(notes).unwrap();
    assert!(shown.contains(&account_id_text(&account)), "{shown}");
    assert!(shown.contains("no device list is signed"), "{shown}");
    log_forms::assert_no_leaks(&shown, &[Watched::text("the seed", &account.seed)]);
    crate::notice_support::reopen(&profile, NEW_PASSWORD);
}

#[test]
fn recover_resume_on_a_finished_profile_sends_nothing() {
    let account = account_with_one_device();
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("phone.db");
    block_on(recover(
        &args(&account, profile.clone(), RecoverMode::Recover),
        NEW_PASSWORD,
        seed_bytes(&account),
        &mut Vec::new(),
    ))
    .unwrap();

    let error = block_on(resume(
        &args(&account, profile.clone(), RecoverMode::Resume),
        NEW_PASSWORD,
        seed_bytes(&account),
        &mut Vec::new(),
    ))
    .unwrap_err();

    // The keys are held and no publication is pending: the profile published
    // already, and the refusal comes before any request (SDK tests prove the
    // count; here the refusal that says a set is already held, and the profile
    // that still opens). The store error type is not named by this crate, so
    // the refusal is told by its text.
    assert!(
        matches!(
            &error,
            CommandError::Recovery(RecoveryError::Sdk(SdkError::Store(refused)))
                if refused.to_string() == "the profile already holds private prekeys"
        ),
        "{error}"
    );
    crate::notice_support::reopen(&profile, NEW_PASSWORD);
}

#[test]
fn the_confirmed_listing_refusal_and_the_kept_profile_message_name_recover_resume() {
    let account = account_with_one_device();
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("phone.db");

    let stopped = recovery_that_stopped_at_the_bundle_step(&account, &profile);
    let refused = block_on(finish(
        &args(&account, profile.clone(), RecoverMode::Finish),
        NEW_PASSWORD,
        seed_bytes(&account),
        &mut Vec::new(),
    ))
    .unwrap_err();

    for error in [stopped, refused] {
        let text = error.to_string();
        assert!(text.contains("`recover --resume`"), "{text}");
    }
}

#[test]
fn a_wrong_password_signs_nothing_for_finish_or_give_up() {
    let account = account_with_one_device();
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("phone.db");
    block_on(recover(
        &args(&account, profile.clone(), RecoverMode::Recover),
        NEW_PASSWORD,
        seed_bytes(&account),
        &mut Vec::new(),
    ))
    .unwrap();

    for settle in [RecoverMode::Finish, RecoverMode::GiveUp] {
        let recovering = args(&account, profile.clone(), settle);
        let error = match settle {
            RecoverMode::Finish => block_on(finish(
                &recovering,
                PASSWORD.as_bytes(),
                seed_bytes(&account),
                &mut Vec::new(),
            )),
            _ => block_on(give_up(
                &recovering,
                PASSWORD.as_bytes(),
                seed_bytes(&account),
                &mut Vec::new(),
            )),
        }
        .unwrap_err();

        assert!(
            matches!(
                &error,
                CommandError::Recovery(RecoveryError::Profile(ProfileError::Protection(cause)))
                    if cause.to_string() == LocalProtectionError::WrongPasswordOrFactor.to_string()
            ),
            "{error}"
        );
    }
    crate::notice_support::reopen(&profile, NEW_PASSWORD);
}

mod first_send_failure;
mod handoff;
mod join_network;
mod linking;
mod linking_cancel;
mod linking_wait;
mod prekey_warning;
mod receive_notice;
mod receive_recheck;
mod request_texts;
mod resend_first_publication;
mod resend_queued;
mod revoke_networks;
mod seam;
mod send_result;
mod send_to_a_card;
mod settle_exits;

/// `receive` against a real `pigeon-node` drives the rotation of the own mailbox
/// after an own-device revocation (spec section 4.5.7, "When the rotation runs":
/// at the open and while the app stays open). The account's second device
/// revokes its own key and the first device observes that list, which draws
/// the deadline of the round of its mailbox in `public` (registered at the node
/// at version 1). The deadline is read on the wall clock of the profile, which
/// the test moves past every deadline: at the open in one test (the rotation
/// ends before the inbox opens), while `receive` waits in the other (the tick
/// of the loop finds it). Each test starts the node, so a generated mutant scope
/// runs it only when its packages lie outside the node closure (that stage keeps
/// the prebuilt node; inside the closure it removes it); every wait is under a
/// deadline. The second test stops `receive` when the profile it lent shows the
/// rotation done, or at `ROTATION_BOUND`, not at a fixed receive window.
mod receive_rotation {
    use std::{
        future::Future,
        sync::Arc,
        time::{Duration, Instant, SystemTime, UNIX_EPOCH},
    };

    use pigeon_platform::clock::{ManualClock, SystemClock};
    use pigeon_sdk::{
        Messenger, NetworkId, NodeRoles, Profile, directory::DirectoryClient,
        port::DirectoryConnector,
    };

    use super::super::receive;
    use super::*;
    use crate::{
        args::{NetworkIdBytes, ReceiveArgs},
        input::read_input,
        notice_support::{Fixture, account_with_a_second_device, observe_served_list, reopen},
        notices::NoticeReporter,
    };

    /// The network of the mailbox, the one the node serves.
    const NETWORK: &[u8] = b"public";

    /// Past every deadline the delay can draw (spec section 4.5.7: 48 h at
    /// most).
    const PAST_EVERY_DEADLINE: Duration = Duration::from_hours(49);

    /// How long `receive` waits for a message when the round is due at the
    /// open: the rotation ends before the wait starts, so the wait itself
    /// proves nothing.
    const SHORT_WAIT_SECS: u64 = 2;

    /// The longest the test waits for the rotation once the deadline has
    /// passed: one tick (10 s) and the round on a loaded machine. It is only
    /// the bound of a broken rotation: a working one ends the wait at once.
    const ROTATION_BOUND: Duration = Duration::from_secs(60);

    /// How long `receive` outlives `ROTATION_BOUND`, so the bound ends the test
    /// first and `receive` never ends the wait itself.
    const RECEIVE_MARGIN_SECS: u64 = 10;

    /// How often the test looks at the profile for the rotation.
    const OBSERVE_EVERY: Duration = Duration::from_secs(1);

    /// The longest a whole command may take before the test calls it hung.
    const COMMAND_DEADLINE: Duration = Duration::from_secs(40);

    fn network() -> NetworkId {
        NetworkId::new(NETWORK.to_vec()).unwrap()
    }

    /// The fixture with a round of the rotation drawn on its first device: the
    /// first device registered its mailbox in `public` (version 1) and saw the
    /// second device listed, the second device revoked its own key, and the
    /// first device observed that list. The profiles are closed.
    fn a_drawn_round() -> Fixture {
        let fixture = account_with_a_second_device();
        let roles = NodeRoles::choose(std::slice::from_ref(&fixture.address)).unwrap();
        let first = reopen(&fixture.first_profile, PASSWORD.as_bytes());
        block_on(async {
            let messenger = Messenger::new(
                crate::notice_support::connector(),
                &first,
                Arc::new(SystemClock),
            )
            .unwrap();
            drop(messenger.publish_inbox(&network(), &roles).await.unwrap());
        });
        observe_served_list(&first, &fixture.seed, &fixture.address);
        let second = reopen(&fixture.second_profile, PASSWORD.as_bytes());
        block_on(async {
            let node = crate::notice_support::connector()
                .connect_directory(pigeon_sdk::port::NetworkEntry::public(), &fixture.address)
                .await
                .unwrap();
            let authorization = second.authorize(PASSWORD.as_bytes()).unwrap();
            second
                .publish_own_key_revocation(authorization, &mut DirectoryClient::new(node))
                .await
                .unwrap();
        });
        observe_served_list(&first, &fixture.seed, &fixture.address);
        let mailbox = first
            .mailbox_for_test(&network())
            .unwrap()
            .expect("a mailbox");
        assert_eq!(mailbox.registration_version(), 1);
        fixture
    }

    /// A wall clock at the present time.
    fn now() -> ManualClock {
        let elapsed = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        ManualClock::at_unix_secs(elapsed.as_secs())
    }

    /// The first device's profile, with `clock` as its wall clock.
    fn open_on(fixture: &Fixture, clock: &ManualClock) -> Profile {
        let environment = crate::profile::profile_environment().with_wall_clock(clock.wall_clock());
        Profile::open_existing_in(&fixture.first_profile, PASSWORD.as_bytes(), &environment)
            .unwrap()
    }

    fn receive_args(fixture: &Fixture, timeout_secs: u64) -> ReceiveArgs {
        ReceiveArgs {
            dial: DialArgs::default(),
            profile: ProfileArgs {
                profile: fixture.first_profile.clone(),
                password_file: None,
            },
            node: vec![fixture.address.clone()],
            network: NetworkIdBytes(NETWORK.to_vec()),
            card_out: fixture.directory.path().join("rotating.card"),
            timeout_secs,
            expect_stdin: false,
            expect_sender: None,
        }
    }

    /// Runs `receive` on `profile` to its end, beside `beside`, under the
    /// deadline of a command.
    fn receive_beside(args: &ReceiveArgs, profile: &Profile, beside: impl Future<Output = ()>) {
        let mut notices = NoticeReporter::new(profile.own_device_events().unwrap().unwrap());
        let input = read_input(&b""[..], false).unwrap();
        let ended = block_on(async {
            tokio::time::timeout(COMMAND_DEADLINE, async {
                tokio::join!(
                    Box::pin(receive(args, &input, profile, &mut notices)),
                    beside
                )
            })
            .await
        });
        let (outcome, ()) = ended.expect("the command ends with its wait");
        assert!(
            matches!(outcome, Err(CommandError::Sdk(SdkError::NothingReceived))),
            "no message was sent, so the wait ends at its timeout: {outcome:?}"
        );
    }

    /// Runs `receive` on `profile` until `observed` completes, then stops it.
    /// `receive` ending first is a failure: no message was sent, and its window
    /// outlives the bound of `observed`.
    fn receive_until(args: &ReceiveArgs, profile: &Profile, observed: impl Future<Output = ()>) {
        let mut notices = NoticeReporter::new(profile.own_device_events().unwrap().unwrap());
        let input = read_input(&b""[..], false).unwrap();
        block_on(async {
            tokio::select! {
                outcome = Box::pin(receive(args, &input, profile, &mut notices)) => {
                    panic!("the command ended before the rotation was observed: {outcome:?}")
                }
                () = observed => {}
            }
        });
    }

    /// Whether the mailbox of `profile` is at version 2 and no round is due:
    /// the state that `assert_rotated` asserts.
    fn is_rotated(profile: &Profile) -> bool {
        let mailbox = profile
            .mailbox_for_test(&network())
            .unwrap()
            .expect("a mailbox");
        mailbox.registration_version() == 2 && profile.due_rotation_round_count().unwrap() == 0
    }

    /// Completes when `profile` shows the rotation done; fails at
    /// `ROTATION_BOUND`.
    async fn rotation_observed(profile: &Profile) {
        let bound = Instant::now() + ROTATION_BOUND;
        while !is_rotated(profile) {
            assert!(
                Instant::now() < bound,
                "the rotation was not observed within {ROTATION_BOUND:?} of the deadline"
            );
            tokio::time::sleep(OBSERVE_EVERY).await;
        }
    }

    /// The round is gone and the mailbox is at version 2: the node accepted
    /// version 2 (a round completes only then, spec section 4.5.7).
    fn assert_rotated(fixture: &Fixture, clock: &ManualClock) {
        let profile = open_on(fixture, clock);
        let mailbox = profile
            .mailbox_for_test(&network())
            .unwrap()
            .expect("a mailbox");
        assert_eq!(mailbox.registration_version(), 2, "version 2 registered");
        assert!(
            profile.due_rotation_round_count().unwrap() == 0,
            "the round completed"
        );
    }

    #[test]
    fn a_round_due_at_the_open_is_rotated_by_receive_before_it_waits() {
        let fixture = a_drawn_round();
        let clock = now();
        clock.advance(PAST_EVERY_DEADLINE);
        let args = receive_args(&fixture, SHORT_WAIT_SECS);

        receive_beside(&args, &open_on(&fixture, &clock), async {});

        assert_rotated(&fixture, &clock);
        // The inbox opened on the mailbox as the rotation left it: a rotation
        // that ran beside the opening would have moved the mailbox under it.
        assert!(
            args.card_out.exists(),
            "the inbox opened and the card was written"
        );
    }

    #[test]
    fn a_round_whose_deadline_passes_while_receive_waits_is_rotated_by_its_next_tick() {
        let fixture = a_drawn_round();
        let clock = now();
        let args = receive_args(&fixture, ROTATION_BOUND.as_secs() + RECEIVE_MARGIN_SECS);
        let profile = open_on(&fixture, &clock);
        // The inbox is open once the card is written; only then does the
        // deadline pass, so the run at the open found nothing due.
        let deadline_passes_and_the_rotation_follows = async {
            while !args.card_out.exists() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            clock.advance(PAST_EVERY_DEADLINE);
            rotation_observed(&profile).await;
        };

        receive_until(&args, &profile, deadline_passes_and_the_rotation_follows);
        drop(profile);

        assert_rotated(&fixture, &clock);
    }
}
