// SPDX-License-Identifier: AGPL-3.0-only
//! The commands, over the `sdk`.

use std::{
    fs,
    io::{self, Read as _},
    path::Path,
    sync::Arc,
    time::Duration,
};

use pigeon_platform::{clock::SystemClock, key_files::write_user_file};
use pigeon_sdk::{
    ContactCard, Libp2pConnector, Messenger, NetworkId, Profile, contact_card::MAX_CARD_BYTES,
    error::SdkError, messenger::MIN_RECEIVE_POLL_INTERVAL,
};

mod contacts;
mod error;
pub use contacts::add_contact;
pub use error::CommandError;
mod identity;
use identity::find_account;
mod messaging;
pub use identity::{answer_change, publish_identity, recover};
pub use messaging::{receive, send};
mod resume;
mod settle;
pub use resume::resume;
pub use settle::{finish, give_up};

/// How often `receive` asks the node for new blobs: the shortest the SDK
/// accepts (spec section 4.5, "Reading the own mailbox").
const POLL_INTERVAL: Duration = MIN_RECEIVE_POLL_INTERVAL;

/// The messenger of this run, over the profile of the device.
///
/// The registration id of every bundle and session comes from the profile's
/// `DeviceState` (spec §3.2); the mailbox key and write key of every mailbox
/// come from the profile's sealed store, one pair per network (ADR 0021 section
/// 2.1), and every session from its sessions table (ADR 0011 section 2.6). The
/// same device on the next run uses the same ones.
fn messenger(profile: &Profile) -> Result<Messenger<'_, Libp2pConnector>, CommandError> {
    Ok(Messenger::new(
        Libp2pConnector,
        profile,
        Arc::new(SystemClock),
    )?)
}

/// The network of `bytes`.
fn network(bytes: &[u8]) -> Result<NetworkId, CommandError> {
    NetworkId::new(bytes.to_vec()).map_err(|_| CommandError::InvalidNetwork)
}

fn write_card(path: &Path, card: &ContactCard) -> Result<(), CommandError> {
    let bytes = card.encode();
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

/// The card at `path`. The file is read for at most one byte more than the
/// largest card, so a path that names a huge file or a device that never ends
/// costs a bounded read, and the codec refuses the extra byte as too large
/// before it reads a version (ADR 0021 section 2.7).
fn read_card(path: &Path) -> Result<ContactCard, CommandError> {
    let at_path = |source: io::Error| CommandError::File {
        path: path.display().to_string(),
        source,
    };
    let file = fs::File::open(path).map_err(at_path)?;
    let bytes = read_at_most_a_card(file).map_err(at_path)?;
    Ok(ContactCard::decode(&bytes).map_err(SdkError::from)?)
}

/// What `reader` gives, up to [`MAX_CARD_BYTES`] and one byte more.
fn read_at_most_a_card(reader: impl io::Read) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader
        .take(u64::try_from(MAX_CARD_BYTES + 1).unwrap_or(u64::MAX))
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::identity::{found_account_note, settled_or_failed, write_answer};
    use super::messaging::deliver;
    use super::*;
    use crate::args::{ProfileArgs, ReceiveArgs, RecoverArgs, RecoverMode};
    use crate::notices::NoticeReporter;
    use pigeon_sdk::error::TransportError;
    use pigeon_sdk::{NoticeAnswer, ProfileError, RecoveryError};
    use zeroize::Zeroizing;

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
            accept_data_loss: false,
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
    fn cli_card_read_stops_at_the_card_cap() {
        // A reader that never ends: an unbounded read would not return.
        let bytes = read_at_most_a_card(io::repeat(7)).unwrap();

        assert_eq!(bytes.len(), MAX_CARD_BYTES + 1);
        assert_eq!(
            ContactCard::decode(&bytes),
            Err(pigeon_sdk::ContactCardError::TooLarge)
        );
    }

    #[test]
    fn a_card_file_over_the_cap_is_refused_as_too_large() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("big.card");
        crate::test_files::write(&path, vec![2u8; MAX_CARD_BYTES + 100]).unwrap();

        let error = read_card(&path).unwrap_err();

        assert!(
            matches!(
                error,
                CommandError::Sdk(SdkError::Contact(pigeon_sdk::ContactCardError::TooLarge))
            ),
            "{error}"
        );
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
            expect_sender: None,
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

    /// The card of the account `account` made, naming its node.
    fn card_of(account: &crate::notice_support::OneDevice) -> ContactCard {
        let account_id = pigeon_sdk::DeviceAccount::from_seed_bytes(
            account.seed.as_bytes(),
            pigeon_sdk::RegistrationId::generate(),
        )
        .unwrap()
        .account_id()
        .unwrap();
        ContactCard::new(&account_id, std::slice::from_ref(&account.address)).unwrap()
    }

    fn identity_key_of(seed: &str) -> pigeon_crypto::identity::IdentityPublicKey {
        pigeon_crypto::seed::Seed::from_provisioning(seed.as_bytes())
            .unwrap()
            .identity()
            .unwrap()
            .public_key()
            .unwrap()
    }

    /// Runs `add-contact` for the profile of `adder` with `card`: the result, what
    /// reached standard output, and the profile closed again.
    fn add(
        adder: &crate::notice_support::OneDevice,
        card: &ContactCard,
    ) -> (Result<(), CommandError>, String) {
        let directory = tempfile::tempdir().unwrap();
        let card_file = directory.path().join("contact.card");
        crate::test_files::write(&card_file, card.encode()).unwrap();
        let args = crate::args::AddContactArgs {
            profile: ProfileArgs {
                profile: adder.first_profile.clone(),
                password_file: None,
            },
            card: card_file,
        };
        let profile = Profile::open(
            &adder.first_profile,
            crate::notice_support::PASSWORD.as_bytes(),
        )
        .unwrap();
        let mut output = Vec::new();
        let outcome = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(add_contact(&args, profile, &mut output));
        (outcome, String::from_utf8(output).unwrap())
    }

    #[test]
    fn add_contact_prints_the_safety_number_and_unverified_and_stores_the_contact() {
        let _lock = crate::profile::kdf_slots::exclusive_memory_lock();
        let adder = crate::notice_support::account_with_one_device();
        let contact = crate::notice_support::account_with_one_device();
        let card = card_of(&contact);

        let (outcome, output) = add(&adder, &card);

        outcome.unwrap();
        let number = pigeon_sdk::SafetyNumber::between(
            &identity_key_of(&adder.seed),
            &identity_key_of(&contact.seed),
        )
        .unwrap();
        assert_eq!(
            output,
            format!("contact added: unverified\nsafety number: {number}\n")
        );
        let reopened = Profile::open(
            &adder.first_profile,
            crate::notice_support::PASSWORD.as_bytes(),
        )
        .unwrap();
        let account = pigeon_sdk::DeviceAccount::from_seed_bytes(
            contact.seed.as_bytes(),
            pigeon_sdk::RegistrationId::generate(),
        )
        .unwrap()
        .account_id()
        .unwrap();
        assert!(reopened.contact(&account).unwrap().is_some());
        assert!(reopened.is_correspondent(&account).unwrap());
    }

    #[test]
    fn a_refused_add_contact_prints_no_number_and_no_card_byte() {
        let _lock = crate::profile::kdf_slots::exclusive_memory_lock();
        let adder = crate::notice_support::account_with_one_device();
        let node = crate::notice_support::account_with_one_device();
        // The card claims an account that the node of the card does not hold.
        let claimed = pigeon_sdk::DeviceAccount::from_seed_bytes(
            b"0bcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01",
            pigeon_sdk::RegistrationId::generate(),
        )
        .unwrap()
        .account_id()
        .unwrap();
        let card = ContactCard::new(&claimed, std::slice::from_ref(&node.address)).unwrap();

        let (outcome, output) = add(&adder, &card);

        let error = outcome.unwrap_err().to_string();
        assert_eq!(output, "", "nothing reaches standard output");
        let claimed_hex = crate::hex::encode(claimed.as_bytes());
        for card_text in [
            claimed_hex,
            node.address.clone(),
            crate::hex::encode(&card.encode()),
        ] {
            assert!(!error.contains(&card_text), "{error}");
        }
        let reopened = Profile::open(
            &adder.first_profile,
            crate::notice_support::PASSWORD.as_bytes(),
        )
        .unwrap();
        assert!(reopened.contact(&claimed).unwrap().is_none());
        assert!(!reopened.is_correspondent(&claimed).unwrap());
    }

    mod real_node;
    mod seed_check;
}
