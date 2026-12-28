// SPDX-License-Identifier: AGPL-3.0-only
//! The commands, over the `sdk`.

use std::{
    fs,
    io::{self, Read as _},
    path::Path,
    sync::Arc,
    time::Duration,
};

use pigeon_libp2p_client::Libp2pConnector;
use pigeon_platform::{clock::SystemClock, key_files::write_user_file};

use pigeon_sdk::{
    ContactCard, Messenger, NetworkId, Profile,
    contact_card::MAX_CARD_BYTES,
    error::SdkError,
    node_address::{ThirdPartyAddresses, TypedNodes},
};

use crate::args::RecoverArgs;

mod contact_devices;
mod contacts;
mod error;
mod forget_attempts;
mod history;
mod invitation;
pub use contact_devices::contact_devices;
#[cfg(test)]
pub(crate) use contacts::{NODES_REMOVED, NODES_REPLACED, NODES_STORED};
pub use contacts::{add_contact, reconfirm, verify};
pub use invitation::accept_invitation;
mod devices;
pub use devices::{check_password_can_be_hidden, list_devices};
mod publish_device_list;
mod revoke_device;
pub use error::CommandError;
pub use forget_attempts::{forget_key_store_attempts, full_list_text};
pub use history::{delete_history, history_full_text, history_retention};
pub use publish_device_list::publish_device_list;
pub use revoke_device::revoke_device;
mod identity;
use identity::find_account;
mod linking;
pub use linking::{approve_link, link_device};
mod messaging;
mod network_use;
mod networks;
mod node_id;
mod recheck;
mod request_texts;
mod unreached;
pub use identity::{answer_change, publish_identity, recover};
pub use messaging::{receive, resend, send};
pub use network_use::{end_network, use_network};
pub use networks::{join_network, list_networks};
pub use node_id::node_id;
mod resend_first_publication;
mod resume;
mod settle;
mod sinks;
pub use resend_first_publication::resend_first_publication;
pub use resume::resume;
pub use settle::{finish, give_up};

/// How often `receive` asks the node for new blobs while no notify stream of
/// its mailbox or intro queue is up: the fallback of the SDK wait, which reads
/// at a notice while a stream is up (ADR 0036 section 2.4).
const POLL_INTERVAL: Duration = Duration::from_secs(1);

/// The messenger of this run, over the profile of the device.
///
/// The registration id of every bundle and session comes from the profile's
/// `DeviceState` (spec §3.2); the mailbox key and write key of every mailbox
/// come from the profile's sealed store, one pair per network (ADR 0021 section
/// 2.1), and every session from its sessions table (ADR 0011 section 2.6). The
/// same device on the next run uses the same ones.
fn messenger(
    profile: &Profile,
    connector: Libp2pConnector,
) -> Result<Messenger<'_, Libp2pConnector>, CommandError> {
    Ok(Messenger::new(connector, profile, Arc::new(SystemClock))?)
}

/// The connector of a command: the nodes the person typed with `--node` are dialled as typed,
/// and every other address (the ones a contact card, a linking code, an invitation or a device
/// record names) passes the dial filter under `third_party`.
fn connector<T: AsRef<str>>(
    typed_nodes: &[T],
    third_party: ThirdPartyAddresses,
) -> Libp2pConnector {
    Libp2pConnector::new(
        TypedNodes::new(typed_nodes.iter().map(AsRef::as_ref)),
        third_party,
    )
}

/// The connector of a recovery command, whose one typed node is `--node`.
fn recovery_connector(args: &RecoverArgs) -> Libp2pConnector {
    connector(std::slice::from_ref(&args.node), args.dial.third_party)
}

/// The network of `bytes`.
fn network(bytes: &[u8]) -> Result<NetworkId, CommandError> {
    NetworkId::new(bytes.to_vec()).map_err(|_| CommandError::InvalidNetwork)
}

fn write_card(path: &Path, card: &ContactCard) -> Result<(), CommandError> {
    let bytes = card.encode();
    write_public_bytes(path, &bytes)
}

/// Writes public bytes, a card or a member file, at the path the user typed.
/// `write_user_file` refuses a path that is a key file, a database or a link to
/// one before any file operation, so no such flag can truncate a profile.
fn write_public_bytes(path: &Path, bytes: &[u8]) -> Result<(), CommandError> {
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
    use super::sinks::Sinks;
    use super::*;
    use crate::args::{DialArgs, ProfileArgs, ReceiveArgs, RecoverArgs, RecoverMode};
    use crate::notices::NoticeReporter;
    use pigeon_sdk::error::TransportError;
    use pigeon_sdk::{NoticeAnswer, ProfileError, RecoveryError};
    use zeroize::Zeroizing;

    const NODE: &str =
        "/ip4/127.0.0.1/tcp/1/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";
    const OTHER_NODE: &str =
        "/ip4/127.0.0.1/tcp/2/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";

    #[test]
    fn the_connector_of_a_command_types_the_nodes_of_node_and_carries_the_setting() {
        let nodes = [NODE.to_owned(), OTHER_NODE.to_owned()];
        for setting in [
            ThirdPartyAddresses::PublicOnly,
            ThirdPartyAddresses::AdmitInternal,
        ] {
            assert_eq!(
                connector(&nodes, setting),
                Libp2pConnector::new(TypedNodes::new([NODE, OTHER_NODE]), setting)
            );
        }
        assert_ne!(
            connector(&nodes, ThirdPartyAddresses::PublicOnly),
            connector(&nodes, ThirdPartyAddresses::AdmitInternal),
            "the setting reaches the connector"
        );
        assert_ne!(
            connector(&nodes[..1], ThirdPartyAddresses::PublicOnly),
            connector(&nodes, ThirdPartyAddresses::PublicOnly),
            "every node of `--node` is typed"
        );
        assert_ne!(
            connector(&nodes[..1], ThirdPartyAddresses::PublicOnly),
            connector::<String>(&[], ThirdPartyAddresses::PublicOnly),
            "a typed node is not the same as none"
        );
    }

    #[test]
    fn a_recovery_types_its_one_node_and_carries_the_setting() {
        for setting in [
            ThirdPartyAddresses::PublicOnly,
            ThirdPartyAddresses::AdmitInternal,
        ] {
            let args = RecoverArgs {
                dial: DialArgs {
                    third_party: setting,
                },
                profile: ProfileArgs {
                    profile: "/nonexistent/profile.db".into(),
                    password_file: None,
                },
                node: NODE.to_owned(),
                one_time_prekeys: 1,
                mode: RecoverMode::Recover,
                accept_data_loss: false,
                first_run: pigeon_sdk::profile::FirstRunChoice::FollowSelection,
            };
            assert_eq!(
                recovery_connector(&args),
                Libp2pConnector::new(TypedNodes::new([NODE]), setting)
            );
        }
    }

    #[test]
    fn a_seed_line_that_is_not_text_is_refused_before_any_node_is_asked() {
        let args = RecoverArgs {
            dial: DialArgs::default(),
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
        pigeon_test_support::files::write(&profile, b"stands for the profile").unwrap();
        (directory, profile)
    }

    /// `--card-out` at a key file of a profile must not truncate it.
    #[test]
    fn a_card_out_at_a_key_file_is_refused_and_the_key_file_stays() {
        let directory = tempfile::tempdir().unwrap();
        let key_file = directory.path().join("phone.db.rootkey");
        pigeon_test_support::files::write(&key_file, b"the wrapped keys").unwrap();

        let error = write_public_bytes(&key_file, b"a contact card").unwrap_err();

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
        pigeon_test_support::files::write(&path, vec![2u8; MAX_CARD_BYTES + 100]).unwrap();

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

        write_public_bytes(&card, b"a contact card").unwrap();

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
        for opens_the_profile_first in [&finish, &give_up] {
            assert_eq!(
                opens_the_profile_first,
                &format!("Account found on the node: {account}\n"),
                "what the profile is is not known before it is opened"
            );
        }
        assert!(
            resume.contains(&account) && resume.contains("no device list is signed"),
            "{resume}"
        );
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

    /// The arguments of a `receive` that never reaches a profile or a node.
    pub(super) fn receive_args(expect_stdin: bool) -> ReceiveArgs {
        ReceiveArgs {
            dial: DialArgs::default(),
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
            Sinks {
                notes: &mut sink.clone(),
                output: &mut sink.clone(),
            },
        )
        .unwrap();

        let text = sink.text();
        let notice = text.find("own-device notice (change ").unwrap();
        let payload = text.find("the decrypted payload").unwrap();
        assert!(notice < payload, "{text}");
    }

    #[test]
    fn a_payload_that_differs_from_the_expected_one_prints_no_match() {
        let fixture = crate::notice_support::account_with_a_second_device();
        let (_profile, events) = crate::notice_support::open_first_device(&fixture);
        let mut notices = NoticeReporter::new(events);
        let output = Shared::default();

        let error = deliver(
            &receive_args(true),
            b"expected",
            b"another",
            &mut notices,
            Sinks {
                notes: &mut Shared::default(),
                output: &mut output.clone(),
            },
        )
        .unwrap_err();

        assert!(matches!(error, CommandError::PayloadMismatch));
        assert_eq!(output.text(), "");
    }

    #[test]
    fn a_payload_that_equals_the_expected_one_prints_only_that_it_matches() {
        let fixture = crate::notice_support::account_with_a_second_device();
        let (_profile, events) = crate::notice_support::open_first_device(&fixture);
        let mut notices = NoticeReporter::new(events);
        let output = Shared::default();

        deliver(
            &receive_args(true),
            b"same",
            b"same",
            &mut notices,
            Sinks {
                notes: &mut Shared::default(),
                output: &mut output.clone(),
            },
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

    /// The public keys of the account of `seed`, from its own two identity
    /// keys (the keys a safety number is made of).
    fn account_keys_of(seed: &str) -> pigeon_crypto::identity_records::AccountKeys {
        let seed = pigeon_crypto::seed::Seed::from_provisioning(seed.as_bytes()).unwrap();
        let (identity, identity_pq) = (seed.identity().unwrap(), seed.identity_pq().unwrap());
        pigeon_crypto::identity_records::RecordSigner::new(&identity, &identity_pq)
            .unwrap()
            .keys()
            .clone()
    }

    /// [`add_in`] the public network, for the profile of `adder`.
    fn add(
        adder: &crate::notice_support::OneDevice,
        card: &ContactCard,
    ) -> (Result<(), CommandError>, String) {
        add_in(b"public", &adder.first_profile, card)
    }

    /// Runs `add-contact` in `network` for the profile at `adder` with `card`: the result, what
    /// reached standard output, and the profile closed again.
    fn add_in(
        network: &[u8],
        adder: &std::path::Path,
        card: &ContactCard,
    ) -> (Result<(), CommandError>, String) {
        let directory = tempfile::tempdir().unwrap();
        let card_file = directory.path().join("contact.card");
        pigeon_test_support::files::write(&card_file, card.encode()).unwrap();
        let args = crate::args::AddContactArgs {
            dial: DialArgs::default(),
            profile: ProfileArgs {
                profile: adder.to_path_buf(),
                password_file: None,
            },
            contact: crate::args::ContactSource::Card(card_file),
            network: crate::args::NetworkIdBytes(network.to_vec()),
        };
        let profile =
            crate::notice_support::reopen(adder, crate::notice_support::PASSWORD.as_bytes());
        let mut output = Vec::new();
        let outcome = block_on(contacts::add_contact_through(
            crate::notice_support::connector(),
            &args,
            profile,
            &mut output,
            &mut Vec::new(),
        ));
        (outcome, String::from_utf8(output).unwrap())
    }

    #[test]
    fn add_contact_prints_the_safety_number_and_unverified_and_stores_the_contact() {
        let adder = crate::notice_support::account_with_one_device();
        let contact = crate::notice_support::account_with_one_device();
        let card = card_of(&contact);

        let (outcome, output) = add(&adder, &card);

        outcome.unwrap();
        let number = pigeon_crypto::safety_number::SafetyNumber::between(
            &account_keys_of(&adder.seed),
            &account_keys_of(&contact.seed),
        )
        .unwrap();
        assert_eq!(
            output,
            format!("contact added: unverified\nsafety number: {number}\n")
        );
        let line = output.lines().nth(1).unwrap();
        let groups: Vec<&str> = line
            .strip_prefix("safety number: ")
            .unwrap()
            .split(' ')
            .collect();
        assert_eq!(groups.len(), 12, "the number is 12 groups");
        assert!(
            groups.iter().all(|group| {
                group.len() == 5 && group.bytes().all(|byte| byte.is_ascii_digit())
            }),
            "each group is 5 digits"
        );
        assert_eq!(groups.concat(), number.digits());
        let reopened = crate::notice_support::reopen(
            &adder.first_profile,
            crate::notice_support::PASSWORD.as_bytes(),
        );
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
        let claimed_hex = pigeon_sdk::lowercase_hex(claimed.as_bytes());
        for card_text in [
            claimed_hex,
            node.address.clone(),
            pigeon_sdk::lowercase_hex(&card.encode()),
        ] {
            assert!(!error.contains(&card_text), "{error}");
        }
        let reopened = crate::notice_support::reopen(
            &adder.first_profile,
            crate::notice_support::PASSWORD.as_bytes(),
        );
        assert!(reopened.contact(&claimed).unwrap().is_none());
        assert!(!reopened.is_correspondent(&claimed).unwrap());
    }

    // ---- verify, reconfirm and the send warning (flow F09) -------------------
    //
    // Real nodes, real profiles and records. A change of identity is marked the
    // way a hostile node's answer marks it (an honest node refuses the record
    // under `AccountId` v2): the profile accepts, as served, the conflict
    // `IdentityDoc` (mode (a): the contact's account and identity key, signed by
    // that key) that carries the post-quantum key of test account C of the
    // shared mothers, beside the contact's own `DeviceList`.

    use pigeon_crypto::{identity_records::RecordSigner, mothers, seed::Seed};

    use super::messaging::{IDENTITY_CHANGED_WARNING, TRUST_UNREADABLE_WARNING, send_through};
    use crate::args::{NetworkIdBytes, SendArgs, TrustArgs};

    /// Runs `future` on a runtime like the commands' own; the one copy that every
    /// test module under `tests` uses.
    fn block_on<T>(future: impl std::future::Future<Output = T>) -> T {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(future)
    }

    fn account_id_of_seed(seed: &[u8]) -> pigeon_sdk::AccountId {
        pigeon_sdk::DeviceAccount::from_seed_bytes(seed, pigeon_sdk::RegistrationId::generate())
            .unwrap()
            .account_id()
            .unwrap()
    }

    /// The account of the third test seed, one that no test account knows.
    fn a_stranger() -> pigeon_sdk::AccountId {
        account_id_of_seed(mothers::provisioning_c())
    }

    fn account_id_of(account: &crate::notice_support::OneDevice) -> pigeon_sdk::AccountId {
        account_id_of_seed(account.seed.as_bytes())
    }

    fn open(account: &crate::notice_support::OneDevice) -> Profile {
        crate::notice_support::reopen(
            &account.first_profile,
            crate::notice_support::PASSWORD.as_bytes(),
        )
    }

    /// The safety number `viewer` and `contact` both show.
    fn number_between(
        viewer: &crate::notice_support::OneDevice,
        contact: &crate::notice_support::OneDevice,
    ) -> pigeon_crypto::safety_number::SafetyNumber {
        pigeon_crypto::safety_number::SafetyNumber::between(
            &account_keys_of(&viewer.seed),
            &account_keys_of(&contact.seed),
        )
        .unwrap()
    }

    /// `card` written to a file of `directory`.
    fn card_file(directory: &tempfile::TempDir, card: &ContactCard) -> std::path::PathBuf {
        let path = directory.path().join("contact.card");
        pigeon_test_support::files::write(&path, card.encode()).unwrap();
        path
    }

    fn trust_args(
        viewer: &crate::notice_support::OneDevice,
        card: std::path::PathBuf,
    ) -> TrustArgs {
        TrustArgs {
            profile: ProfileArgs {
                profile: viewer.first_profile.clone(),
                password_file: None,
            },
            card,
        }
    }

    /// `viewer`'s profile, once `add-contact` of `contact`'s card stored it.
    fn holding(
        viewer: &crate::notice_support::OneDevice,
        contact: &crate::notice_support::OneDevice,
    ) -> Profile {
        add(viewer, &card_of(contact)).0.unwrap();
        open(viewer)
    }

    /// `viewer`'s profile is served a change of `contact`'s identity and marks it.
    fn marks_a_change_of(viewer: &Profile, contact: &crate::notice_support::OneDevice) {
        let seed = Seed::from_provisioning(contact.seed.as_bytes()).unwrap();
        let foreign_pq = Seed::from_provisioning(mothers::provisioning_c())
            .unwrap()
            .identity_pq()
            .unwrap();
        let contact_id = account_id_of(contact);
        let own = open(contact);
        let records = own.published_records(&contact_id).unwrap().unwrap();
        let (doc_bytes, list) = records.records_to_hand_out().unwrap();
        let keys = account_keys_of(&contact.seed);
        let lower_doc = pigeon_crypto::identity_records::identity_doc::VerifiedIdentityDoc::verify(
            doc_bytes,
            keys.account_id(),
            None,
            None,
        )
        .unwrap();
        let doc = RecordSigner::conflicting_identity_doc_for_tests(
            &seed.identity().unwrap(),
            &keys,
            &foreign_pq,
            1,
            lower_doc.network_ids().to_vec(),
        )
        .unwrap();

        let refused = viewer.accept_contact(&contact_id, &doc, list);

        assert_eq!(
            refused.err(),
            Some(pigeon_sdk::error::SdkError::from(
                pigeon_crypto::error::RecordError::WrongAccount
            )),
            "the changed identity is refused at the account step"
        );
        assert!(viewer.contact_trust(&contact_id).unwrap().changed());
    }

    /// A reader that fails the test when anything reads it.
    struct NeverRead;

    impl std::io::Read for NeverRead {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            panic!("the number line was read")
        }
    }

    #[test]
    fn verify_of_a_card_the_profile_does_not_hold_is_refused_and_reads_no_number() {
        let viewer = crate::notice_support::account_with_one_device();
        let stranger = a_stranger();
        let directory = tempfile::tempdir().unwrap();
        let card = ContactCard::new(&stranger, std::slice::from_ref(&viewer.address)).unwrap();
        let args = trust_args(&viewer, card_file(&directory, &card));
        let profile = open(&viewer);
        let mut output = Vec::new();

        let verified = verify(&args, &profile, NeverRead, &mut output).unwrap_err();
        let reconfirmed = reconfirm(&args, &profile, NeverRead, &mut output).unwrap_err();

        for error in [verified, reconfirmed] {
            assert!(matches!(error, CommandError::NotAContact), "{error}");
            assert!(error.to_string().contains("`add-contact`"), "{error}");
        }
        assert!(output.is_empty(), "nothing on standard output");
        assert_eq!(
            profile.contact_trust(&stranger).unwrap(),
            pigeon_sdk::ContactTrust::default()
        );
    }

    #[test]
    fn verify_with_a_wrong_number_writes_nothing_and_with_the_number_verifies() {
        let viewer = crate::notice_support::account_with_one_device();
        let contact = crate::notice_support::account_with_one_device();
        let profile = holding(&viewer, &contact);
        let directory = tempfile::tempdir().unwrap();
        let args = trust_args(&viewer, card_file(&directory, &card_of(&contact)));
        let number = number_between(&viewer, &contact);
        let mut wrong = number.digits().to_owned();
        let last = wrong.pop().unwrap();
        wrong.push(if last == '0' { '1' } else { '0' });
        let mut output = Vec::new();

        let refused = verify(
            &args,
            &profile,
            format!("{wrong}\n").as_bytes(),
            &mut output,
        );

        assert!(
            matches!(
                refused,
                Err(CommandError::Trust(
                    pigeon_sdk::error::TrustError::NumberMismatch
                ))
            ),
            "{refused:?}"
        );
        assert!(output.is_empty(), "nothing on standard output");
        let contact_id = account_id_of(&contact);
        assert!(!profile.contact_trust(&contact_id).unwrap().verified());

        verify(
            &args,
            &profile,
            format!("{number}\r\n").as_bytes(),
            &mut output,
        )
        .unwrap();

        assert_eq!(
            String::from_utf8(output).unwrap(),
            format!(
                "contact verified: account {}\n",
                pigeon_sdk::lowercase_hex(contact_id.as_bytes())
            )
        );
        assert!(profile.contact_trust(&contact_id).unwrap().verified());
    }

    #[test]
    fn re_adding_a_verified_contact_prints_verified() {
        let viewer = crate::notice_support::account_with_one_device();
        let contact = crate::notice_support::account_with_one_device();
        let profile = holding(&viewer, &contact);
        let directory = tempfile::tempdir().unwrap();
        let args = trust_args(&viewer, card_file(&directory, &card_of(&contact)));
        let number = number_between(&viewer, &contact);
        verify(&args, &profile, number.digits().as_bytes(), &mut Vec::new()).unwrap();
        drop(profile);

        let (outcome, output) = add(&viewer, &card_of(&contact));

        outcome.unwrap();
        assert_eq!(
            output,
            format!("contact added: verified\nsafety number: {number}\n")
        );
    }

    #[test]
    fn reconfirm_of_a_changed_contact_says_the_identity_changed_and_the_number_did_not() {
        let viewer = crate::notice_support::account_with_one_device();
        let contact = crate::notice_support::account_with_one_device();
        let profile = holding(&viewer, &contact);
        marks_a_change_of(&profile, &contact);
        let directory = tempfile::tempdir().unwrap();
        let args = trust_args(&viewer, card_file(&directory, &card_of(&contact)));
        let number = number_between(&viewer, &contact).to_string();
        let mut output = Vec::new();

        let refused = verify(&args, &profile, number.as_bytes(), &mut output);
        reconfirm(&args, &profile, number.as_bytes(), &mut output).unwrap();

        assert!(
            matches!(
                refused,
                Err(CommandError::Trust(
                    pigeon_sdk::error::TrustError::ReconfirmRequired
                ))
            ),
            "{refused:?}"
        );
        let contact_id = account_id_of(&contact);
        let text = String::from_utf8(output).unwrap();
        assert_eq!(
            text,
            format!(
                "contact reconfirmed: account {}\n{}\n",
                pigeon_sdk::lowercase_hex(contact_id.as_bytes()),
                super::contacts::RECONFIRMED_NOTE
            )
        );
        assert!(
            !text.contains(number.as_str()),
            "the number is never printed"
        );
        let trust = profile.contact_trust(&contact_id).unwrap();
        assert!(trust.verified() && !trust.changed(), "{trust:?}");
    }

    fn send_args(
        sender: &crate::notice_support::OneDevice,
        directory: &tempfile::TempDir,
        card: &ContactCard,
    ) -> SendArgs {
        SendArgs {
            dial: DialArgs::default(),
            profile: ProfileArgs {
                profile: sender.first_profile.clone(),
                password_file: None,
            },
            node: vec![sender.address.clone()],
            network: NetworkIdBytes(b"public".to_vec()),
            to: card_file(directory, card),
            card_out: None,
        }
    }

    /// Runs `send` of `profile` to `card` with a message: its result and what
    /// it wrote to standard error.
    fn sent(
        sender: &crate::notice_support::OneDevice,
        profile: Profile,
        card: &ContactCard,
    ) -> (Result<(), CommandError>, String) {
        let directory = tempfile::tempdir().unwrap();
        let args = send_args(sender, &directory, card);
        let input = crate::input::read_input(&b"a message"[..], false).unwrap();
        let mut notes = Vec::new();
        let outcome = block_on(send_through(
            crate::notice_support::connector(),
            &args,
            &input,
            profile,
            &mut notes,
        ));
        (outcome, String::from_utf8(notes).unwrap())
    }

    #[test]
    fn send_to_a_changed_unverified_contact_warns_on_stderr_only() {
        let sender = crate::notice_support::account_with_one_device();
        let recipient = crate::notice_support::account_with_one_device();
        let profile = holding(&sender, &recipient);
        marks_a_change_of(&profile, &recipient);

        let (outcome, notes) = sent(&sender, profile, &card_of(&recipient));

        assert!(
            outcome.is_ok(),
            "an unverified contact is sent to: {outcome:?}"
        );
        assert_eq!(notes, format!("{IDENTITY_CHANGED_WARNING}\n"));
    }

    #[test]
    fn a_failed_send_to_a_changed_unverified_contact_warns_on_stderr() {
        let sender = crate::notice_support::account_with_one_device();
        let recipient = crate::notice_support::account_with_one_device();
        let profile = holding(&sender, &recipient);
        marks_a_change_of(&profile, &recipient);
        // A node that never saw the recipient takes the directory request.
        let (_node, empty_address) = crate::notice_support::identity_node_with(&[]);
        let card = ContactCard::new(
            &account_id_of(&recipient),
            &[recipient.address.clone(), empty_address],
        )
        .unwrap();

        let (outcome, notes) = sent(&sender, profile, &card);

        assert!(outcome.is_err(), "{outcome:?}");
        assert_eq!(notes, format!("{IDENTITY_CHANGED_WARNING}\n"));
        assert!(!notes.contains(TRUST_UNREADABLE_WARNING));
    }

    /// `viewer`'s profile with `contact` as an account it only looked up, never accepted.
    fn having_looked_up(
        viewer: &crate::notice_support::OneDevice,
        contact: &crate::notice_support::OneDevice,
    ) -> Profile {
        let (profile, contact_id) = (open(viewer), account_id_of(contact));
        let records = open(contact)
            .published_records(&contact_id)
            .unwrap()
            .unwrap();
        let (doc, list) = records.records_to_hand_out().unwrap();
        profile.accept_contact(&contact_id, doc, list).unwrap();
        assert!(!profile.is_correspondent(&contact_id).unwrap());
        profile
    }

    /// The refusal of an account that was marked changed before the user accepted it: one line,
    /// which `main` prints before it exits with code 1, and which names the way out.
    fn assert_names_the_way_out(refused: &Result<(), CommandError>) {
        let Err(error) = refused else {
            panic!("the account is marked changed")
        };
        assert!(
            matches!(
                error,
                CommandError::Sdk(pigeon_sdk::error::SdkError::ChangedIdentityNotAccepted)
            ),
            "{error}"
        );
        let lines = crate::failure::lines(error);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].contains("compare its safety number") && lines[0].contains("reconfirm it"),
            "{lines:?}"
        );
    }

    #[test]
    fn send_and_add_contact_of_an_account_changed_before_it_was_accepted_go_on_after_reconfirm() {
        let sender = crate::notice_support::account_with_one_device();
        let recipient = crate::notice_support::account_with_one_device();
        let (card, recipient_id) = (card_of(&recipient), account_id_of(&recipient));
        let profile = having_looked_up(&sender, &recipient);
        marks_a_change_of(&profile, &recipient);

        let (send_refused, notes) = sent(&sender, profile, &card);
        let (add_refused, output) = add(&sender, &card);

        assert_names_the_way_out(&send_refused);
        assert_eq!(notes, "", "no warning after the refusal");
        assert_names_the_way_out(&add_refused);
        assert_eq!(output, "", "no number of an account that was not added");
        let profile = open(&sender);
        assert!(!profile.is_correspondent(&recipient_id).unwrap());
        let directory = tempfile::tempdir().unwrap();
        let args = trust_args(&sender, card_file(&directory, &card));
        let number = number_between(&sender, &recipient);

        reconfirm(&args, &profile, number.digits().as_bytes(), &mut Vec::new()).unwrap();
        let (went, notes) = sent(&sender, profile, &card);
        let (added, output) = add(&sender, &card);

        assert!(went.is_ok(), "{went:?}");
        assert_eq!(notes, "");
        added.unwrap();
        assert_eq!(
            output,
            format!("contact added: verified\nsafety number: {number}\n")
        );
        assert!(open(&sender).is_correspondent(&recipient_id).unwrap());
    }

    #[test]
    fn a_failed_send_to_a_card_of_no_held_contact_prints_no_warning() {
        let sender = crate::notice_support::account_with_one_device();
        // An account the node of the card does not hold: the send fails.
        let stranger = a_stranger();
        let card = ContactCard::new(&stranger, std::slice::from_ref(&sender.address)).unwrap();

        let (outcome, notes) = sent(&sender, open(&sender), &card);

        assert!(outcome.is_err(), "{outcome:?}");
        assert_eq!(notes, "");
    }

    /// The `send` command itself, not only its helper with the notes: a card of
    /// an account the node holds nothing of is a failed send.
    #[test]
    fn the_send_command_to_a_card_of_no_held_contact_fails() {
        let sender = crate::notice_support::account_with_one_device();
        let stranger = a_stranger();
        let card = ContactCard::new(&stranger, std::slice::from_ref(&sender.address)).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let args = send_args(&sender, &directory, &card);
        let input = crate::input::read_input(&b"a message"[..], false).unwrap();

        let outcome = block_on(send_through(
            crate::notice_support::connector(),
            &args,
            &input,
            open(&sender),
            &mut std::io::stderr(),
        ));

        assert!(outcome.is_err(), "{outcome:?}");
    }

    mod accept_invitation;
    mod add_contact_network;
    mod add_contact_username;
    mod device_commands;
    mod error_causes;
    mod linking;
    mod publish_list_standing;
    mod real_node;
    mod seed_check;
}
