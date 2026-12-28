// SPDX-License-Identifier: AGPL-3.0-only
//! The words of the flow: every typed state has its text, in English as the
//! screens show it, and no text is built from a value but the ten that take
//! one.

use super::{
    CHARACTER_SEVEN, CREATE_FAULTS, NAMES_FAULTS, PROTECT_REFUSALS, PUBLISH_FAULTS, SEED_FAULTS,
    SESSION_FAULTS,
};
use crate::model::first_run::finishing::{WayOn, way_on};
use crate::model::first_run::strings::{
    self, NotBuilt, Notice, SetupStep, Tone, check, finishing, names, node, protect, ready,
    restore, seed, step_line, unlock, welcome,
};
use crate::model::first_run::{ProtectNotice, SeedHistory};
use crate::model::username_words;
use crate::port::chat::Findable;
use crate::port::deletion::LeftBehind;
use crate::port::doubles::{different_node, group, node_address};
use crate::port::first_run::{
    CreateFault, FindFault, GroupPlaces, IdOrigin, Leftover, MemorySize, NamesFault, NodeRefusal,
    OpenAppFault, ProtectRefusal, PublishFault, RemovedBecause, RestoreFault, SeedFault,
    SeedProblem, SessionFault, Tier, Unsendable,
};
use crate::port::password::BrokenRule;
use crate::port::pasted_seed::PastedCopy;
use crate::port::username::{NodeFault, UsernameFault};
use crate::secret::PasswordRefusal;
use crate::test_probes::{english, spanish};
use crate::text::first_run as keys;
use crate::text::look::{ChipTone, Line};
use crate::text::username::rules;
use crate::text::{Key, Named, NoArgs, UserText};

/// The source of the keys of the states.
const SOURCE: &str = include_str!("../strings.rs");

/// The English text of `key`.
fn say(key: Key<NoArgs>) -> String {
    english().plain(key).to_string()
}

/// A notice with its words read in English.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Said {
    tone: Tone,
    title: String,
    text: String,
}

/// `notice` with its words read in English.
fn said(notice: Notice) -> Said {
    Said {
        tone: notice.tone,
        title: say(notice.title),
        text: say(notice.text),
    }
}

/// A notice says something in its title and in its sentence, and its sentence
/// ends as a sentence.
#[track_caller]
fn assert_says_something(notice: Notice) {
    let notice = said(notice);
    assert_ne!(notice.title, "");
    assert!(!notice.title.ends_with('.'), "{}", notice.title);
    assert!(notice.text.ends_with('.'), "{}", notice.text);
}

/// Every part that is not built.
const NOT_BUILT: [NotBuilt; 3] = [
    strings::unlock::OPEN_ON_THIS_SYSTEM,
    strings::LINK_DEVICE,
    strings::NODE_DISCOVERY,
];

#[test]
fn only_the_step_line_the_group_and_the_memory_take_a_value() {
    // No sentence is built in code: the values go to the messages.
    assert_eq!(SOURCE.matches("format!").count(), 0);
    let texts = english();
    assert_eq!(
        texts.words(
            keys::unlock::MEMORY_SHORT,
            &unlock::memory(
                crate::port::first_run::MemorySize::bytes(1_500_000_000),
                crate::port::first_run::MemorySize::bytes(250_000_000)
            )
        ),
        "Checking your password needs about 1.5 GB of free memory and about 250 MB is free now. Close some apps and retry."
    );
    assert_eq!(
        texts.words(keys::check::BODY, &check::numbered(group(7))),
        "Type group 7 of the seed you wrote down. The seed is not shown again."
    );
    assert_eq!(
        texts.words(keys::check::LABEL, &check::numbered(group(7))),
        "Group 7"
    );
    assert_eq!(
        texts.words(keys::check::LABEL, &check::numbered(group(16))),
        "Group 16"
    );
    let restore::Problem::Character(place) =
        restore::problem(&SeedProblem::Character(CHARACTER_SEVEN))
    else {
        panic!("the refused character has a place");
    };
    let place = texts
        .words(keys::restore::CHARACTER_HELP, &place)
        .to_string();
    assert!(
        place.starts_with("Character 7 of what you typed"),
        "{place}"
    );
    for (groups, words) in [
        (vec![7], "Check this group"),
        (vec![2, 16], "Check these groups"),
    ] {
        let restore::Problem::Groups(count) =
            restore::problem(&SeedProblem::Groups(GroupPlaces::new(groups)))
        else {
            panic!("the refused groups are counted");
        };
        let text = texts.words(keys::restore::GROUPS_HELP, &count).to_string();
        assert!(text.contains(words), "{text}");
    }
}

#[test]
fn one_value_picks_the_line_about_a_pasted_seed() {
    assert_eq!(
        restore::clipboard(PastedCopy::Tried),
        keys::restore::CLIPBOARD_HELP
    );
    assert_eq!(
        restore::clipboard(PastedCopy::Left),
        keys::restore::CLIPBOARD_HELP_MANUAL
    );
}

#[test]
fn every_fault_of_the_lookup_has_words_and_the_way_that_can_help_first() {
    for (fault, another) in [
        (FindFault::Unreachable, false),
        (FindFault::AddressRefused, true),
        (FindFault::Refused, false),
        (FindFault::DeviceListMissing, true),
        (FindFault::RecordsRefused, true),
        (FindFault::Unclassified, false),
    ] {
        assert_says_something(restore::fault(fault));
        assert_eq!(restore::another_node_first(fault), another, "{fault:?}");
    }
    assert_eq!(restore::fault(FindFault::RecordsRefused).tone, Tone::Danger);
}

#[test]
fn the_words_name_no_group_but_the_one_they_are_given() {
    for number in 1..=16 {
        let body = english().words(keys::check::BODY, &check::numbered(group(number)));
        let digits: String = body.chars().filter(char::is_ascii_digit).collect();
        assert_eq!(digits, number.to_string());
    }
}

#[test]
fn every_part_that_is_not_built_says_what_it_is_in_words_of_its_own() {
    let mut named = std::collections::BTreeSet::new();
    for part in NOT_BUILT {
        let what = say(part.what);
        assert_ne!(what, "");
        assert!(!what.ends_with('.'), "{what}");
        assert!(named.insert(what.clone()), "{what}");
    }
}

#[test]
fn the_steps_count_from_one_to_five() {
    let lines = [
        SetupStep::Node,
        SetupStep::Protect,
        SetupStep::Seed,
        SetupStep::Check,
        SetupStep::Names,
    ]
    .map(|step| english().words(keys::steps::STEP, &step_line(step)));
    assert_eq!(
        lines,
        [
            "Step 1 of 5",
            "Step 2 of 5",
            "Step 3 of 5",
            "Step 4 of 5",
            "Step 5 of 5"
        ]
    );
}

#[test]
fn a_refused_target_says_that_nothing_was_changed() {
    let notice = welcome::TARGET_REFUSED_NOTICE;
    assert_eq!(notice.tone, Tone::Danger);
    assert!(said(notice).text.ends_with("Nothing was changed."));
    assert_eq!(
        protect::notice(ProtectNotice::Refused(ProtectRefusal::TargetRefused)),
        protect::Placed::Note(notice)
    );
    assert_eq!(finishing::create_fault(CreateFault::TargetRefused), notice);
}

/// The help the field shows for `refusal`, or none when a box says it.
fn node_help(refusal: &NodeRefusal) -> Option<String> {
    match node::feedback(refusal) {
        node::Feedback::Help(key) => Some(say(key)),
        node::Feedback::Notice(_) | node::Feedback::Sentence(_) => None,
    }
}

#[test]
fn a_full_list_of_nodes_is_one_sentence_that_blames_no_folder() {
    let full = node::feedback(&NodeRefusal::ListFull);
    let node::Feedback::Sentence(sentence) = full else {
        panic!("{full:?}");
    };
    assert_eq!(
        say(sentence),
        "Four nodes are already saved on this device. Use one of them."
    );
    assert_eq!(
        finishing::other_address_feedback(&NodeRefusal::ListFull),
        full
    );
}

#[test]
fn a_refused_node_address_has_its_help() {
    let help = node_help(&NodeRefusal::Malformed).expect("a help under the field");
    assert!(help.contains("/p2p/"));
}

#[test]
fn an_address_with_no_node_id_has_its_own_help() {
    let missing = node_help(&NodeRefusal::NoPeerId).expect("a help under the field");
    assert!(missing.contains("no node ID"), "{missing}");
    assert!(missing.contains("/p2p/"), "{missing}");
    assert_ne!(Some(missing), node_help(&NodeRefusal::Malformed));
}

#[test]
fn every_other_refusal_of_a_node_has_a_notice_of_its_own() {
    let mut titles = Vec::new();
    for refusal in [
        NodeRefusal::Name,
        NodeRefusal::Port,
        NodeRefusal::NoAddress,
        NodeRefusal::Refused,
        NodeRefusal::Unreachable,
        NodeRefusal::DifferentNode(different_node("12D3KooWNamed", "12D3KooWAnswered")),
        NodeRefusal::DestinationRefused,
        NodeRefusal::ConnectionRefused,
        NodeRefusal::NotSaved,
    ] {
        let node::Feedback::Notice(notice) = node::feedback(&refusal) else {
            panic!("{refusal:?} has no notice");
        };
        assert_says_something(notice);
        titles.push(said(notice).title);
    }
    let count = titles.len();
    titles.sort_unstable();
    titles.dedup();
    assert_eq!(titles.len(), count);
}

#[test]
fn the_text_under_a_reached_node_depends_on_where_its_id_came_from() {
    let texts: Vec<String> = [IdOrigin::Learned, IdOrigin::Typed, IdOrigin::Saved]
        .map(|origin| say(node::reached_text(origin)))
        .into();
    let mut distinct = texts.clone();
    distinct.sort_unstable();
    distinct.dedup();
    assert_eq!(distinct.len(), texts.len());
}

#[test]
fn every_notice_of_the_password_step_has_its_place_and_its_words() {
    let mut notices = vec![
        ProtectNotice::NotSent(PasswordRefusal::Mismatch),
        ProtectNotice::NotSent(PasswordRefusal::EdgeSpace),
        ProtectNotice::NotSent(PasswordRefusal::Breaks(BrokenRule::TooShort)),
        ProtectNotice::NotSent(PasswordRefusal::Breaks(BrokenRule::Character(
            CHARACTER_SEVEN,
        ))),
        ProtectNotice::NotSent(PasswordRefusal::Breaks(BrokenRule::Refused)),
    ];
    notices.extend(PROTECT_REFUSALS.map(ProtectNotice::Refused));
    for notice in notices {
        match protect::notice(notice) {
            protect::Placed::Note(note) => assert_says_something(note),
            protect::Placed::PasswordHelp(help) | protect::Placed::RepeatHelp(help) => {
                assert!(say(help).ends_with('.'));
            }
            protect::Placed::CharacterHelp(position) => assert!(
                english()
                    .words(keys::protect::CHARACTER_HELP, &protect::character(position))
                    .ends_with('.')
            ),
            protect::Placed::MemoryShort(memory) => assert!(
                english()
                    .words(keys::protect::MEMORY_SHORT, &memory)
                    .ends_with('.')
            ),
        }
    }
    assert!(matches!(
        protect::notice(ProtectNotice::NotSent(PasswordRefusal::Mismatch)),
        protect::Placed::RepeatHelp(_)
    ));
    assert!(matches!(
        protect::notice(ProtectNotice::Refused(ProtectRefusal::PasswordRefused)),
        protect::Placed::PasswordHelp(_)
    ));
}

#[test]
fn the_password_refusals_say_what_the_frames_say() {
    let texts = english();
    let protect::Placed::PasswordHelp(short) =
        protect::notice(ProtectNotice::Refused(ProtectRefusal::PasswordTooShort))
    else {
        panic!("the help of a password that is too short is under the field");
    };
    assert_eq!(
        say(short),
        "This password is too short. Add more characters or more words."
    );
    assert_eq!(
        texts.words(
            keys::protect::CHARACTER_HELP,
            &protect::character(CHARACTER_SEVEN)
        ),
        "Character 7 may not work on your other devices. Choose a different one."
    );
    assert_eq!(
        texts.words(
            keys::protect::MEMORY_SHORT,
            &unlock::memory(
                MemorySize::bytes(1_500_000_000),
                MemorySize::bytes(250_000_000)
            )
        ),
        "Setting your password needs about 1.5 GB of free memory and about 250 MB is free now. Close some apps and retry."
    );
    assert_eq!(
        protect::notice(ProtectNotice::Refused(ProtectRefusal::AllocFailed)),
        protect::Placed::Note(unlock::ALLOC_FAILED)
    );
}

#[test]
fn only_the_key_store_that_cannot_answer_names_the_password_alone() {
    for refusal in PROTECT_REFUSALS {
        let protect::Placed::Note(note) = protect::notice(ProtectNotice::Refused(refusal)) else {
            continue;
        };
        let offers = said(note).text.contains("use a password alone");
        assert_eq!(offers, refusal == ProtectRefusal::KeyStoreTemporary);
    }
}

#[test]
fn the_gate_says_nothing_about_a_first_seed_and_warns_about_a_later_one() {
    assert_eq!(seed::history(SeedHistory::First), None);
    for history in [SeedHistory::Discarded, SeedHistory::Interrupted] {
        let Some(notice) = seed::history(history) else {
            panic!("a later seed has its notice");
        };
        assert_says_something(notice);
        assert_eq!(notice.tone, Tone::Warn);
        assert!(said(notice).text.contains("The last seed was discarded"));
    }
}

#[test]
fn what_an_unlock_found_is_not_called_a_seed_to_throw_away() {
    let Some(notice) = seed::history(SeedHistory::LeftAtUnlock) else {
        panic!("an unfinished setup has its notice");
    };
    assert_says_something(notice);
    assert_eq!(notice.tone, Tone::Warn);
    assert!(said(notice).text.contains("keep its recovery seed"));
}

#[test]
fn every_fault_of_the_seed_step_has_its_notice() {
    for fault in SEED_FAULTS {
        assert_says_something(seed::fault(fault));
    }
    assert_eq!(seed::fault(SeedFault::CouldNotMake).tone, Tone::Danger);
}

#[test]
fn every_fault_of_the_finishing_has_its_notice() {
    for fault in CREATE_FAULTS {
        assert_says_something(finishing::create_fault(fault));
    }
    for fault in PUBLISH_FAULTS {
        assert_says_something(finishing::publish_fault(fault));
    }
    for fault in SESSION_FAULTS {
        assert_says_something(finishing::session_fault(fault));
    }
    assert_says_something(finishing::SEED_USED_UP);
}

#[test]
fn every_fault_of_the_open_has_its_notice_and_names_the_way_out() {
    // The account is on this device, made or restored: nobody is sent to a new
    // folder, which would leave it behind.
    for fault in [OpenAppFault::NotOpen, OpenAppFault::Unclassified] {
        let notice = ready::open_fault(fault);
        assert_says_something(notice);
        let words = said(notice);
        assert_eq!(words.title, "Pigeon Swarm could not open your account");
        assert_eq!(
            words.text,
            "Close Pigeon Swarm and start it again with the same profile folder. Your account is on this device."
        );
        assert_eq!(words.tone, Tone::Danger);
        assert_eq!(
            spanish().plain(notice.text).to_string(),
            "Cierra Pigeon Swarm y ábrelo de nuevo con la misma carpeta de perfil. Tu cuenta está en este dispositivo."
        );
    }
}

#[test]
fn every_cause_of_a_failed_restore_has_its_words() {
    for fault in [
        RestoreFault::DevicesChanged,
        RestoreFault::ListNotTaken,
        RestoreFault::DeviceNotListed,
        RestoreFault::DeviceRemoved,
        RestoreFault::RemovalNotShown,
        RestoreFault::LastStepRefused,
        RestoreFault::ProfileExists,
        RestoreFault::OpenElsewhere,
        RestoreFault::OtherAccount,
        RestoreFault::Stuck,
        RestoreFault::Memory,
        RestoreFault::KeyStoreTemporary,
        RestoreFault::KeyStoreUnusable,
        RestoreFault::NoProfile,
        RestoreFault::Node(FindFault::Unreachable),
        RestoreFault::Unclassified,
    ] {
        let restore::Cause::Notice(notice) = restore::cause(&fault) else {
            panic!("{fault:?} names a node");
        };
        assert_says_something(notice);
    }
    let node = node_address("/dns4/other.test/tcp/4001/p2p/id");
    let other = RestoreFault::OtherNode { node, hours: 5 };
    assert!(matches!(
        restore::cause(&other),
        restore::Cause::OtherNode { .. }
    ));
}

#[test]
fn every_reason_for_a_removed_restore_has_its_notice() {
    for because in [
        RemovedBecause::NothingWasSent,
        RemovedBecause::KeyRevoked,
        RemovedBecause::Deleted,
        RemovedBecause::GivenUp,
    ] {
        assert_says_something(restore::removed(because));
    }
    // "Deleted" is said only where the library said that all is gone.
    let title = |because| said(restore::removed(because)).title;
    assert!(title(RemovedBecause::Deleted).contains("deleted"));
    assert!(!title(RemovedBecause::GivenUp).contains("deleted"));
}

#[test]
fn no_text_of_a_failed_creation_says_that_the_seed_still_works() {
    for fault in CREATE_FAULTS {
        let notice = said(finishing::create_fault(fault));
        assert!(!notice.text.contains("still valid"), "{}", notice.text);
        assert!(!notice.text.contains("Try again."), "{}", notice.text);
    }
    assert!(
        said(finishing::SEED_USED_UP)
            .text
            .contains("cannot be used")
    );
}

#[test]
fn a_node_that_did_not_answer_says_that_nothing_was_sent_and_offers_both_ways() {
    let unreachable = said(finishing::publish_fault(PublishFault::Unreachable));
    assert_eq!(unreachable.title, "Cannot reach this node");
    for words in [
        "did not prove that it is the node of this address",
        "Your account was not sent",
        "Try again, or enter another node.",
    ] {
        assert!(unreachable.text.contains(words), "{}", unreachable.text);
    }
}

#[test]
fn before_signing_a_refusal_a_full_node_and_a_missing_read_back_are_told_as_no_known_cause() {
    // The first records are signed before any request leaves, so these three
    // cannot be the fault of a state that still offers an address. Whatever
    // reaches it says nothing about a cause.
    let unknown = finishing::publish_fault(PublishFault::Unclassified);
    assert_eq!(finishing::publish_fault(PublishFault::Refused), unknown);
    assert_eq!(finishing::publish_fault(PublishFault::NodeFull), unknown);
    assert_eq!(
        finishing::publish_fault(PublishFault::NotServedBack),
        unknown
    );
}

#[test]
fn every_fault_of_the_address_state_has_words_and_says_what_happened_to_the_account() {
    let mut titles = Vec::new();
    for fault in PUBLISH_FAULTS {
        let notice = said(finishing::publish_fault(fault));
        titles.push(notice.title);
        let first = match fault {
            PublishFault::Unreachable => "The node did not answer",
            PublishFault::RegistrationClosed => "The owner of the node",
            PublishFault::AddressRefused
            | PublishFault::Refused
            | PublishFault::NodeFull
            | PublishFault::NotServedBack
            | PublishFault::Unclassified => "Your account was not sent.",
        };
        assert!(notice.text.starts_with(first), "{fault:?}");
    }
    titles.sort_unstable();
    titles.dedup();
    // The unreachable node, the node closed to new accounts, the refused
    // address and the unknown cause.
    assert_eq!(titles.len(), 4);
}

#[test]
fn every_fault_of_a_signed_account_has_a_line_and_the_lines_are_told_apart() {
    let mut lines = Vec::new();
    for fault in PUBLISH_FAULTS {
        let notice = finishing::not_confirmed_fault(fault);
        assert_says_something(notice);
        let words = said(notice);
        if fault == PublishFault::RegistrationClosed {
            // A setting of the node, not a failure of the person or the app.
            assert_eq!(words.title, "This node does not accept new accounts");
            assert_eq!(words.tone, Tone::Warn);
        } else if fault == PublishFault::NodeFull {
            // Not closed for ever: the owner can make room.
            assert_eq!(words.title, "This node has no room for new accounts");
            assert_eq!(words.tone, Tone::Warn);
        } else {
            assert_eq!(words.title, "What happened");
            assert_eq!(words.tone, Tone::Danger);
        }
        lines.push((fault, words.text));
    }
    let line = |wanted: PublishFault| {
        lines
            .iter()
            .find(|(fault, _)| *fault == wanted)
            .map(|(_, text)| text.as_str())
            .unwrap()
    };
    assert!(line(PublishFault::Refused).contains("answered, but it did not accept"));
    assert!(line(PublishFault::Unreachable).contains("could not reach the node"));
    assert!(line(PublishFault::Unreachable).contains("did not prove"));
    assert!(line(PublishFault::NotServedBack).contains("not what this device had sent"));
    assert!(line(PublishFault::AddressRefused).contains("could not use the address"));
    assert!(line(PublishFault::RegistrationClosed).contains("ask the owner"));
    assert!(line(PublishFault::NodeFull).contains("takes no more accounts now"));
    assert!(line(PublishFault::NodeFull).contains("ask its owner to make room"));
    assert!(line(PublishFault::Unclassified).contains("does not know why"));
    let mut distinct: Vec<_> = lines.iter().map(|(_, text)| text.clone()).collect();
    distinct.sort_unstable();
    distinct.dedup();
    assert_eq!(distinct.len(), PUBLISH_FAULTS.len());
}

#[test]
fn the_screen_of_a_signed_account_says_nothing_was_deleted_and_to_keep_the_seed() {
    let keep = said(finishing::KEEP_THE_SEED);
    assert_eq!(keep.title, "Keep your recovery seed");
    assert_eq!(keep.tone, Tone::Info);
    assert_says_something(finishing::KEEP_THE_SEED);
    assert_eq!(
        say(keys::not_publishable::TITLE),
        "The node did not confirm your account"
    );
    let body = say(keys::not_publishable::BODY);
    assert!(body.contains("nothing was deleted"), "{body}");
    assert!(body.contains("the node shown here"), "{body}");
}

#[test]
fn the_reasons_an_account_can_never_be_sent_again_are_told_apart() {
    let title = |why| said(finishing::unsendable(why)).title;
    for why in [
        Unsendable::RecordsDoNotMatch,
        Unsendable::DeviceRemoved,
        Unsendable::Damaged,
    ] {
        assert_says_something(finishing::unsendable(why));
        assert_eq!(said(finishing::unsendable(why)).tone, Tone::Danger);
    }
    assert!(title(Unsendable::RecordsDoNotMatch).contains("can no longer be sent"));
    assert!(title(Unsendable::DeviceRemoved).contains("removed from your account"));
    // "Damaged" is said only of a record that cannot be read.
    assert!(
        said(finishing::unsendable(Unsendable::Damaged))
            .text
            .contains("damaged")
    );
    for why in [Unsendable::RecordsDoNotMatch, Unsendable::DeviceRemoved] {
        let notice = said(finishing::unsendable(why));
        assert!(!notice.text.contains("damaged"), "{why:?}");
    }
}

#[test]
fn what_a_removal_left_is_told_apart_and_nothing_removed_is_said_of_one_only() {
    let all = [
        Leftover::Account,
        Leftover::KeyFile,
        Leftover::KeyStore(LeftBehind::KeyStoreEntry),
        Leftover::KeyStore(LeftBehind::KeyStoreNote),
        Leftover::KeyStore(LeftBehind::DamagedNote),
        Leftover::NotRead,
    ];
    let mut texts = std::collections::BTreeSet::new();
    for left in all {
        let notice = strings::finishing::leftover(left);
        assert_says_something(notice);
        let words = said(notice);
        assert_eq!(
            words.title == "Nothing was removed",
            left == Leftover::Account,
            "{left:?}"
        );
        // A new account in this folder is promised only where one can be made.
        assert_eq!(
            words
                .text
                .contains("You can make a new account in this folder."),
            way_on(left) == WayOn::NewAccount,
            "{left:?}"
        );
        texts.insert(words.text);
    }
    assert_eq!(texts.len(), all.len());
}

#[test]
fn another_address_of_the_node_is_refused_in_the_words_of_the_one_node() {
    let node::Feedback::Notice(wrong) = finishing::other_address_feedback(&NodeRefusal::IdChanged)
    else {
        panic!("a notice for a different node")
    };
    assert_eq!(said(wrong).title, "This is not the node of your account");
    let node::Feedback::Notice(refused) = finishing::other_address_feedback(&NodeRefusal::Refused)
    else {
        panic!("a notice for a node that refused")
    };
    assert!(said(refused).text.ends_with("Ask the owner."));
    // The other refusals are about what was typed, as on every node form.
    for refusal in [
        NodeRefusal::Malformed,
        NodeRefusal::Port,
        NodeRefusal::LookupFailed,
        NodeRefusal::Unreachable,
        NodeRefusal::NotSaved,
    ] {
        assert_eq!(
            finishing::other_address_feedback(&refusal),
            node::feedback(&refusal),
            "{refusal:?}"
        );
    }
}

/// Words that name a cause. A state whose cause the account library cannot
/// name shows none of them.
const CAUSES: [&str; 14] = [
    "node did not",
    "did not take",
    "refused",
    "owner of the node",
    "Check the address",
    "address",
    "reach",
    "connection",
    "memory",
    "key store",
    "password",
    "folder",
    "shorter",
    "reserved",
];

/// Checks that `notice` names no cause.
#[track_caller]
fn assert_names_no_cause(notice: Notice) {
    let notice = said(notice);
    for cause in CAUSES {
        assert!(
            !notice.title.contains(cause),
            "{cause:?} in {}",
            notice.title
        );
        assert!(!notice.text.contains(cause), "{cause:?} in {}", notice.text);
    }
}

#[test]
fn a_publication_that_failed_for_no_known_cause_is_not_shown_as_a_refusal_by_the_node() {
    // Nothing answered in this state: a worker that ended, or a step that
    // did not happen. The screen says what happened and blames nobody.
    let generic = finishing::publish_fault(PublishFault::Unclassified);
    assert_names_no_cause(generic);
    assert_eq!(said(generic).title, "Your account was not published");
}

#[test]
fn an_address_the_transport_refused_is_about_the_address_and_not_about_the_node() {
    let notice = said(finishing::publish_fault(PublishFault::AddressRefused));
    assert!(notice.title.contains("address"), "{}", notice.title);
    for blame in ["node did not", "did not take", "owner of the node"] {
        assert!(!notice.title.contains(blame), "{}", notice.title);
        assert!(!notice.text.contains(blame), "{}", notice.text);
    }
}

#[test]
fn no_generic_state_of_the_finishing_and_the_names_names_a_cause() {
    assert_names_no_cause(finishing::create_fault(CreateFault::Unclassified));
    assert_names_no_cause(finishing::session_fault(SessionFault::Unclassified));
    let names::Placed::Note(note) = names::fault(NamesFault::Unclassified) else {
        panic!("the generic fault of the names is a notice");
    };
    let note = said(note);
    for cause in ["refused", "reach", "did not answer", "reserved"] {
        assert!(!note.title.contains(cause), "{}", note.title);
        assert!(!note.text.contains(cause), "{}", note.text);
    }
}

#[test]
fn a_refused_display_name_does_not_guess_why() {
    // The account library does not say why it refused the name.
    let names::Placed::DisplayNameHelp(help) = names::fault(NamesFault::DisplayNameRefused) else {
        panic!("a refused display name is the help of its field");
    };
    let help = say(help);
    assert!(!help.contains("shorter"), "{help}");
    assert!(!help.contains("long"), "{help}");
}

#[test]
fn a_key_store_that_stops_the_open_offers_no_choice_that_does_not_exist() {
    let notice = finishing::session_fault(SessionFault::KeyStoreTemporary);
    assert!(!said(notice).text.contains("password alone"));
    assert_ne!(notice, finishing::session_fault(SessionFault::Unclassified));
}

#[test]
fn every_fault_of_the_names_has_its_place_and_its_words() {
    for fault in NAMES_FAULTS {
        match names::fault(fault) {
            // Two titles that the page of the own username shares with the rest of
            // the app end with a full stop.
            names::Placed::Note(note) => {
                let note = said(note);
                assert_ne!(note.title, "");
                assert!(note.text.ends_with('.'), "{}", note.text);
            }
            names::Placed::DisplayNameHelp(help) | names::Placed::UsernameHelp(help) => {
                assert!(say(help).ends_with('.'));
            }
            names::Placed::TooSoon(hours) => assert_eq!(hours.count, 7),
            names::Placed::Named(notice) => {
                assert_ne!(line(notice.title), "");
                assert!(line(notice.text).ends_with('.'));
            }
        }
    }
    assert!(matches!(
        names::fault(NamesFault::DisplayNameRefused),
        names::Placed::DisplayNameHelp(_)
    ));
}

/// The English words of `line`, with "sam" where it has the place of a name.
fn line(line: Line) -> String {
    match line {
        Line::Plain(key) => say(key),
        Line::Named(key) => {
            let name = UserText::new("sam".to_owned());
            english().attribute(key, &Named, &[name]).to_string()
        }
    }
}

/// Every cause of a username that was not published.
const USERNAME_FAULTS: [UsernameFault; 28] = [
    UsernameFault::TooShort,
    UsernameFault::TooLong,
    UsernameFault::Email,
    UsernameFault::Character,
    UsernameFault::FirstLetter,
    UsernameFault::EndsWithSeparator,
    UsernameFault::TwoSeparators,
    UsernameFault::Phone,
    UsernameFault::Reserved,
    UsernameFault::Node(NodeFault::KeyFull),
    UsernameFault::Node(NodeFault::NameKept),
    UsernameFault::RenameStopped(NodeFault::KeyFull),
    UsernameFault::RenameStopped(NodeFault::NameKept),
    UsernameFault::TooSoon { hours: 7 },
    UsernameFault::Node(NodeFault::NewerHeld),
    UsernameFault::Node(NodeFault::TimeRefused),
    UsernameFault::Node(NodeFault::NotAdmitted),
    UsernameFault::Node(NodeFault::NotAccepted),
    UsernameFault::Node(NodeFault::AccountCap),
    UsernameFault::Node(NodeFault::NodeLimit),
    UsernameFault::Node(NodeFault::NetworkFull),
    UsernameFault::Unreachable,
    UsernameFault::NoUsername,
    UsernameFault::DeviceRemoved,
    UsernameFault::Store,
    UsernameFault::Busy,
    UsernameFault::Closed,
    UsernameFault::Unclassified,
];

/// Whether another username helps against `why`. A new cause does not compile
/// here until it is in the list above.
const fn name_is_the_cause(why: UsernameFault) -> bool {
    match why {
        UsernameFault::TooShort
        | UsernameFault::TooLong
        | UsernameFault::Email
        | UsernameFault::Character
        | UsernameFault::FirstLetter
        | UsernameFault::EndsWithSeparator
        | UsernameFault::TwoSeparators
        | UsernameFault::Phone
        | UsernameFault::Reserved => true,
        UsernameFault::Node(refused) | UsernameFault::RenameStopped(refused) => match refused {
            NodeFault::KeyFull | NodeFault::NameKept => true,
            NodeFault::NewerHeld
            | NodeFault::TimeRefused
            | NodeFault::NotAdmitted
            | NodeFault::NotAccepted
            | NodeFault::AccountCap
            | NodeFault::NodeLimit
            | NodeFault::NetworkFull => false,
        },
        UsernameFault::TooSoon { .. }
        | UsernameFault::Unreachable
        | UsernameFault::NoUsername
        | UsernameFault::DeviceRemoved
        | UsernameFault::Store
        | UsernameFault::Busy
        | UsernameFault::Closed
        | UsernameFault::Unclassified => false,
    }
}

/// Where the first run says `why`, and its words in English.
fn told(why: UsernameFault) -> (&'static str, String) {
    match names::fault(NamesFault::Username(why)) {
        names::Placed::UsernameHelp(help) => ("help", say(help)),
        names::Placed::Note(notice) => (
            "note",
            format!("{} {}", say(notice.title), say(notice.text)),
        ),
        names::Placed::TooSoon(hours) => (
            "too soon",
            english().words(rules::TOO_SOON_TEXT, &hours).to_string(),
        ),
        names::Placed::Named(notice) => (
            "named",
            format!("{} {}", line(notice.title), line(notice.text)),
        ),
        names::Placed::DisplayNameHelp(_) => panic!("{why:?} is no fault of the display name"),
    }
}

#[test]
fn the_first_run_says_why_a_username_was_not_published() {
    for (why, place, words) in [
        (
            UsernameFault::TooShort,
            "help",
            "Use at least 3 characters.",
        ),
        (
            UsernameFault::FirstLetter,
            "help",
            "Start with a letter from a to z.",
        ),
        (
            UsernameFault::Reserved,
            "help",
            "That name is kept for Pigeon Swarm. Choose another one.",
        ),
        (
            UsernameFault::TooSoon { hours: 7 },
            "too soon",
            "Your last username was published less than 24 hours ago. You can change it in about 7 hours. This change was not made.",
        ),
        (
            UsernameFault::Node(NodeFault::NotAdmitted),
            "named",
            "Your node did not take this change Your node takes no new accounts now, or it does not serve this network. The name you chose is not the reason. Ask the owner of the node. Your full username may already be published.",
        ),
        (
            UsernameFault::Node(NodeFault::NodeLimit),
            "named",
            "Your node cannot take more accounts It has reached its limit of accounts. Ask the owner of the node to raise it.",
        ),
        (
            UsernameFault::Node(NodeFault::NameKept),
            "named",
            "Your node does not allow this name Nobody can publish sam on this node now. Choose another name.",
        ),
        (
            UsernameFault::Unreachable,
            "note",
            "Could not reach the node. Check your connection and try again.",
        ),
        (
            UsernameFault::Busy,
            "note",
            "Your username was not changed Pigeon Swarm was busy and did not send the change. Wait a moment, then try again.",
        ),
        (
            UsernameFault::Store,
            "note",
            "This device could not keep the change Try again.",
        ),
        (
            UsernameFault::Unclassified,
            "note",
            "Something went wrong Try again.",
        ),
    ] {
        let (at, said) = told(why);
        // The isolates around the name are no part of the words.
        let said: String = said
            .chars()
            .filter(|c| !matches!(c, '\u{2068}' | '\u{2069}'))
            .collect();
        assert_eq!((at, said.as_str()), (place, words), "{why:?}");
    }
}

#[test]
fn the_first_run_advises_another_username_only_when_the_name_is_the_cause() {
    let advice = ["another name", "another username", "another one"];
    for why in USERNAME_FAULTS {
        let (at, said) = told(why);
        if name_is_the_cause(why) {
            // A rule of the form is its own advice.
            let advised = advice.iter().any(|words| said.contains(words));
            assert!(at == "help" || advised, "{why:?}: {said}");
        } else {
            assert_ne!(at, "help", "{why:?} is no fault of the name");
            for words in advice {
                assert!(!said.contains(words), "{why:?}: {said}");
            }
        }
        // The first run has no page to open again.
        assert!(!said.contains("page"), "{why:?}: {said}");
    }
}

#[test]
fn a_new_name_that_stopped_halfway_is_told_as_the_refusal_of_the_new_name() {
    for refused in [NodeFault::KeyFull, NodeFault::AccountCap] {
        assert_eq!(
            told(UsernameFault::RenameStopped(refused)),
            told(UsernameFault::Node(refused))
        );
    }
}

#[test]
fn every_choice_of_who_can_find_you_has_its_title() {
    let choices = [
        Findable::NotPublished,
        Findable::FullUsernameOnly,
        Findable::ByName,
    ];
    let titles = choices.map(|findable| say(username_words::find_title(findable)));
    assert_eq!(
        titles,
        [
            "Do not publish a username here",
            "Only with my full username",
            "People can find me by name"
        ]
    );
    // The third sentence of the design repeats the typed username, which
    // this client does not hear while it is typed.
    assert_eq!(username_words::find_text(Findable::ByName), None);
    assert!(username_words::find_text(Findable::NotPublished).is_some());
    assert!(username_words::find_text(Findable::FullUsernameOnly).is_some());
}

#[test]
fn every_protection_has_its_name_and_only_a_known_one_its_notice() {
    assert_eq!(say(ready::tier(Tier::SystemLogin)), "System login");
    assert_eq!(say(ready::tier(Tier::PasswordOnly)), "Password only");
    assert_eq!(say(ready::tier(Tier::Unrecognised)), "Not known");
    assert_eq!(
        say(ready::tier(Tier::Hardware)),
        "Hardware key and password"
    );
    assert_eq!(strings::PASSWORD_ONLY_BANNER.tone, Tone::Warn);
    assert_eq!(strings::UNKNOWN_PROTECTION_BANNER.tone, Tone::Warn);
    assert_eq!(strings::SYSTEM_LOGIN_NOTICE.tone, Tone::Info);
}

#[test]
fn every_level_has_its_own_banner_or_none() {
    let password_only = Some(strings::PASSWORD_ONLY_BANNER);
    let unknown = Some(strings::UNKNOWN_PROTECTION_BANNER);
    let table = [
        (Some(Tier::Hardware), None),
        (Some(Tier::SystemLogin), None),
        (Some(Tier::PasswordOnly), password_only),
        (Some(Tier::Unrecognised), unknown),
        (None, unknown),
    ];
    for (tier, banner) in table {
        assert_eq!(strings::protection_banner(tier), banner, "{tier:?}");
    }
}

#[test]
fn a_level_that_is_not_known_is_drawn_as_loud_as_the_password_alone() {
    let table = [
        (Some(Tier::Hardware), ChipTone::Good),
        (Some(Tier::SystemLogin), ChipTone::Quiet),
        (Some(Tier::PasswordOnly), ChipTone::Warn),
        (Some(Tier::Unrecognised), ChipTone::Warn),
        (None, ChipTone::Warn),
    ];
    for (tier, tone) in table {
        assert_eq!(strings::level_tone(tier), tone, "{tier:?}");
    }
}

#[test]
fn the_words_of_the_password_alone_are_the_same_in_every_place_that_uses_them() {
    let banner = strings::PASSWORD_ONLY_BANNER;
    let unknown = strings::UNKNOWN_PROTECTION_BANNER;
    let texts = [
        (
            banner.title,
            "No hardware or system key store protects this account",
            "Ningún almacén de claves de hardware ni del sistema protege esta cuenta",
        ),
        (
            banner.text,
            "Your data depends on your password alone. Use a long password.",
            "Tus datos dependen solo de tu contraseña. Usa una contraseña larga.",
        ),
        (
            unknown.title,
            "Protection level not known",
            "Nivel de protección desconocido",
        ),
        (
            unknown.text,
            "Pigeon Swarm could not tell how the key of this device is protected. It may depend on your password alone. Use a long password.",
            "Pigeon Swarm no pudo determinar cómo está protegida la clave de este dispositivo. Puede que dependa solo de tu contraseña. Usa una contraseña larga.",
        ),
        (
            keys::protect::LOWER_BODY,
            "If the key store still does not answer, your password alone will protect this account. Use a long password.",
            "Si el almacén de claves sigue sin responder, solo tu contraseña protegerá esta cuenta. Usa una contraseña larga.",
        ),
    ];
    for (key, english, in_spanish) in texts {
        assert_eq!(say(key), english);
        assert_eq!(spanish().plain(key).as_str(), in_spanish);
    }
}

#[test]
fn the_fixed_words_of_the_screens_are_those_of_the_design() {
    use crate::text::common::words;
    let texts = [
        (keys::welcome::TITLE, "Welcome to Pigeon Swarm"),
        (keys::welcome::CREATE, "Create a new account"),
        (keys::welcome::EXISTING, "I already have an account"),
        (keys::existing::TITLE, "Add your account to this device"),
        (keys::node::TITLE, "Choose a node"),
        (keys::node::CONNECT, "Connect"),
        (keys::protect::TITLE, "Protect this device"),
        (keys::protect::LOWER_TITLE, "Use password only?"),
        (keys::protect::LOWER_CONFIRM, "Use password only"),
        (keys::seed::TITLE, "Your recovery seed"),
        (keys::seed::SHOW_MY_SEED, "Show my seed"),
        (keys::seed::STOP_TITLE, "Stop setting up your account?"),
        (keys::seed::STOP_SETUP, "Stop setup"),
        (keys::seed::KEEP_GOING, "Keep going"),
        (keys::check::TITLE, "Check your notes"),
        (keys::check::CHECK, "Check"),
        (keys::check::START_AGAIN, "Start again with a new seed"),
        (keys::check::MISMATCH_TITLE, "That group did not match"),
        (keys::check::SHOW_A_NEW_SEED, "Show a new seed"),
        (keys::finishing::TITLE, "Creating your account"),
        (keys::names::TITLE, "How people see you"),
        (keys::names::DONE, "Done"),
        (keys::ready::TITLE, "Your account is ready"),
        (keys::ready::OPEN, "Open Pigeon Swarm"),
        (words::BACK, "Back"),
        (words::CONTINUE, "Continue"),
        (words::CANCEL_SETUP, "Cancel setup"),
    ];
    for (key, design) in texts {
        assert_eq!(say(key), design);
    }
    assert_eq!(seed::GATE_POINTS.len(), 3);
    assert_eq!(check::MISMATCH.tone, Tone::Danger);
}

#[test]
fn the_fixed_notices_say_something() {
    for notice in [
        strings::PASSWORD_ONLY_BANNER,
        strings::UNKNOWN_PROTECTION_BANNER,
        strings::SYSTEM_LOGIN_NOTICE,
        seed::SCREEN_READER,
        seed::KEEP_OFFLINE,
        seed::NEW_SEED,
        check::ONE_TRY,
        check::MISMATCH,
        finishing::SEED_USED_UP,
    ] {
        assert_says_something(notice);
    }
}

#[test]
fn the_words_about_a_seed_group_hold_the_numbers_of_the_seed() {
    let groups = crate::port::first_run::seed::SEED_GROUPS;
    let characters = crate::secret::GROUP_CHARACTERS;
    let point = say(seed::GATE_POINTS[1]);
    assert!(
        point.contains(&format!("{groups} groups of {characters} characters")),
        "{point}"
    );
    let with_letter = crate::secret::GROUP_WITH_CHECK_LETTER;
    assert_eq!(
        say(keys::check::ANSWER_PLACEHOLDER),
        format!("{characters} or {with_letter} characters")
    );
    for help in [keys::check::ANSWER_HELP, keys::check::ANSWER_MALFORMED].map(say) {
        assert!(
            help.contains(&format!("{characters} letters or digits")),
            "{help}"
        );
        assert!(help.contains("check letter"), "{help}");
    }
}
