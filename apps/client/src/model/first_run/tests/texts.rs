// SPDX-License-Identifier: AGPL-3.0-only
//! The words of the flow: every typed state has its text, and no text is
//! built from a value but the number of the asked group.

use super::{
    CREATE_FAULTS, NAMES_FAULTS, PROTECT_REFUSALS, PUBLISH_FAULTS, SEED_FAULTS, SESSION_FAULTS,
};
use crate::model::first_run::strings::{
    self, NotBuilt, Notice, SetupStep, Tone, check, existing, finishing, names, node, protect,
    ready, seed, step_line, tier_notice, unlock, welcome,
};
use crate::model::first_run::{ProtectNotice, SeedHistory, StartRefusal};
use crate::port::doubles::group;
use crate::port::first_run::{
    CreateFault, Findability, NamesFault, NodeRefusal, OpenAppFault, ProtectRefusal, PublishFault,
    SeedFault, SessionFault, Tier,
};

/// The source of the words.
const SOURCE: &str = include_str!("../strings.rs");

/// A notice says something in its title and in its sentence, and its sentence
/// ends as a sentence.
#[track_caller]
fn assert_says_something(notice: Notice) {
    assert_ne!(notice.title, "");
    assert!(!notice.title.ends_with('.'), "{}", notice.title);
    assert!(notice.text.ends_with('.'), "{}", notice.text);
}

/// Every part that is not built.
const NOT_BUILT: [NotBuilt; 17] = [
    strings::unlock::TRY_ANYWAY,
    strings::unlock::CLOSE_APP,
    strings::unlock::WHY_NOT_OPENED,
    strings::unlock::WHY_NOT_HANDED,
    strings::unlock::OPEN_ON_THIS_SYSTEM,
    strings::LINK_DEVICE,
    strings::RESTORE_FROM_SEED,
    strings::NODE_REACH_CHECK,
    strings::NODE_REACH_CHECK_OPENED,
    strings::NODE_SAVED,
    strings::NODE_SAVED_OPENED,
    strings::NODE_DISCOVERY,
    strings::PROTECTION_LEVEL,
    strings::PASSWORD_STRENGTH,
    strings::MEMORY_MESSAGE,
    strings::FULL_USERNAME,
    strings::USERNAME_REFUSALS,
];

#[test]
fn only_the_texts_of_the_asked_group_and_of_the_memory_are_built_from_a_value() {
    // Two for the group, three for the amounts of memory and their sentence.
    assert_eq!(SOURCE.matches("format!").count(), 5);
    assert_eq!(
        unlock::memory_text(
            crate::port::first_run::MemorySize::bytes(1_500_000_000),
            crate::port::first_run::MemorySize::bytes(250_000_000)
        ),
        "Unlocking needs about 1.5 GB of free memory and about 250 MB is free now. Close some apps and retry."
    );
    assert_eq!(
        check::body(group(7)),
        "Type group 7 of the seed you wrote down. The seed is not shown again."
    );
    assert_eq!(check::label(group(7)), "Group 7");
    assert_eq!(check::label(group(16)), "Group 16");
}

#[test]
fn the_words_name_no_group_but_the_one_they_are_given() {
    for number in 1..=16 {
        let body = check::body(group(number));
        let digits: String = body.chars().filter(char::is_ascii_digit).collect();
        assert_eq!(digits, number.to_string());
    }
}

#[test]
fn every_part_that_is_not_built_names_a_card_and_says_what_it_is() {
    for part in NOT_BUILT {
        let id = part.card.id();
        let number = id.strip_prefix("PS-").unwrap_or_default();
        assert_ne!(number, "", "{id}");
        assert!(number.chars().all(|c| c.is_ascii_digit()), "{id}");
        assert_ne!(part.what, "");
        assert!(!part.what.ends_with('.'), "{}", part.what);
        // The comment a search for the card finds.
        assert!(SOURCE.contains(&format!("todo_card!(\"{id}\")")), "{id}");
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
    .map(step_line);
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
fn every_refusal_of_the_start_has_its_notice() {
    let refusals = [
        StartRefusal::TargetRefused,
        StartRefusal::FolderMissing,
        StartRefusal::Unclassified,
    ];
    let mut titles = Vec::new();
    for refusal in refusals {
        let notice = welcome::refusal(refusal);
        assert_says_something(notice);
        titles.push(notice.title);
    }
    titles.sort_unstable();
    titles.dedup();
    assert_eq!(titles.len(), refusals.len());
}

#[test]
fn a_refused_target_says_that_nothing_was_changed() {
    let notice = welcome::refusal(StartRefusal::TargetRefused);
    assert_eq!(notice.tone, Tone::Danger);
    assert!(notice.text.ends_with("Nothing was changed."));
    assert_eq!(
        protect::notice(ProtectNotice::Refused(ProtectRefusal::TargetRefused)),
        protect::Placed::Note(notice)
    );
    assert_eq!(finishing::create_fault(CreateFault::TargetRefused), notice);
}

#[test]
fn a_refused_node_address_has_its_help() {
    assert!(node::refusal(NodeRefusal::Malformed).contains("/p2p/"));
}

#[test]
fn every_notice_of_the_password_step_has_its_place_and_its_words() {
    let mut notices = vec![ProtectNotice::Mismatch, ProtectNotice::EdgeSpace];
    notices.extend(PROTECT_REFUSALS.map(ProtectNotice::Refused));
    for notice in notices {
        match protect::notice(notice) {
            protect::Placed::Note(note) => assert_says_something(note),
            protect::Placed::PasswordHelp(help) | protect::Placed::RepeatHelp(help) => {
                assert!(help.ends_with('.'));
            }
        }
    }
    assert!(matches!(
        protect::notice(ProtectNotice::Mismatch),
        protect::Placed::RepeatHelp(_)
    ));
    assert!(matches!(
        protect::notice(ProtectNotice::Refused(ProtectRefusal::PasswordRefused)),
        protect::Placed::PasswordHelp(_)
    ));
}

#[test]
fn only_the_key_store_that_cannot_answer_names_the_password_alone() {
    for refusal in PROTECT_REFUSALS {
        let protect::Placed::Note(note) = protect::notice(ProtectNotice::Refused(refusal)) else {
            continue;
        };
        let offers = note.text.contains("use a password alone");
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
        assert!(notice.text.contains("The last seed was discarded"));
    }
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
    for fault in [OpenAppFault::NotOpen, OpenAppFault::Unclassified] {
        let notice = ready::open_fault(fault);
        assert_says_something(notice);
        assert_eq!(notice.title, "Pigeon Swarm could not open your account");
        assert_eq!(
            notice.text,
            "Close Pigeon Swarm and start it again with a new profile folder."
        );
        assert_eq!(notice.tone, Tone::Danger);
    }
}

#[test]
fn no_text_of_a_failed_creation_says_that_the_seed_still_works() {
    for fault in CREATE_FAULTS {
        let notice = finishing::create_fault(fault);
        assert!(!notice.text.contains("still valid"), "{}", notice.text);
        assert!(!notice.text.contains("Try again."), "{}", notice.text);
    }
    assert!(finishing::SEED_USED_UP.text.contains("cannot be used"));
}

#[test]
fn a_node_that_does_not_answer_and_one_that_refuses_are_told_apart() {
    let unreachable = finishing::publish_fault(PublishFault::Unreachable);
    let refused = finishing::publish_fault(PublishFault::Refused);
    assert_ne!(unreachable, refused);
    assert_eq!(unreachable.title, "Cannot reach this node");
    assert_eq!(refused.title, "The node did not take your account");
}

#[test]
fn every_fault_of_the_publication_has_its_own_words_and_says_the_account_exists() {
    let mut titles = Vec::new();
    for fault in PUBLISH_FAULTS {
        let notice = finishing::publish_fault(fault);
        titles.push(notice.title);
        if fault != PublishFault::Unreachable {
            assert!(
                notice
                    .text
                    .starts_with("Your account exists on this device."),
                "{fault:?}"
            );
        }
    }
    titles.sort_unstable();
    titles.dedup();
    assert_eq!(titles.len(), PUBLISH_FAULTS.len());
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
    assert_eq!(generic.title, "Your account was not published");
}

#[test]
fn an_address_the_transport_refused_is_about_the_address_and_not_about_the_node() {
    let notice = finishing::publish_fault(PublishFault::AddressRefused);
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
    assert!(!help.contains("shorter"), "{help}");
    assert!(!help.contains("long"), "{help}");
}

#[test]
fn a_key_store_that_stops_the_open_offers_no_choice_that_does_not_exist() {
    let notice = finishing::session_fault(SessionFault::KeyStoreTemporary);
    assert!(!notice.text.contains("password alone"));
    assert_ne!(notice, finishing::session_fault(SessionFault::Unclassified));
}

#[test]
fn every_fault_of_the_names_has_its_place_and_its_words() {
    for fault in NAMES_FAULTS {
        match names::fault(fault) {
            names::Placed::Note(note) => assert_says_something(note),
            names::Placed::DisplayNameHelp(help) | names::Placed::UsernameHelp(help) => {
                assert!(help.ends_with('.'));
            }
        }
    }
    assert!(matches!(
        names::fault(NamesFault::DisplayNameRefused),
        names::Placed::DisplayNameHelp(_)
    ));
    assert_eq!(
        names::fault(NamesFault::UsernameFormat),
        names::Placed::UsernameHelp(names::USERNAME_HELP)
    );
}

#[test]
fn every_choice_of_who_can_find_you_has_its_title() {
    let choices = [
        Findability::NotPublished,
        Findability::FullUsernameOnly,
        Findability::ByName,
    ];
    let titles = choices.map(names::find_title);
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
    assert_eq!(names::find_text(Findability::ByName), None);
    assert!(names::find_text(Findability::NotPublished).is_some());
    assert!(names::find_text(Findability::FullUsernameOnly).is_some());
}

#[test]
fn every_protection_has_its_name_and_only_a_known_one_its_notice() {
    assert_eq!(ready::tier(Tier::SystemLogin), "System login");
    assert_eq!(ready::tier(Tier::PasswordOnly), "Password only");
    assert_eq!(ready::tier(Tier::Unrecognised), "Not known");
    assert_eq!(
        tier_notice(Tier::SystemLogin),
        Some(strings::SYSTEM_LOGIN_NOTICE)
    );
    assert_eq!(
        tier_notice(Tier::PasswordOnly),
        Some(strings::PASSWORD_ONLY_BANNER)
    );
    assert_eq!(tier_notice(Tier::Unrecognised), None);
    assert_eq!(strings::PASSWORD_ONLY_BANNER.tone, Tone::Warn);
    assert_eq!(strings::SYSTEM_LOGIN_NOTICE.tone, Tone::Info);
}

#[test]
fn the_fixed_words_of_the_screens_are_those_of_the_design() {
    let words = [
        (welcome::TITLE, "Welcome to Pigeon Swarm"),
        (welcome::CREATE, "Create a new account"),
        (welcome::EXISTING, "I already have an account"),
        (existing::TITLE, "Add your account to this device"),
        (node::TITLE, "Choose a node"),
        (node::CONNECT, "Connect"),
        (protect::TITLE, "Protect this device"),
        (protect::LOWER_TITLE, "Use password only?"),
        (protect::LOWER_CONFIRM, "Use password only"),
        (seed::TITLE, "Your recovery seed"),
        (seed::SHOW_MY_SEED, "Show my seed"),
        (seed::STOP_TITLE, "Stop setting up your account?"),
        (seed::STOP_SETUP, "Stop setup"),
        (seed::KEEP_GOING, "Keep going"),
        (check::TITLE, "Check your notes"),
        (check::CHECK, "Check"),
        (check::START_AGAIN, "Start again with a new seed"),
        (check::MISMATCH_TITLE, "That group did not match"),
        (check::SHOW_A_NEW_SEED, "Show a new seed"),
        (finishing::TITLE, "Creating your account"),
        (names::TITLE, "How people see you"),
        (names::DONE, "Done"),
        (ready::TITLE, "Your account is ready"),
        (ready::OPEN, "Open Pigeon Swarm"),
        (strings::BACK, "Back"),
        (strings::CONTINUE, "Continue"),
        (strings::CANCEL_SETUP, "Cancel setup"),
    ];
    for (word, design) in words {
        assert_eq!(word, design);
    }
    assert_eq!(seed::GATE_POINTS.len(), 3);
    assert_eq!(check::MISMATCH.tone, Tone::Danger);
}

#[test]
fn the_fixed_notices_say_something() {
    for notice in [
        strings::PASSWORD_ONLY_BANNER,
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
    assert!(
        seed::GATE_POINTS[1].contains(&format!("{groups} groups of {characters} characters")),
        "{}",
        seed::GATE_POINTS[1]
    );
    assert_eq!(
        check::ANSWER_PLACEHOLDER,
        format!("{characters} characters")
    );
    assert!(
        check::ANSWER_HELP.starts_with(&format!("{characters} letters or digits.")),
        "{}",
        check::ANSWER_HELP
    );
}
