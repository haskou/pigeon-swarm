// SPDX-License-Identifier: AGPL-3.0-only
//! The check of the message files against the keys: the shipped files pass it,
//! and a file with one fault of each kind planted fails it with that fault.

use super::planted::{ENGLISH, keys};
use crate::model::first_run::strings::{self, Notice};
use crate::port::first_run::{PublishFault, Unsendable};
use crate::text::arguments::{Arguments, Groups, Kind, Named};
use crate::text::check::{Problem, check};
use crate::text::key::KeyInfo;
use crate::text::{Language, all_keys, first_run, history, shell};

/// The planted file with the one change `from` to `to`, checked against the
/// planted keys.
fn problems_after(from: &str, to: &str) -> Vec<Problem> {
    assert!(ENGLISH.contains(from), "the planted file lacks {from:?}");
    check(&[&ENGLISH.replace(from, to)], &keys())
}

fn id(text: &str) -> String {
    text.to_owned()
}

#[test]
fn the_planted_file_passes_the_check_so_the_faults_below_are_the_only_cause() {
    assert_eq!(check(&[ENGLISH], &keys()), []);
}

#[test]
fn every_shipped_language_has_the_text_of_every_key_and_no_other() {
    let keys: Vec<KeyInfo> = all_keys().copied().collect();
    assert!(keys.len() > 100, "{}", keys.len());
    for language in Language::ALL {
        assert_eq!(check(language.files(), &keys), [], "{language:?}");
    }
}

#[test]
fn the_spanish_history_file_has_the_text_of_every_history_key_and_no_other() {
    let keys: Vec<KeyInfo> = history::GROUPS
        .iter()
        .flat_map(|group| group.iter())
        .copied()
        .collect();
    let spanish = include_str!("../../../messages/es/history.ftl");
    assert!(keys.len() > 50, "{}", keys.len());
    assert_eq!(check(&[spanish], &keys), []);
}

/// Every message with a place for a text that is no word of the client: the
/// username of the user, the name and port of a node or the end of its id, a
/// path or a part that is not built. None is the name of another person.
const WITH_A_NAME: [&str; 25] = [
    "common-not-built-label",
    "first-run-restore-other-node-text",
    "shell-nodes-banner-title",
    "shell-nodes-remove-named",
    "shell-nodes-removed-text",
    "shell-nodes-use-new-confirm",
    "signin-node-saved-id",
    "start-refusal-in-use",
    "start-refusal-leftover",
    "start-refusal-link-or-file",
    "start-refusal-lock-broken",
    "start-refusal-no-access",
    "start-refusal-not-private",
    "start-refusal-second-name",
    "start-refusal-settings",
    "username-key-full-text",
    "username-name-kept-text",
    "username-published-by-name-text",
    "username-rename-stopped-text",
    "username-rename-text",
    "username-rename-title",
    "username-renamed-title",
    "username-take-back",
    "username-withdraw-kept-text",
    "username-withdraw-title",
];

/// The keys of `keys` with a place that the client does not write itself, and
/// that are not in [`WITH_A_NAME`]. The list of group numbers is written by the
/// client.
fn keys_off_the_list(keys: &[KeyInfo]) -> Vec<&'static str> {
    let written_here = Groups::DECLARED;
    keys.iter()
        .filter(|key| {
            key.declared
                .iter()
                .any(|value| value.kind == Kind::Slot && !written_here.contains(value))
        })
        .map(|key| key.id)
        .filter(|id| !WITH_A_NAME.contains(id))
        .collect()
}

/// The messages of the file `file` that use `$name` and are not in
/// [`WITH_A_NAME`]. A message starts at the start of a line.
fn texts_off_the_list(file: &'static str) -> Vec<&'static str> {
    let mut id = "";
    let mut found = Vec::new();
    for line in file.lines() {
        if line.starts_with(|first: char| first.is_ascii_alphabetic()) {
            id = line.split(' ').next().unwrap_or_default();
        }
        if line.contains("$name") && !line.starts_with('#') && !WITH_A_NAME.contains(&id) {
            found.push(id);
        }
    }
    found
}

#[test]
fn no_message_of_any_language_has_a_place_for_the_name_of_another_person() {
    let keys: Vec<KeyInfo> = all_keys().copied().collect();
    assert_eq!(keys_off_the_list(&keys), Vec::<&str>::new());
    for id in WITH_A_NAME {
        assert!(keys.iter().any(|key| key.id == id), "no message {id}");
    }
    for language in Language::ALL {
        let found: Vec<&str> = language
            .files()
            .iter()
            .flat_map(|file| texts_off_the_list(file))
            .collect();
        assert_eq!(found, Vec::<&str>::new(), "{language:?}");
    }
}

#[test]
fn a_message_with_a_place_for_a_name_that_is_not_on_the_list_is_found() {
    // The control of the test above: a planted key and a planted message.
    let planted = [KeyInfo::of::<Named>("planted-delete-named")];
    assert_eq!(keys_off_the_list(&planted), ["planted-delete-named"]);
    let file = "planted-plain = Delete contact\nplanted-delete-named =\n    Delete { $name }?\n";
    assert_eq!(texts_off_the_list(file), ["planted-delete-named"]);
}

/// The ids of the two keys of `notice`.
fn ids_of(notice: Notice) -> [&'static str; 2] {
    [notice.title.id(), notice.text.id()]
}

/// The ids of every text the screens of an account that was not published
/// show, the ones before and the ones after the first records are signed.
fn not_published_ids() -> Vec<&'static str> {
    let mut ids = vec![
        first_run::not_publishable::TITLE.id(),
        first_run::not_publishable::BODY.id(),
        first_run::unlock::CLOSE_APP_LABEL.id(),
        first_run::node::TITLE.id(),
        first_run::node::BODY.id(),
        first_run::node::ADDRESS_LABEL.id(),
        first_run::node::ADDRESS_HELP.id(),
        first_run::node::CONNECT.id(),
        strings::finishing::CLOSE_APP.what.id(),
    ];
    ids.extend(ids_of(strings::finishing::KEEP_THE_SEED));
    ids.extend(ids_of(strings::finishing::KEEP_OPEN));
    ids.extend(ids_of(strings::unlock::CONFIRMED));
    ids.extend(first_run::not_publishable::ALL.iter().map(|key| key.id));
    ids.extend(first_run::not_finished::ALL.iter().map(|key| key.id));
    for fault in [
        PublishFault::AddressRefused,
        PublishFault::Unreachable,
        PublishFault::Refused,
        PublishFault::NotServedBack,
        PublishFault::RegistrationClosed,
        PublishFault::NodeFull,
        PublishFault::Unclassified,
    ] {
        ids.extend(ids_of(strings::finishing::publish_fault(fault)));
        ids.extend(ids_of(strings::finishing::not_confirmed_fault(fault)));
    }
    for why in [
        Unsendable::RecordsDoNotMatch,
        Unsendable::DeviceRemoved,
        Unsendable::Damaged,
    ] {
        ids.extend(ids_of(strings::finishing::unsendable(why)));
    }
    ids.push(crate::text::common::words::CONTINUE.id());
    ids
}

#[test]
fn the_spanish_first_run_file_has_every_text_of_the_not_published_screens_and_no_stray_one() {
    let keys: Vec<KeyInfo> = first_run::GROUPS
        .iter()
        .flat_map(|group| group.iter())
        .copied()
        .collect();
    let spanish = include_str!("../../../messages/es/first-run.ftl");
    let problems = check(&[spanish], &keys);
    // The other screens of the first run are translated apart: the only
    // thing the check may say is that one of their keys has no text yet.
    let missing: Vec<&str> = problems
        .iter()
        .map(|problem| match problem {
            Problem::KeyWithoutText { id } => *id,
            other => panic!("the Spanish first-run file has a fault: {other:?}"),
        })
        .collect();
    let wanted = not_published_ids();
    assert!(wanted.len() > 20, "{}", wanted.len());
    for id in wanted {
        assert!(!missing.contains(&id), "{id} has no Spanish text");
    }
}

/// The ids that `file` has no text for among `keys`; any other problem of the
/// file fails the test.
fn keys_without_text<'a>(file: &str, keys: &'a [KeyInfo]) -> Vec<&'a str> {
    check(&[file], keys)
        .iter()
        .map(|problem| match problem {
            Problem::KeyWithoutText { id } => *id,
            other => panic!("the Spanish file has a fault: {other:?}"),
        })
        .collect()
}

#[test]
fn the_spanish_shell_file_has_the_user_menu_texts_and_no_stray_one() {
    let keys: Vec<KeyInfo> = shell::GROUPS
        .iter()
        .flat_map(|group| group.iter())
        .copied()
        .collect();
    let missing = keys_without_text(include_str!("../../../messages/es/shell.ftl"), &keys);
    for key in [
        shell::side::USER_SETTINGS,
        shell::side::USER_MENU_LABEL,
        shell::side::USER_MENU_LOCK,
        shell::locking::TITLE,
        shell::locking::TEXT,
    ] {
        assert!(
            !missing.contains(&key.id()),
            "{} has no Spanish text",
            key.id()
        );
    }
}

#[test]
fn the_spanish_first_run_file_has_the_texts_of_a_lock_and_of_another_key_store() {
    let keys: Vec<KeyInfo> = first_run::GROUPS
        .iter()
        .flat_map(|group| group.iter())
        .copied()
        .collect();
    let missing = keys_without_text(include_str!("../../../messages/es/first-run.ftl"), &keys);
    for key in [
        first_run::unlock::LOCKED_TITLE,
        first_run::unlock::LOCKED_TEXT,
        first_run::unlock::LOCKED_DRAFT,
        first_run::unlock::LOCKED_SEND,
        first_run::unlock::ANOTHER_STORE_TITLE,
        first_run::unlock::ANOTHER_STORE_TEXT,
        first_run::unlock::ANOTHER_STORE_RETRY_LINE,
        first_run::unlock::ANOTHER_STORE_GONE_ACTION,
        first_run::unlock::ANOTHER_STORE_GONE_TITLE,
        first_run::unlock::ANOTHER_STORE_GONE_TEXT,
        first_run::unlock::ANOTHER_STORE_GONE_CONFIRM,
        first_run::unlock::ANOTHER_STORE_GONE_CANCEL,
        first_run::unlock::ANOTHER_STORE_GONE_LINE,
    ] {
        assert!(
            !missing.contains(&key.id()),
            "{} has no Spanish text",
            key.id()
        );
    }
}

#[test]
fn a_key_with_no_message_is_a_problem() {
    let problems = problems_after("planted-name-last = A message from { $name }\n", "");
    assert_eq!(
        problems,
        [Problem::KeyWithoutText {
            id: "planted-name-last"
        }]
    );
}

#[test]
fn a_message_with_no_key_is_a_problem() {
    let mut without_key = keys();
    without_key.retain(|key| key.id != "planted-pair");
    assert_eq!(
        check(&[ENGLISH], &without_key),
        [Problem::TextWithoutKey {
            id: id("planted-pair")
        }]
    );
}

#[test]
fn a_message_defined_twice_is_a_problem() {
    let twice = check(&[ENGLISH, "planted-pair = { $first } { $second }"], &keys());
    assert_eq!(
        twice,
        [Problem::Duplicate {
            id: id("planted-pair")
        }]
    );
}

#[test]
fn a_file_that_does_not_parse_is_a_problem() {
    let problems = check(&["planted-files = { $count"], &keys());
    assert!(
        problems.contains(&Problem::Parse { count: 1 }),
        "{problems:?}"
    );
}

#[test]
fn a_value_the_key_does_not_declare_is_a_problem() {
    let problems = problems_after(
        "planted-name-first = { $name } joined",
        "planted-name-first = { $name } { $other } joined",
    );
    assert_eq!(
        problems,
        [Problem::UndeclaredArgument {
            id: id("planted-name-first"),
            name: id("other")
        }]
    );
}

#[test]
fn a_declared_value_the_message_does_not_use_is_a_problem() {
    let problems = problems_after("Ask { $name } to confirm", "Ask nobody to confirm");
    assert!(
        problems.contains(&Problem::UnusedArgument {
            id: id("planted-name-middle"),
            name: "name"
        }),
        "{problems:?}"
    );
}

#[test]
fn a_wrong_value_inside_one_plural_form_only_is_a_problem() {
    let problems = problems_after("[one] { $name } sent one", "[one] { $nam } sent one");
    assert!(
        problems.contains(&Problem::UndeclaredArgument {
            id: id("planted-sent"),
            name: id("nam")
        }),
        "{problems:?}"
    );
}

#[test]
fn a_place_for_a_name_that_one_plural_form_lacks_is_a_problem() {
    let problems = problems_after("*[other] { $name } sent", "*[other] Someone sent");
    assert_eq!(
        problems,
        [Problem::SlotCount {
            id: id("planted-sent"),
            name: "name"
        }]
    );
}

#[test]
fn a_place_for_a_name_that_appears_twice_is_a_problem() {
    let problems = problems_after(
        "{ $name } joined the group",
        "{ $name } and { $name } joined",
    );
    assert_eq!(
        problems,
        [Problem::SlotCount {
            id: id("planted-name-first"),
            name: "name"
        }]
    );
}

#[test]
fn a_place_for_a_name_that_selects_a_form_is_a_problem() {
    let problems = problems_after(
        "A message from { $name }\n",
        "{ $name ->\n       *[x] A message from { $name }\n    }\n",
    );
    assert_eq!(
        problems,
        [Problem::SlotAsSelector {
            id: id("planted-name-last"),
            name: "name"
        }]
    );
}

#[test]
fn a_reference_to_another_message_is_a_problem() {
    let problems = problems_after("Ask { $name } to confirm", "Ask { $name } { planted-pair }");
    assert_eq!(
        problems,
        [Problem::MessageReference {
            id: id("planted-name-middle")
        }]
    );
}

#[test]
fn a_direction_control_in_a_text_is_a_problem() {
    for control in ['\u{202E}', '\u{2066}', '\u{2069}', '\u{200F}', '\u{061C}'] {
        let problems = problems_after("A message from", &format!("A message {control} from"));
        assert_eq!(
            problems,
            [Problem::ForbiddenCharacter {
                id: id("planted-name-last"),
                character: control
            }],
            "{control:?}"
        );
    }
}

#[test]
fn a_direction_control_inside_a_quoted_text_is_a_problem() {
    let problems = problems_after("A message from", "A message {\"\u{202E}\"} from");
    assert_eq!(
        problems,
        [Problem::ForbiddenCharacter {
            id: id("planted-name-last"),
            character: '\u{202E}'
        }]
    );
}

#[test]
fn an_escaped_character_in_a_quoted_text_is_a_problem() {
    let problems = problems_after("A message from", "A message {\"\\u202E\"} from");
    assert_eq!(
        problems,
        [Problem::EscapedCharacter {
            id: id("planted-name-last")
        }]
    );
}

#[test]
fn a_marker_of_a_place_in_a_text_is_a_problem() {
    let problems = problems_after("A message from", "A message \u{FDD0} from");
    assert_eq!(
        problems,
        [Problem::ForbiddenCharacter {
            id: id("planted-name-last"),
            character: '\u{FDD0}'
        }]
    );
}

#[test]
fn a_separator_of_lines_in_a_text_is_a_problem() {
    let problems = problems_after("A message from", "A message \u{2028} from");
    assert_eq!(
        problems,
        [Problem::ForbiddenCharacter {
            id: id("planted-name-last"),
            character: '\u{2028}'
        }]
    );
}
