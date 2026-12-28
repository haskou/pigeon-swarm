// SPDX-License-Identifier: AGPL-3.0-only
//! The page of the own username: the full username as the library writes it,
//! the form and its choices, each dialog and its buttons, and the note of the
//! home, each through a real submit.

use super::history::{loaded, settings_page, space};
use super::variants::{NODE_FAULTS, STANDINGS};
use super::{Run, changed, held, open_with, say, sheet};
use crate::model::shell::username::{Change, Ended, NameForm, Stopped};
use crate::model::shell::{KeepPage, NameEdit, NameRead, Op, Page, Shell, UsernamePage, WayOn};
use crate::port::chat::{ChatEvent, Findable, Me};
use crate::port::doubles::chat::{ChatCall, ChatScript, me, own_name};
use crate::port::username::{
    HeldNow, NodeFault, OwnName, Standing, TypedName, UsernameFault, UsernameWrite, Written,
};
use crate::screens::first_run::forms::FINDABLE;
use crate::screens::shell::handlers::{FieldForm, ShellControl};
use crate::test_probes::{assert_name_shows_text, assert_slot_shows_text};
use crate::text::shell::home;

/// The full username of "sam" in the double.
const FULL: &str = "sam#7K2M-91QF-H3TD-X8RB";

/// The settings with the page of the username over the Account page.
fn at(read: NameRead, edit: NameEdit) -> Shell {
    let settings = KeepPage {
        page: Page::Account,
        ..loaded(space(40, None))
    };
    changed(settings_page(settings), |shell| {
        shell.username = UsernamePage {
            open: true,
            read,
            edit,
            asked: None,
            offered: None,
        };
    })
}

/// The form with nothing sent, or refused for `problem`.
const fn typing(problem: Option<UsernameFault>) -> NameEdit {
    NameEdit::Typing {
        form: None,
        problem,
    }
}

/// The page that shows the username `held`.
pub(super) fn showing(held: Option<OwnName>) -> Shell {
    at(NameRead::Loaded(held), typing(None))
}

/// The page of "sam", published as `findable` says.
fn sam(findable: Findable) -> Shell {
    showing(Some(own_name("sam", findable)))
}

/// What the form sent.
fn form(text: &str, findable: Findable) -> NameForm {
    NameForm {
        typed: TypedName::new(text.to_owned()),
        findable,
    }
}

/// The page of "sam", whose name is held as `held` says, with `edit` over it.
fn over(held: Findable, edit: NameEdit) -> Shell {
    at(NameRead::Loaded(Some(own_name("sam", held))), edit)
}

/// The dialog of a change of "sam" that the node refused with `why`.
fn refused(why: Stopped) -> NameEdit {
    NameEdit::Refused {
        form: form("sam", Findable::ByName),
        named: "sam".to_owned(),
        why,
    }
}

/// A rename from "sam" that stopped halfway.
fn halfway(take_back: bool) -> NameEdit {
    NameEdit::Refused {
        form: form("ana", Findable::ByName),
        named: "ana".to_owned(),
        why: Stopped::Halfway {
            old: form("sam", Findable::ByName),
            take_back,
        },
    }
}

/// The question before `change` of "sam".
fn asking(change: Change) -> NameEdit {
    let (text, findable) = match change {
        Change::Withdraw => ("sam", Findable::NotPublished),
        Change::Publish | Change::Rename => ("ana", Findable::ByName),
    };
    NameEdit::Asking {
        form: form(text, findable),
        change,
        held: "sam".to_owned(),
    }
}

/// Each kind of dialog of the page, open over it, with its name.
pub(super) fn dialogs() -> Vec<(&'static str, Shell)> {
    let by_name = |edit| over(Findable::ByName, edit);
    vec![
        ("stop publishing", by_name(asking(Change::Withdraw))),
        ("change the username", by_name(asking(Change::Rename))),
        (
            "username published",
            by_name(NameEdit::Ended(Ended::Published(Findable::ByName))),
        ),
        ("username changed", by_name(NameEdit::Ended(Ended::Renamed))),
        (
            "username withdrawn",
            over(Findable::NotPublished, NameEdit::Ended(Ended::Withdrawn)),
        ),
        (
            "no room for the name",
            over(
                Findable::FullUsernameOnly,
                refused(Stopped::Node(NodeFault::KeyFull)),
            ),
        ),
        (
            "username not accepted",
            by_name(refused(Stopped::Node(NodeFault::NotAccepted))),
        ),
        (
            "username not taken back",
            by_name(refused(Stopped::NotTakenBack)),
        ),
        (
            "rename halfway",
            over(Findable::NotPublished, halfway(true)),
        ),
    ]
}

/// Each dialog of the page that opens on the answer of the node, with no press
/// of the person at that moment, with its name.
pub(super) fn answers() -> Vec<(String, Shell)> {
    let ends = [
        Ended::Published(Findable::ByName),
        Ended::Published(Findable::FullUsernameOnly),
        Ended::Renamed,
        Ended::Withdrawn,
    ]
    .map(NameEdit::Ended);
    let stops = NODE_FAULTS
        .iter()
        .map(|fault| refused(Stopped::Node(*fault)));
    ends.into_iter()
        .chain(stops)
        .chain([true, false].map(halfway))
        .map(|edit| (format!("{edit:?}"), over(Findable::ByName, edit)))
        .collect()
}

/// Every fault that stands on the page itself.
const FAULTS: [UsernameFault; 17] = [
    UsernameFault::TooShort,
    UsernameFault::TooLong,
    UsernameFault::Email,
    UsernameFault::Character,
    UsernameFault::FirstLetter,
    UsernameFault::EndsWithSeparator,
    UsernameFault::TwoSeparators,
    UsernameFault::Phone,
    UsernameFault::Reserved,
    UsernameFault::TooSoon { hours: 1 },
    UsernameFault::Unreachable,
    UsernameFault::NoUsername,
    UsernameFault::DeviceRemoved,
    UsernameFault::Store,
    UsernameFault::Busy,
    UsernameFault::Closed,
    UsernameFault::Unclassified,
];

/// The states of this page, by name.
pub(super) fn states() -> Vec<(String, Shell)> {
    let by_name = own_name("sam", Findable::ByName);
    let mut states = vec![
        (
            "username loading".to_owned(),
            at(NameRead::Loading, typing(None)),
        ),
        ("username none".to_owned(), showing(None)),
        ("username sending".to_owned(), sending()),
    ];
    for findable in [
        Findable::NotPublished,
        Findable::FullUsernameOnly,
        Findable::ByName,
    ] {
        states.push((format!("username {findable:?}"), sam(findable)));
    }
    for &standing in STANDINGS {
        states.push((
            format!("username {standing:?}"),
            showing(Some(OwnName {
                standing,
                ..by_name.clone()
            })),
        ));
    }
    for fault in FAULTS {
        states.push((
            format!("username not read {fault:?}"),
            at(NameRead::Failed(fault), typing(None)),
        ));
        states.push((
            format!("username form {fault:?}"),
            over(Findable::ByName, typing(Some(fault))),
        ));
    }
    for &fault in NODE_FAULTS {
        states.push((
            format!("username refused {fault:?}"),
            over(Findable::ByName, refused(Stopped::Node(fault))),
        ));
    }
    let named = |(name, shell): (&str, Shell)| (name.to_owned(), shell);
    states.extend(dialogs().into_iter().map(named));
    states
}

/// The page while a change is sent.
pub(super) fn sending() -> Shell {
    over(
        Findable::ByName,
        NameEdit::Sending {
            op: Op::new(9),
            change: Change::Rename,
            form: form("ana", Findable::ByName),
            before: Some(own_name("sam", Findable::ByName)),
        },
    )
}

/// Submits the form of the page with `name` and, when there is one, `choice`.
fn submit(run: &mut Run, name: &str, choice: Option<&'static str>) {
    let form = FieldForm::Username;
    let mut values = vec![(form.field(), name)];
    values.extend(choice.map(|choice| (FINDABLE, choice)));
    assert!(run.page.submit(form.form(), &values));
}

/// The changes that `run` asked the port for.
fn changes(run: &Run) -> Vec<UsernameWrite> {
    run.chat
        .calls()
        .into_iter()
        .filter_map(|call| match call {
            ChatCall::WriteUsername(write) => Some(write),
            _ => None,
        })
        .collect()
}

/// `html` from the dialog on.
#[track_caller]
fn dialog_of(html: &str) -> &str {
    &html[html.find("role=\"dialog\"").expect("a dialog")..]
}

#[test]
fn the_full_username_is_the_text_of_the_library_in_a_box_that_selects_it_whole() {
    for findable in [Findable::ByName, Findable::FullUsernameOnly] {
        let html = Run::at(sam(findable)).html();
        assert!(html.contains("Your full username"), "{html}");
        assert_eq!(
            html.matches(&format!("<bdi>{FULL}</bdi>")).count(),
            1,
            "{html}"
        );
        assert!(html.contains("class=\"code-value whole\""), "{html}");
        assert!(!html.contains(">Copy<"), "{html}");
    }
    let sheet = sheet();
    let rule = sheet
        .split(".code-value.whole {")
        .nth(1)
        .and_then(|rest| rest.split('}').next())
        .expect("the rule of the box");
    assert!(rule.contains("user-select: all;"), "{rule}");
}

#[test]
fn a_screen_reader_hears_the_full_username_character_by_character() {
    let html = Run::at(sam(Findable::ByName)).html();
    assert!(
        html.contains(
            "aria-label=\"s, a, m; number sign; seven, K, two, M; nine, one, Q, F; H, three, T, D; X, eight, R, B\""
        ),
        "{html}"
    );
    let html = Run::at(showing(Some(own_name("s.a_m", Findable::ByName)))).html();
    assert!(html.contains("s, dot, a, underscore, m;"), "{html}");
}

#[test]
fn a_username_that_is_not_published_shows_its_name_alone() {
    let html = Run::at(sam(Findable::NotPublished)).html();
    assert!(html.contains("<bdi>sam</bdi>"), "{html}");
    assert!(html.contains(">Not published<"), "{html}");
    assert!(!html.contains("sam#"), "{html}");
}

#[test]
fn nothing_is_chosen_for_the_person_until_a_username_is_published() {
    for shell in [showing(None), sam(Findable::NotPublished)] {
        let html = Run::at(shell).html();
        assert_eq!(html.matches("type=\"radio\"").count(), 2, "{html}");
        assert!(!html.contains("checked=true"), "{html}");
        assert!(html.contains(">Publish<"), "{html}");
        assert!(!html.contains("value=\"not-published\""), "{html}");
    }
    let html = Run::at(sam(Findable::FullUsernameOnly)).html();
    assert_eq!(html.matches("type=\"radio\"").count(), 3, "{html}");
    assert_eq!(html.matches("checked=true").count(), 1, "{html}");
    assert!(html.contains(">Save and publish<"), "{html}");
}

#[test]
fn the_username_typed_when_the_account_was_made_is_in_the_field_with_no_choice_made() {
    let offered = Some(TypedName::new("sam.rivera".to_owned()));
    let mut run = Run::at(showing(None).with_typed_username(offered.clone()));
    let html = run.html();
    assert!(html.contains("value=\"sam.rivera\""), "{html}");
    assert!(!html.contains("checked=true"), "{html}");
    // Nothing is sent by itself: the person still chooses who finds the name.
    submit(&mut run, "sam.rivera", None);
    assert_eq!(changes(&run), []);

    // It replaced a name that is held and not published; a published one stays.
    let replaced = sam(Findable::NotPublished).with_typed_username(offered.clone());
    let html = Run::at(replaced).html();
    assert!(html.contains("value=\"sam.rivera\""), "{html}");
    let html = Run::at(sam(Findable::ByName).with_typed_username(offered)).html();
    assert!(html.contains("value=\"sam\""), "{html}");
    assert!(!html.contains("sam.rivera"), "{html}");
}

#[test]
fn a_submit_with_no_choice_sends_nothing() {
    let mut run = Run::at(showing(None));
    submit(&mut run, "sam", None);
    submit(&mut run, "sam", Some("everyone"));
    assert_eq!(changes(&run), []);
}

#[test]
fn publish_sends_the_name_as_typed_and_ends_with_what_is_held() {
    let mut run = Run::at(showing(None));
    submit(&mut run, " Sam ", Some("by-name"));
    assert_eq!(
        changes(&run),
        [UsernameWrite::Publish {
            typed: TypedName::new(" Sam ".to_owned()),
            findable: Findable::ByName,
        }]
    );
    let html = run.html();
    assert!(
        dialog_of(&html).contains("People who use your node can now find you by the name"),
        "{html}"
    );
    assert!(run.press(ShellControl::UsernameDismiss));
    assert!(run.html().contains(FULL), "{}", run.html());
}

#[test]
fn stop_publishing_asks_first_and_the_safe_answer_sends_nothing() {
    let mut run = Run::at(sam(Findable::ByName));
    submit(&mut run, "sam", Some("not-published"));
    let html = run.html();
    let dialog = dialog_of(&html);
    assert!(dialog.contains(">Keep it published<"), "{html}");
    assert!(run.press(ShellControl::UsernameDismiss));
    assert_eq!(changes(&run), []);
    submit(&mut run, "sam", Some("not-published"));
    run.chat.rewrite(|script| {
        script.written.held = HeldNow::Read(Some(own_name("sam", Findable::NotPublished)));
    });
    assert!(run.press(ShellControl::UsernameConfirm));
    assert_eq!(changes(&run), [UsernameWrite::Withdraw]);
    let html = run.html();
    assert!(
        dialog_of(&html).contains("Your username is no longer published"),
        "{html}"
    );
}

#[test]
fn a_change_that_is_sent_is_said_and_cannot_be_sent_twice() {
    let html = Run::at(sending()).html();
    assert!(html.contains("Sending the change to your node"), "{html}");
    // The field, the three choices and the button.
    assert_eq!(html.matches("disabled=true").count(), 5, "{html}");
    assert!(html.contains("value=\"ana\""), "{html}");
}

#[test]
fn a_rule_of_the_name_is_said_under_the_field_and_the_typed_name_stays() {
    let mut run = Run::at(showing(None));
    run.chat.rewrite(|script| {
        script.written = Written {
            outcome: Err(UsernameFault::TooShort.into()),
            held: HeldNow::Read(None),
        };
    });
    submit(&mut run, "ab", Some("full-username"));
    let html = run.html();
    assert!(html.contains("Use at least 3 characters."), "{html}");
    assert!(html.contains("value=\"ab\""), "{html}");
    assert_eq!(html.matches("checked=true").count(), 1, "{html}");
}

#[test]
fn a_name_with_no_room_leaves_the_full_username_and_choosing_it_sends_nothing() {
    let mut run = Run::at(showing(None));
    run.chat.rewrite(|script| {
        script.written = Written {
            outcome: Err(UsernameFault::Node(NodeFault::KeyFull).into()),
            held: HeldNow::Read(Some(own_name("sam", Findable::FullUsernameOnly))),
        };
    });
    submit(&mut run, "sam", Some("by-name"));
    let html = run.html();
    let at = html.find("role=\"dialog\"").expect("a dialog");
    let (page, dialog) = html.split_at(at);
    // The page behind says what holds: found by the full username only.
    assert!(page.contains(FULL), "{html}");
    assert!(
        page.contains("Only people with your full username can find you"),
        "{html}"
    );
    assert!(!html.contains("No username published"), "{html}");
    assert!(
        dialog.contains("Your full username may already be published."),
        "{html}"
    );
    assert_eq!(changes(&run).len(), 1);
    assert!(run.press(ShellControl::UsernameWay(WayOn::FullOnly)));
    assert_eq!(changes(&run).len(), 1);
    let html = run.html();
    assert!(
        dialog_of(&html)
            .contains("People who use your node and have your full username can now find you."),
        "{html}"
    );
}

#[test]
fn each_refusal_offers_only_the_ways_on_that_help() {
    let buttons = [
        "Close",
        "Try again",
        "Only with my full username",
        "Choose another name",
    ];
    for &fault in NODE_FAULTS {
        let html = Run::at(over(Findable::ByName, refused(Stopped::Node(fault)))).html();
        let shown = buttons.map(|label| dialog_of(&html).contains(&format!(">{label}</button>")));
        let wanted = match fault {
            NodeFault::KeyFull => [false, false, true, true],
            NodeFault::AccountCap => [true, false, false, false],
            NodeFault::NameKept => [false, false, false, true],
            NodeFault::NewerHeld
            | NodeFault::TimeRefused
            | NodeFault::NotAdmitted
            | NodeFault::NotAccepted
            | NodeFault::NodeLimit
            | NodeFault::NetworkFull => [true, true, false, false],
        };
        assert_eq!(shown, wanted, "{fault:?}: {html}");
    }
}

#[test]
fn a_name_that_was_not_taken_back_may_still_be_found_and_no_other_name_is_offered() {
    let edit = NameEdit::Refused {
        form: form("ana", Findable::ByName),
        named: "sam".to_owned(),
        why: Stopped::NotTakenBack,
    };
    let html = Run::at(over(Findable::ByName, edit)).html();
    let dialog = dialog_of(&html);
    for shown in [
        ">Close</button>",
        ">Try again</button>",
        "Your username may still be found",
        "did not take back <bdi>sam</bdi>",
    ] {
        assert!(dialog.contains(shown), "{shown}: {html}");
    }
    assert!(!dialog.contains("Choose another name"), "{html}");
}

#[test]
fn the_old_name_is_offered_back_only_when_the_library_allows_it() {
    for take_back in [true, false] {
        let html = Run::at(over(Findable::NotPublished, halfway(take_back))).html();
        let dialog = dialog_of(&html);
        assert_eq!(
            dialog.contains("id=\"shell-username-take-back\"")
                && dialog.contains("form=\"shell-username-take-back\""),
            take_back,
            "{html}"
        );
        assert!(dialog.contains(">Choose another name<"), "{html}");
        assert!(dialog.contains("<bdi>sam</bdi> is withdrawn"), "{html}");
    }
}

#[test]
fn a_page_that_could_not_be_read_offers_to_read_again() {
    let mut run = Run::at(at(NameRead::Failed(UsernameFault::Store), typing(None)));
    assert!(run.html().contains("Your username could not be read"));
    assert!(run.press(ShellControl::UsernameRetry));
    assert_eq!(
        run.chat.calls(),
        [
            ChatCall::NextEvent,
            ChatCall::OwnUsername,
            ChatCall::OwnCard
        ]
    );
    assert!(run.html().contains(FULL), "{}", run.html());
}

#[test]
fn a_state_that_is_not_known_has_no_chip() {
    for (fault, chip) in [
        (UsernameFault::Store, false),
        (UsernameFault::Unclassified, false),
        (UsernameFault::Unreachable, true),
        // Nothing was changed, so what is held is still true.
        (UsernameFault::Busy, true),
    ] {
        let html = Run::at(over(Findable::ByName, typing(Some(fault)))).html();
        assert_eq!(
            html.contains("Anyone can find you by this name"),
            chip,
            "{fault:?}: {html}"
        );
    }
}

#[test]
fn a_first_publication_that_expired_leaves_a_page_that_offers_to_publish() {
    let mut run = Run::with(
        showing(Some(OwnName {
            standing: Standing::Waiting,
            ..own_name("sam", Findable::ByName)
        })),
        ChatScript {
            events: [ChatEvent::UsernameChanged].into(),
            // The library keeps the name, in the state not published.
            username: Ok(Some(own_name("sam", Findable::NotPublished))),
            ..held()
        },
        None,
    );
    run.page.redraw();
    let html = run.html();
    assert!(html.contains("Not published"), "{html}");
    assert!(!html.contains("Waiting for your node"), "{html}");
    assert!(html.contains(">Publish<"), "{html}");
    assert!(!html.contains("sam#"), "{html}");
}

#[test]
fn the_page_opens_from_the_account_page_and_from_the_form_of_the_profile() {
    let mut run = Run::at(changed(sam(Findable::ByName), |shell| {
        shell.username = UsernamePage::closed();
    }));
    assert!(run.press(ShellControl::ChangeUsername));
    assert!(run.model().username.open);
    assert!(run.html().contains("Your full username"), "{}", run.html());
    // Cancel goes back to the Account page, which reads the profile.
    assert!(run.press(ShellControl::UsernameCancel));
    assert!(!run.model().username.open);
    assert!(run.press(ShellControl::ProfileEdit));
    assert!(run.press(ShellControl::ChangeUsername));
    assert!(run.model().username.open);
}

/// The html of the home of a person whose username is withdrawn, and confirmed
/// as `standing` says.
fn home_of(standing: Standing) -> String {
    let who = Me {
        username: Some(OwnName {
            standing,
            ..own_name("sam", Findable::NotPublished)
        }),
        ..me("Sam Rivera", "sam")
    };
    Run::at(open_with(who, Vec::new(), 0)).html()
}

/// Whether `html` says that no username is published and offers to publish one.
#[track_caller]
fn says_none_published(html: &str) -> bool {
    let said = html.contains(&say(home::NOT_PUBLISHED_TITLE));
    assert_eq!(html.contains(&say(home::PUBLISH_USERNAME)), said, "{html}");
    said
}

#[test]
fn the_home_says_that_none_is_published_after_a_withdrawal_the_node_confirmed() {
    assert!(says_none_published(&home_of(Standing::Confirmed)));
}

#[test]
fn the_home_does_not_say_that_none_is_published_while_a_withdrawal_waits() {
    assert!(!says_none_published(&home_of(Standing::Waiting)));
}

#[test]
fn the_home_says_that_none_is_published_while_a_renewal_is_due() {
    assert!(says_none_published(&home_of(Standing::Renewing)));
}

#[test]
fn the_home_says_that_none_is_published_after_a_renewal_was_refused() {
    assert!(says_none_published(&home_of(Standing::RenewalRefused)));
}

#[test]
fn a_username_with_markup_is_shown_as_text_on_the_page_and_in_its_dialogs() {
    assert_name_shows_text(|text| Run::at(showing(Some(own_name(text, Findable::ByName)))).html());
    assert_name_shows_text(|text| {
        let edit = NameEdit::Asking {
            form: form("ana", Findable::ByName),
            change: Change::Rename,
            held: text.to_owned(),
        };
        Run::at(over(Findable::ByName, edit)).html()
    });
    assert_slot_shows_text(|text| {
        let edit = NameEdit::Typing {
            form: Some(form(text, Findable::ByName)),
            problem: Some(UsernameFault::Character),
        };
        Run::at(over(Findable::ByName, edit)).html()
    });
}
