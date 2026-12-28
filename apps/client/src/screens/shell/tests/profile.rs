// SPDX-License-Identifier: AGPL-3.0-only
//! The own profile on the Account page and the profile of a contact in its
//! details: every state, the text of a person drawn as text, a picture that is
//! never drawn, and what each control does through a real submit.

use super::details::details;
use super::history::{loaded, settings_page, space};
use super::variants::PROFILE_FAULTS;
use super::wiring::assert_does_nothing;
use super::{Run, changed, held, open_with, say};
use crate::model::shell::{
    Check, ContactProfile, Details, EditState, KeepPage, Main, Number, Op, Page, ProfilePage,
    ProfileRead, Shell,
};
use crate::port::chat::Trust;
use crate::port::doubles::chat::{ChatCall, ChatScript, contact, key, me, profile};
use crate::port::first_run::DisplayName;
use crate::port::profile::{
    BioText, MAX_BIO_CHARS, MAX_NAME_BYTES, PictureState, ProfileEntry, ProfileFault, ProfileView,
};
use crate::screens::shell::handlers::{FieldForm, ShellControl, row_form};
use crate::screens::shell::profile::BIO;
use crate::test_probes::{assert_name_shows_text, assert_slot_shows_text};
use crate::text::profile::page as key_of;
use crate::text::shell::side;

/// The Account page with `page` as its own profile.
fn at(page: ProfilePage) -> Shell {
    let settings = KeepPage {
        page: Page::Account,
        ..loaded(space(40, None))
    };
    changed(settings_page(settings), |shell| shell.profile = page)
}

/// The page that shows the profile `held`.
fn showing(held: Option<ProfileView>) -> Shell {
    at(ProfilePage {
        read: ProfileRead::Loaded(held),
        edit: EditState::Closed,
    })
}

/// The page with the form open over `held`, with the last save `typed` and
/// refused for `problem`.
fn editing(
    held: Option<ProfileView>,
    typed: Option<ProfileEntry>,
    problem: Option<ProfileFault>,
) -> Shell {
    at(ProfilePage {
        read: ProfileRead::Loaded(held),
        edit: EditState::Editing { typed, problem },
    })
}

/// A profile with `name`, `bio` and the pictures `avatar` and `banner`.
fn with_pictures(name: &str, bio: &str, avatar: PictureState, banner: PictureState) -> ProfileView {
    ProfileView {
        avatar,
        banner,
        ..profile(name, bio)
    }
}

/// What the person typed: `name` and `bio`.
fn entry(name: &str, bio: &str) -> ProfileEntry {
    ProfileEntry {
        name: DisplayName::typed(name.to_owned()),
        bio: BioText::typed(bio.to_owned()),
    }
}

/// The states of this page, by name.
pub(super) fn states() -> Vec<(String, Shell)> {
    let mut states = vec![
        (
            "profile idle".to_owned(),
            at(ProfilePage {
                read: ProfileRead::Idle,
                edit: EditState::Closed,
            }),
        ),
        (
            "profile loading".to_owned(),
            at(ProfilePage {
                read: ProfileRead::Loading(Op::new(1)),
                edit: EditState::Closed,
            }),
        ),
        ("profile none".to_owned(), showing(None)),
        (
            "profile held".to_owned(),
            showing(Some(profile("Sam Rivera", "Coffee, long walks."))),
        ),
        (
            "profile held with pictures".to_owned(),
            showing(Some(with_pictures(
                "Sam Rivera",
                "Coffee",
                PictureState::Present,
                PictureState::Dropped,
            ))),
        ),
        (
            "profile form".to_owned(),
            editing(Some(profile("Sam Rivera", "Coffee")), None, None),
        ),
        (
            "profile form saving".to_owned(),
            at(ProfilePage {
                read: ProfileRead::Loaded(Some(profile("Sam Rivera", "Coffee"))),
                edit: EditState::Publishing {
                    op: Op::new(2),
                    entry: entry("Sam", "Tea"),
                },
            }),
        ),
    ];
    for &fault in PROFILE_FAULTS {
        states.push((
            format!("profile read {fault:?}"),
            at(ProfilePage {
                read: ProfileRead::Failed(fault),
                edit: EditState::Closed,
            }),
        ));
        states.push((
            format!("profile form {fault:?}"),
            editing(
                Some(profile("Sam Rivera", "Coffee")),
                Some(entry("Sam", "Tea")),
                Some(fault),
            ),
        ));
    }
    states.extend(contact_states());
    states
}

/// The details of "Ada" with her profile in each state.
fn contact_states() -> Vec<(String, Shell)> {
    let shown = |profile: ContactProfile| {
        changed(
            open_with(me("Sam", "sam"), vec![contact(1, "Ada")], 0),
            |shell| {
                *shell.main_mut() = Main::Contact(Details {
                    profile,
                    ..Details::of(key(1))
                });
            },
        )
    };
    let mut states = vec![
        (
            "contact profile loading".to_owned(),
            shown(ContactProfile::Loading(Op::new(1))),
        ),
        (
            "contact profile held".to_owned(),
            shown(ContactProfile::Held(profile("Ada", "Climbing"))),
        ),
        (
            "contact profile none".to_owned(),
            shown(ContactProfile::None),
        ),
    ];
    for &fault in PROFILE_FAULTS {
        states.push((
            format!("contact profile {fault:?}"),
            shown(ContactProfile::Failed(fault)),
        ));
    }
    states
}

/// The html of the page that shows `held`.
fn html_of(held: Option<ProfileView>) -> String {
    Run::at(showing(held)).html()
}

#[test]
fn the_header_shows_the_name_and_the_bio_of_the_profile_that_is_held() {
    let html = html_of(Some(profile("Sam Rivera", "Coffee, long walks.")));
    assert!(html.contains("<bdi>Sam Rivera</bdi>"), "{html}");
    assert!(html.contains("Coffee, long walks."), "{html}");
    assert!(html.contains(">Edit profile<"), "{html}");
}

#[test]
fn a_person_with_no_profile_yet_sees_the_unnamed_header_and_can_edit() {
    let html = html_of(None);
    assert!(html.contains(">You<"), "{html}");
    assert!(html.contains(">Edit profile<"), "{html}");
}

#[test]
fn an_own_name_that_draws_nothing_shows_the_text_for_no_name() {
    let html = html_of(Some(profile("\u{2800}", "Coffee")));
    let no_name = format!(">{}<", say(side::NO_OWN_NAME));
    assert!(html.contains(&no_name), "{html}");
    assert!(html.contains("Coffee"), "{html}");
    assert!(!html.contains('\u{2800}'), "{html}");
}

#[test]
fn the_header_says_it_is_reading_the_profile() {
    let html = Run::at(at(ProfilePage {
        read: ProfileRead::Loading(Op::new(1)),
        edit: EditState::Closed,
    }))
    .html();
    assert!(html.contains("Reading your profile"), "{html}");
    assert!(!html.contains(">Edit profile<"), "{html}");
}

#[test]
fn a_read_that_failed_has_its_notice_and_try_again() {
    for &fault in PROFILE_FAULTS {
        let html = Run::at(at(ProfilePage {
            read: ProfileRead::Failed(fault),
            edit: EditState::Closed,
        }))
        .html();
        assert!(html.contains("class=\"note"), "{fault:?}: {html}");
        assert!(html.contains(">Try again<"), "{fault:?}: {html}");
        assert!(!html.contains(">Edit profile<"), "{fault:?}: {html}");
    }
}

#[test]
fn every_refusal_of_a_save_has_its_notice_and_the_form_keeps_what_was_typed() {
    for &fault in PROFILE_FAULTS {
        let html = Run::at(editing(
            Some(profile("Sam Rivera", "Coffee")),
            Some(entry("Typed name", "Typed bio")),
            Some(fault),
        ))
        .html();
        assert!(html.contains("class=\"note"), "{fault:?}: {html}");
        assert!(html.contains("value=\"Typed name\""), "{fault:?}: {html}");
        assert!(html.contains("Typed bio"), "{fault:?}: {html}");
        assert!(!html.contains("Sam Rivera\""), "{fault:?}: {html}");
    }
}

#[test]
fn the_form_opens_on_the_held_profile_with_both_fields_and_both_buttons() {
    let html = Run::at(editing(Some(profile("Sam Rivera", "Coffee")), None, None)).html();
    assert!(html.contains("Edit your profile"), "{html}");
    assert!(
        html.contains("Everyone who can see your profile sees these details."),
        "{html}"
    );
    assert!(html.contains("value=\"Sam Rivera\""), "{html}");
    assert!(html.contains("Coffee"), "{html}");
    assert!(html.contains("About you"), "{html}");
    assert!(html.contains(">Save<"), "{html}");
    assert!(html.contains(">Cancel<"), "{html}");
}

#[test]
fn both_fields_say_their_limit_with_the_number_of_the_library() {
    let html = Run::at(editing(Some(profile("Sam Rivera", "Coffee")), None, None)).html();
    for help in [
        format!("Room for {MAX_NAME_BYTES} plain letters or digits."),
        format!("Up to {MAX_BIO_CHARS} characters."),
    ] {
        assert!(html.contains(&help), "{help}: {html}");
    }
}

#[test]
fn a_profile_the_node_has_not_confirmed_says_so_and_names_the_way_to_send_it_again() {
    let held = |published| {
        html_of(Some(ProfileView {
            published,
            ..profile("Sam Rivera", "Coffee")
        }))
    };
    let title = "Your last change may not be published";
    let html = held(false);
    assert!(html.contains(title), "{html}");
    assert!(html.contains("choose Edit profile and then Save"), "{html}");
    assert!(html.contains(">Edit profile<"), "{html}");
    assert!(!held(true).contains(title));
}

#[test]
fn a_form_that_saves_cannot_be_sent_twice() {
    let html = Run::at(at(ProfilePage {
        read: ProfileRead::Loaded(Some(profile("Sam Rivera", "Coffee"))),
        edit: EditState::Publishing {
            op: Op::new(2),
            entry: entry("Sam", "Tea"),
        },
    }))
    .html();
    assert!(html.contains("disabled"), "{html}");
    assert!(html.contains("value=\"Sam\""), "{html}");
}

#[test]
fn the_changes_of_the_pictures_are_markers_and_do_nothing() {
    let mut run = Run::at(editing(Some(profile("Sam Rivera", "Coffee")), None, None));
    let html = run.html();
    let marker = "Not built yet: Choosing, changing and removing a picture";
    assert!(html.contains(marker), "{html}");
    for control in [
        ShellControl::ChangeBanner,
        ShellControl::ChangePicture,
        ShellControl::RemovePicture,
    ] {
        assert_does_nothing(&mut run, control);
    }
}

#[test]
fn the_own_name_shows_a_payload_as_text() {
    assert_name_shows_text(|text| html_of(Some(profile(text, "bio"))));
}

#[test]
fn the_own_bio_shows_a_payload_as_text() {
    assert_slot_shows_text(|text| html_of(Some(profile("Sam", text))));
}

#[test]
fn the_form_shows_a_payload_in_both_fields_as_text() {
    assert_slot_shows_text(|text| Run::at(editing(None, Some(entry(text, text)), None)).html());
}

#[test]
fn the_bio_of_a_contact_shows_a_payload_as_text() {
    assert_slot_shows_text(|text| {
        let mut shell = details(Trust::NotVerified, Number::Hidden, Check::Idle);
        *shell.main_mut() = Main::Contact(Details {
            profile: ContactProfile::Held(profile("Ada", text)),
            ..Details::of(key(1))
        });
        Run::at(shell).html()
    });
}

/// `html` without the logo of the rail, the one image the shell draws.
fn without_logo(html: &str) -> String {
    let Some(start) = html.find("<img class=\"logo\"") else {
        return html.to_owned();
    };
    let end = html[start..]
        .find('>')
        .map_or(html.len(), |at| start + at + 1);
    format!("{}{}", &html[..start], &html[end..])
}

/// Whether `html` draws or points to a picture in any way, the logo of the
/// rail aside.
fn draws_a_picture(html: &str) -> bool {
    let html = without_logo(html);
    [
        "<img",
        "<image",
        "<canvas",
        "<picture",
        "data:image",
        "src=",
        "blob:",
    ]
    .iter()
    .any(|marker| html.contains(marker))
}

#[test]
fn a_picture_the_profile_holds_is_never_drawn_and_a_marker_says_so() {
    let held = with_pictures("Sam", "bio", PictureState::Present, PictureState::Present);
    let html = html_of(Some(held));
    assert!(!draws_a_picture(&html), "{html}");
    assert!(
        html.contains("Not built yet: Showing the picture of a profile"),
        "{html}"
    );
    assert!(html.contains("class=\"profile-banner\""), "{html}");
    assert!(html.contains("avatar avatar-84"), "{html}");
}

#[test]
fn a_profile_with_no_picture_shows_the_placeholders_and_no_marker() {
    let html = html_of(Some(profile("Sam", "bio")));
    assert!(!draws_a_picture(&html), "{html}");
    assert!(!html.contains("Showing the picture of a profile"), "{html}");
    assert!(html.contains("class=\"profile-banner\""), "{html}");
}

#[test]
fn no_state_of_the_page_draws_a_picture() {
    for (name, shell) in states() {
        let html = Run::at(shell).html();
        assert!(!draws_a_picture(&html), "{name}: {html}");
    }
}

#[test]
fn the_profile_of_a_contact_shows_its_bio_and_the_marker_of_its_picture() {
    let mut shell = details(Trust::NotVerified, Number::Hidden, Check::Idle);
    *shell.main_mut() = Main::Contact(Details {
        profile: ContactProfile::Held(with_pictures(
            "Ada",
            "Climbing",
            PictureState::Absent,
            PictureState::Present,
        )),
        ..Details::of(key(1))
    });
    let html = Run::at(shell).html();
    assert!(html.contains("Climbing"), "{html}");
    assert!(!draws_a_picture(&html), "{html}");
    assert!(
        html.contains("Not built yet: Showing the picture of a profile"),
        "{html}"
    );
}

#[test]
fn a_contact_with_no_profile_held_shows_nothing_of_one() {
    for held in [ContactProfile::None, ContactProfile::NotAsked] {
        let mut shell = details(Trust::NotVerified, Number::Hidden, Check::Idle);
        *shell.main_mut() = Main::Contact(Details {
            profile: held,
            ..Details::of(key(1))
        });
        let html = Run::at(shell).html();
        assert!(!html.contains("message-body"), "{html}");
        assert!(!html.contains("Reading your profile"), "{html}");
    }
}

#[test]
fn a_contact_profile_that_failed_has_a_notice_and_one_that_is_read_says_so() {
    for &fault in PROFILE_FAULTS {
        let mut shell = details(Trust::NotVerified, Number::Hidden, Check::Idle);
        *shell.main_mut() = Main::Contact(Details {
            profile: ContactProfile::Failed(fault),
            ..Details::of(key(1))
        });
        assert!(Run::at(shell).html().contains("class=\"note"), "{fault:?}");
    }
    let mut shell = details(Trust::NotVerified, Number::Hidden, Check::Idle);
    *shell.main_mut() = Main::Contact(Details {
        profile: ContactProfile::Loading(Op::new(1)),
        ..Details::of(key(1))
    });
    assert!(Run::at(shell).html().contains("Reading your profile"));
}

#[test]
fn the_account_page_reads_the_profile_when_it_opens_and_draws_it() {
    let mut run = Run::with(
        settings_page(loaded(space(40, None))),
        ChatScript {
            own_profile: Ok(Some(profile("Sam Rivera", "Coffee"))),
            ..held()
        },
        None,
    );
    assert!(run.press(ShellControl::PageAccount));
    assert_eq!(
        run.chat.calls(),
        [ChatCall::NextEvent, ChatCall::OwnProfile, ChatCall::OwnCard]
    );
    let html = run.html();
    assert!(html.contains("<bdi>Sam Rivera</bdi>"), "{html}");
    assert!(html.contains("Coffee"), "{html}");
}

#[test]
fn try_again_reads_the_profile_once_more() {
    let mut run = Run::at(at(ProfilePage {
        read: ProfileRead::Failed(ProfileFault::Store),
        edit: EditState::Closed,
    }));
    run.chat.rewrite(|script| {
        script.own_profile = Ok(Some(profile("Sam Rivera", "Coffee")));
    });
    assert!(run.press(ShellControl::ProfileRetry));
    assert_eq!(
        run.chat.calls(),
        [ChatCall::NextEvent, ChatCall::OwnProfile, ChatCall::OwnCard]
    );
    let html = run.html();
    assert!(html.contains("<bdi>Sam Rivera</bdi>"), "{html}");
    assert!(!html.contains(">Try again<"), "{html}");
}

#[test]
fn edit_and_cancel_open_and_close_the_form_and_ask_the_port_for_nothing_of_the_profile() {
    let mut run = Run::at(showing(Some(profile("Sam Rivera", "Coffee"))));
    assert!(run.press(ShellControl::ProfileEdit));
    assert!(run.html().contains("Edit your profile"));
    assert!(run.press(ShellControl::ProfileCancel));
    assert!(!run.html().contains("Edit your profile"));
    // The page itself makes the own card, once.
    assert_eq!(run.chat.calls(), [ChatCall::NextEvent, ChatCall::OwnCard]);
}

#[test]
fn save_sends_the_texts_as_typed_and_shows_the_profile_the_port_answers() {
    let typed = entry("  Sam <i>Q</i> ", "line one\nline two ");
    let mut run = Run::at(editing(Some(profile("Sam Rivera", "Coffee")), None, None));
    run.chat.rewrite(|script| {
        script.published = Ok(profile("Sam Q", "Tea"));
    });
    let form = FieldForm::Profile;
    assert!(run.page.submit(
        form.form(),
        &[
            (form.field(), "  Sam <i>Q</i> "),
            (BIO, "line one\nline two ")
        ]
    ));
    assert!(run.chat.calls().contains(&ChatCall::PublishProfile(typed)));
    let html = run.html();
    assert!(html.contains("<bdi>Sam Q</bdi>"), "{html}");
    assert!(!html.contains("Edit your profile"), "{html}");
    assert_eq!(
        run.model()
            .me
            .and_then(|me| me.name)
            .map(|name| name.text().to_owned()),
        Some("Sam Q".to_owned())
    );
}

#[test]
fn a_refused_save_shows_the_form_again_with_what_was_typed() {
    let mut run = Run::at(editing(Some(profile("Sam Rivera", "Coffee")), None, None));
    run.chat.rewrite(|script| {
        script.published = Err(ProfileFault::Refused);
    });
    let form = FieldForm::Profile;
    assert!(
        run.page
            .submit(form.form(), &[(form.field(), "Sam"), (BIO, "Tea")])
    );
    let html = run.html();
    assert!(html.contains("Edit your profile"), "{html}");
    assert!(html.contains("value=\"Sam\""), "{html}");
    assert!(html.contains("Tea"), "{html}");
    assert!(html.contains("class=\"note"), "{html}");
    assert_eq!(say(key_of::SAVE), "Save");
}

#[test]
fn cancel_after_a_stale_save_draws_the_newer_profile_and_edits_that_one() {
    let mut run = Run::at(editing(Some(profile("Sam Rivera", "Coffee")), None, None));
    run.chat.rewrite(|script| {
        script.published = Err(ProfileFault::Stale);
        script.own_profile = Ok(Some(profile("Sam Newer", "Newer bio")));
    });
    let form = FieldForm::Profile;
    assert!(
        run.page
            .submit(form.form(), &[(form.field(), "Sam"), (BIO, "Tea")])
    );
    assert!(
        run.html()
            .contains("Your profile changed on another device")
    );
    assert!(run.press(ShellControl::ProfileCancel));
    let html = run.html();
    assert!(html.contains("<bdi>Sam Newer</bdi>"), "{html}");
    assert!(html.contains("Newer bio"), "{html}");
    assert!(!html.contains("Sam Rivera"), "{html}");
    assert!(!html.contains("Coffee"), "{html}");
    assert!(run.press(ShellControl::ProfileEdit));
    let html = run.html();
    assert!(html.contains("value=\"Sam Newer\""), "{html}");
    assert!(html.contains(">Newer bio</textarea>"), "{html}");
}

#[test]
fn opening_a_contact_reads_its_profile_and_draws_the_bio() {
    let mut run = Run::with(
        open_with(me("Sam", "sam"), vec![contact(1, "Ada")], 0),
        ChatScript {
            contact_profile: Ok(Some(profile("Ada", "Climbing"))),
            ..held()
        },
        None,
    );
    assert!(run.page.submit(&row_form(0), &[]));
    assert!(run.press(ShellControl::ChatDetails));
    assert!(run.chat.calls().contains(&ChatCall::ContactProfile(key(1))));
    assert!(run.html().contains("Climbing"), "{}", run.html());
}

#[test]
fn a_bio_with_line_breaks_is_shown_whole_in_a_multi_line_control_and_saved_unchanged() {
    let held = "one\ntwo\n\nthree";
    let html = Run::at(editing(Some(profile("Sam Rivera", held)), None, None)).html();
    assert!(html.contains("<textarea"), "{html}");
    assert!(html.contains(&format!(">{held}</textarea>")), "{html}");
    // The person edits the name only: the form sends the bio as it was held.
    let mut run = Run::at(editing(Some(profile("Sam Rivera", held)), None, None));
    let form = FieldForm::Profile;
    assert!(
        run.page
            .submit(form.form(), &[(form.field(), "Sam"), (BIO, held)])
    );
    assert!(
        run.chat
            .calls()
            .contains(&ChatCall::PublishProfile(entry("Sam", held)))
    );
}
