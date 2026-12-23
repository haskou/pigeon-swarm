// SPDX-License-Identifier: AGPL-3.0-only
//! The own profile of the Account page and the profile of a contact: the read
//! when the page opens, the form, the answers a save takes and refuses, what a
//! refused save keeps, and the profile of a contact in its details.

use super::conversation::listed;
use super::{moved, refused};
use crate::model::shell::strings::profile::not_confirmed;
use crate::model::shell::{
    ContactProfile, EditState, Main, Op, Page, PortAnswer, ProfileRead, Refusal, Shell,
    ShellEffect, ShellEvent, UserEvent,
};
use crate::port::chat::ContactName;
use crate::port::doubles::chat::{contact, held_only, key, profile};
use crate::port::first_run::DisplayName;
use crate::port::profile::{BioText, ProfileEntry, ProfileFault, ProfileView};

/// Every fault a profile read or save tells apart.
pub(super) const FAULTS: [ProfileFault; 9] = [
    ProfileFault::Refused,
    ProfileFault::Stale,
    ProfileFault::Unreachable,
    ProfileFault::NodeRefused,
    ProfileFault::DeviceRemoved,
    ProfileFault::Store,
    ProfileFault::Closed,
    ProfileFault::Busy,
    ProfileFault::Unclassified,
];

/// The press of `event`.
fn user(event: UserEvent) -> ShellEvent {
    ShellEvent::User(event)
}

/// The answer `answer`.
fn port(answer: PortAnswer) -> ShellEvent {
    ShellEvent::Port(answer)
}

/// What the person typed: `name` and `bio`.
fn entry(name: &str, bio: &str) -> ProfileEntry {
    ProfileEntry {
        name: DisplayName::typed(name.to_owned()),
        bio: BioText::typed(bio.to_owned()),
    }
}

/// The operation of the read that `effect` asks for.
#[track_caller]
fn read_op(effect: &ShellEffect) -> Op {
    let ShellEffect::LoadProfile { op } = effect else {
        panic!("no read of the profile in {effect:?}");
    };
    *op
}

/// The settings, opened on the Account page: the shell, and the read.
fn account_page() -> (Shell, Op) {
    let mut shell = listed();
    moved(&mut shell, user(UserEvent::SettingsPressed));
    let effect = moved(
        &mut shell,
        user(UserEvent::SettingsPagePressed(Page::Account)),
    );
    (shell, read_op(&effect))
}

/// The Account page after the read answered `profile`.
fn read_as(profile: Option<ProfileView>) -> Shell {
    let (mut shell, op) = account_page();
    moved(
        &mut shell,
        port(PortAnswer::ProfileLoaded {
            op,
            answer: Ok(profile),
        }),
    );
    shell
}

/// The Account page with the form open over the profile "Sam Rivera".
fn editing() -> Shell {
    let mut shell = read_as(Some(profile("Sam Rivera", "Coffee")));
    moved(&mut shell, user(UserEvent::ProfileEditPressed));
    shell
}

/// The form after "Save" with `typed`: the shell, and the operation.
fn saving(typed: &ProfileEntry) -> (Shell, Op) {
    let mut shell = editing();
    let effect = moved(&mut shell, user(UserEvent::ProfileSubmitted(typed.clone())));
    let ShellEffect::PublishProfile { op, entry } = effect else {
        panic!("no publication in {effect:?}");
    };
    assert_eq!(&entry, typed);
    (shell, op)
}

#[test]
fn the_account_page_reads_the_profile_when_it_opens() {
    let (shell, op) = account_page();
    assert_eq!(shell.profile.read, ProfileRead::Loading(op));
    assert_eq!(shell.profile.edit, EditState::Closed);
}

#[test]
fn the_profile_the_library_gave_is_shown_as_held() {
    let held = profile("Sam Rivera", "Coffee");
    let shell = read_as(Some(held.clone()));
    assert_eq!(shell.profile.read, ProfileRead::Loaded(Some(held)));
}

#[test]
fn a_profile_the_node_has_not_confirmed_says_so_also_when_the_page_opens_again() {
    let held = |published| ProfileView {
        published,
        ..profile("Sam Rivera", "Coffee")
    };
    let mut shell = read_as(Some(held(false)));
    assert!(not_confirmed(&shell.profile.read).is_some());
    moved(
        &mut shell,
        user(UserEvent::SettingsPagePressed(Page::Devices)),
    );
    let effect = moved(
        &mut shell,
        user(UserEvent::SettingsPagePressed(Page::Account)),
    );
    let read = |published| {
        port(PortAnswer::ProfileLoaded {
            op: read_op(&effect),
            answer: Ok(Some(held(published))),
        })
    };
    let mut confirmed = shell.clone();
    moved(&mut shell, read(false));
    assert!(not_confirmed(&shell.profile.read).is_some());
    moved(&mut confirmed, read(true));
    assert_eq!(not_confirmed(&confirmed.profile.read), None);
    // Nothing is said of a profile that is not read, or that does not exist.
    assert_eq!(not_confirmed(&ProfileRead::Idle), None);
    assert_eq!(not_confirmed(&ProfileRead::Loaded(None)), None);
}

#[test]
fn a_person_with_no_profile_yet_has_none_to_show() {
    assert_eq!(read_as(None).profile.read, ProfileRead::Loaded(None));
}

#[test]
fn each_fault_of_the_read_is_kept_and_try_again_reads_again() {
    for fault in FAULTS {
        let (mut shell, op) = account_page();
        moved(
            &mut shell,
            port(PortAnswer::ProfileLoaded {
                op,
                answer: Err(fault),
            }),
        );
        assert_eq!(shell.profile.read, ProfileRead::Failed(fault));
        let again = moved(&mut shell, user(UserEvent::ProfileRetryPressed));
        assert_ne!(read_op(&again), op);
        assert_eq!(shell.profile.read, ProfileRead::Loading(read_op(&again)));
    }
}

#[test]
fn a_late_answer_of_an_older_read_is_refused() {
    let (mut shell, old) = account_page();
    moved(
        &mut shell,
        user(UserEvent::SettingsPagePressed(Page::Devices)),
    );
    let effect = moved(
        &mut shell,
        user(UserEvent::SettingsPagePressed(Page::Account)),
    );
    assert_ne!(read_op(&effect), old);
    let refusal = refused(
        &mut shell,
        port(PortAnswer::ProfileLoaded {
            op: old,
            answer: Ok(None),
        }),
    );
    assert_eq!(refusal, Refusal::Unexpected);
}

#[test]
fn an_answer_with_no_read_waiting_is_refused() {
    let mut shell = listed();
    let refusal = refused(
        &mut shell,
        port(PortAnswer::ProfileLoaded {
            op: Op::new(1),
            answer: Ok(None),
        }),
    );
    assert_eq!(refusal, Refusal::Unexpected);
}

#[test]
fn try_again_is_refused_unless_the_read_failed() {
    let mut shell = read_as(None);
    assert_eq!(
        refused(&mut shell, user(UserEvent::ProfileRetryPressed)),
        Refusal::Unexpected
    );
}

#[test]
fn edit_profile_opens_the_form_over_the_held_profile() {
    let shell = editing();
    assert_eq!(
        shell.profile.edit,
        EditState::Editing {
            typed: None,
            problem: None
        }
    );
}

#[test]
fn edit_profile_waits_for_the_read_and_is_taken_once() {
    let (mut shell, _) = account_page();
    assert_eq!(
        refused(&mut shell, user(UserEvent::ProfileEditPressed)),
        Refusal::Busy
    );
    let mut shell = editing();
    assert_eq!(
        refused(&mut shell, user(UserEvent::ProfileEditPressed)),
        Refusal::Unexpected
    );
}

#[test]
fn cancel_closes_the_form_and_drops_what_was_typed() {
    let mut shell = editing();
    let effect = moved(&mut shell, user(UserEvent::ProfileCancelled));
    assert_eq!(effect, ShellEffect::None);
    assert_eq!(shell.profile.edit, EditState::Closed);
}

#[test]
fn cancel_with_no_form_is_refused() {
    let mut shell = read_as(None);
    assert_eq!(
        refused(&mut shell, user(UserEvent::ProfileCancelled)),
        Refusal::Unexpected
    );
}

#[test]
fn save_publishes_what_was_typed_exactly_as_typed_checking_nothing() {
    for typed in [
        entry("  Sam <b>Rivera</b>  ", "line one\n\nline two  "),
        entry("", ""),
    ] {
        let (shell, op) = saving(&typed);
        assert_eq!(
            shell.profile.edit,
            EditState::Publishing { op, entry: typed }
        );
    }
}

#[test]
fn save_is_refused_while_a_save_runs_and_with_no_form() {
    let (mut shell, _) = saving(&entry("Sam", "Hi"));
    assert_eq!(
        refused(
            &mut shell,
            user(UserEvent::ProfileSubmitted(entry("Sam", "Hi")))
        ),
        Refusal::Busy
    );
    assert_eq!(
        refused(&mut shell, user(UserEvent::ProfileCancelled)),
        Refusal::Busy
    );
    let mut closed = read_as(None);
    assert_eq!(
        refused(
            &mut closed,
            user(UserEvent::ProfileSubmitted(entry("Sam", "Hi")))
        ),
        Refusal::Unexpected
    );
}

#[test]
fn a_published_profile_is_the_one_shown_and_names_the_user_bar() {
    let (mut shell, op) = saving(&entry("Sam Q", "Tea"));
    let saved = profile("Sam Q", "Tea");
    moved(
        &mut shell,
        port(PortAnswer::ProfilePublished {
            op,
            answer: Ok(saved.clone()),
        }),
    );
    assert_eq!(shell.profile.read, ProfileRead::Loaded(Some(saved)));
    assert_eq!(shell.profile.edit, EditState::Closed);
    let name = shell.me.and_then(|me| me.name);
    assert_eq!(name.as_ref().map(ContactName::text), Some("Sam Q"));
}

#[test]
fn each_refused_save_returns_to_the_form_with_what_was_typed() {
    for fault in FAULTS {
        let typed = entry("Sam", "Tea");
        let (mut shell, op) = saving(&typed);
        moved(
            &mut shell,
            port(PortAnswer::ProfilePublished {
                op,
                answer: Err(fault),
            }),
        );
        assert_eq!(
            shell.profile.edit,
            EditState::Editing {
                typed: Some(typed),
                problem: Some(fault)
            }
        );
        assert_eq!(
            shell.profile.read,
            ProfileRead::Loaded(Some(profile("Sam Rivera", "Coffee")))
        );
    }
}

/// The form after the save of `typed` was refused for `fault`.
fn refused_save(typed: &ProfileEntry, fault: ProfileFault) -> Shell {
    let (mut shell, op) = saving(typed);
    moved(
        &mut shell,
        port(PortAnswer::ProfilePublished {
            op,
            answer: Err(fault),
        }),
    );
    shell
}

/// Answers the read `op` of the own profile with `held`.
fn read_gives(shell: &mut Shell, op: Op, held: ProfileView) {
    moved(
        shell,
        port(PortAnswer::ProfileLoaded {
            op,
            answer: Ok(Some(held)),
        }),
    );
}

/// The name the user bar shows.
fn bar_name(shell: &Shell) -> Option<&str> {
    shell
        .me
        .as_ref()
        .and_then(|me| me.name.as_ref())
        .map(ContactName::text)
}

/// Opens the form and saves it with only the name changed to `name`: the bio
/// is the one the form opens over. Gives what is sent.
#[track_caller]
fn save_name_only(shell: &mut Shell, name: &str) -> ProfileEntry {
    let ProfileRead::Loaded(Some(held)) = shell.profile.read.clone() else {
        panic!("no profile is held in {:?}", shell.profile.read);
    };
    moved(shell, user(UserEvent::ProfileEditPressed));
    let typed = entry(name, held.bio.text());
    let effect = moved(shell, user(UserEvent::ProfileSubmitted(typed)));
    let ShellEffect::PublishProfile { entry, .. } = effect else {
        panic!("no publication in {effect:?}");
    };
    entry
}

#[test]
fn a_name_saved_after_a_stale_save_was_cancelled_keeps_the_newer_bio() {
    let mut shell = refused_save(&entry("Sam", "Tea"), ProfileFault::Stale);
    let effect = moved(&mut shell, user(UserEvent::ProfileCancelled));
    // The account library holds the newer version since it refused the save.
    if let ShellEffect::LoadProfile { op } = effect {
        read_gives(&mut shell, op, profile("Sam Newer", "Newer bio"));
    }
    assert_eq!(
        save_name_only(&mut shell, "Sam Q"),
        entry("Sam Q", "Newer bio")
    );
}

#[test]
fn a_name_saved_after_leaving_a_stale_save_and_coming_back_keeps_the_newer_bio() {
    let mut shell = refused_save(&entry("Sam", "Tea"), ProfileFault::Stale);
    moved(
        &mut shell,
        user(UserEvent::SettingsPagePressed(Page::Devices)),
    );
    let effect = moved(
        &mut shell,
        user(UserEvent::SettingsPagePressed(Page::Account)),
    );
    assert_eq!(shell.profile.edit, EditState::Closed);
    read_gives(
        &mut shell,
        read_op(&effect),
        profile("Sam Newer", "Newer bio"),
    );
    assert_eq!(
        save_name_only(&mut shell, "Sam Q"),
        entry("Sam Q", "Newer bio")
    );
}

#[test]
fn save_again_after_a_stale_save_sends_the_kept_text_and_shows_what_it_replaced() {
    let typed = entry("Sam", "Tea");
    let mut shell = refused_save(&typed, ProfileFault::Stale);
    let effect = moved(&mut shell, user(UserEvent::ProfileSubmitted(typed.clone())));
    let ShellEffect::PublishProfile { op, entry } = effect else {
        panic!("no publication in {effect:?}");
    };
    assert_eq!(entry, typed);
    let saved = profile("Sam", "Tea");
    moved(
        &mut shell,
        port(PortAnswer::ProfilePublished {
            op,
            answer: Ok(saved.clone()),
        }),
    );
    assert_eq!(shell.profile.read, ProfileRead::Loaded(Some(saved)));
    assert_eq!(shell.profile.edit, EditState::Closed);
}

#[test]
fn cancel_after_any_refused_save_closes_the_form_and_reads_the_profile_again() {
    for fault in FAULTS {
        let mut shell = refused_save(&entry("Sam", "Tea"), fault);
        let effect = moved(&mut shell, user(UserEvent::ProfileCancelled));
        assert_eq!(shell.profile.edit, EditState::Closed, "{fault:?}");
        assert_eq!(
            shell.profile.read,
            ProfileRead::Loading(read_op(&effect)),
            "{fault:?}"
        );
    }
}

#[test]
fn the_profile_that_is_read_names_the_user_bar() {
    let (mut shell, op) = account_page();
    read_gives(&mut shell, op, profile("Sam Newer", "Newer bio"));
    assert_eq!(bar_name(&shell), Some("Sam Newer"));
    // A profile without a name leaves the bar without one.
    let (mut shell, op) = account_page();
    read_gives(&mut shell, op, profile("", "Newer bio"));
    assert_eq!(bar_name(&shell), None);
}

#[test]
fn a_read_that_failed_leaves_the_name_of_the_user_bar() {
    let (mut shell, op) = account_page();
    let before = bar_name(&shell).map(str::to_owned);
    assert!(before.is_some());
    moved(
        &mut shell,
        port(PortAnswer::ProfileLoaded {
            op,
            answer: Err(ProfileFault::Store),
        }),
    );
    assert_eq!(bar_name(&shell).map(str::to_owned), before);
}

#[test]
fn a_late_answer_of_an_older_save_is_refused() {
    let (mut shell, op) = saving(&entry("Sam", "Tea"));
    let refusal = refused(
        &mut shell,
        port(PortAnswer::ProfilePublished {
            op: Op::new(op.value() + 7),
            answer: Ok(profile("Other", "")),
        }),
    );
    assert_eq!(refusal, Refusal::Unexpected);
}

#[test]
fn closing_the_settings_closes_the_form_but_not_a_save_that_runs() {
    let mut shell = editing();
    moved(&mut shell, user(UserEvent::SettingsClosed));
    assert_eq!(shell.profile.edit, EditState::Closed);
    let (mut shell, op) = saving(&entry("Sam", "Tea"));
    moved(&mut shell, user(UserEvent::SettingsClosed));
    assert!(
        matches!(shell.profile.edit, EditState::Publishing { op: waiting, .. } if waiting == op)
    );
}

#[test]
fn opening_a_contact_reads_its_profile_at_its_nodes_when_its_card_is_held() {
    let mut shell = listed();
    let effect = moved(&mut shell, user(UserEvent::ContactPressed(key(1))));
    let ShellEffect::LoadContactProfile { op, account, fetch } = effect else {
        panic!("no read in {effect:?}");
    };
    assert_eq!((account, fetch), (key(1), true));
    let Main::Contact(details) = &shell.main else {
        panic!("no details in {:?}", shell.main);
    };
    assert_eq!(details.profile, ContactProfile::Loading(op));
}

#[test]
fn a_contact_held_by_username_reads_only_what_the_library_holds() {
    let mut shell = listed();
    shell.contacts.rows = vec![held_only(3, "Cleo"), contact(1, "Ada")];
    let effect = moved(&mut shell, user(UserEvent::ContactPressed(key(3))));
    assert!(matches!(
        effect,
        ShellEffect::LoadContactProfile { fetch: false, .. }
    ));
}

/// The details of the contact 1 after the read answered `answer`.
fn contact_read(answer: Result<Option<ProfileView>, ProfileFault>) -> ContactProfile {
    let mut shell = listed();
    let effect = moved(&mut shell, user(UserEvent::ContactPressed(key(1))));
    let ShellEffect::LoadContactProfile { op, account, .. } = effect else {
        panic!("no read in {effect:?}");
    };
    moved(
        &mut shell,
        port(PortAnswer::ContactProfileLoaded {
            op,
            account,
            answer,
        }),
    );
    let Main::Contact(details) = shell.main else {
        panic!("no details");
    };
    details.profile
}

#[test]
fn the_profile_of_a_contact_is_shown_as_the_library_verified_it() {
    let held = profile("Ada", "Climbing");
    assert_eq!(
        contact_read(Ok(Some(held.clone()))),
        ContactProfile::Held(held)
    );
}

#[test]
fn a_contact_with_no_profile_held_shows_none() {
    assert_eq!(contact_read(Ok(None)), ContactProfile::None);
}

#[test]
fn each_fault_of_the_read_of_a_contact_is_kept() {
    for fault in FAULTS {
        assert_eq!(contact_read(Err(fault)), ContactProfile::Failed(fault));
    }
}

#[test]
fn an_answer_for_another_contact_or_an_older_read_is_refused() {
    let mut shell = listed();
    let effect = moved(&mut shell, user(UserEvent::ContactPressed(key(1))));
    let ShellEffect::LoadContactProfile { op, .. } = effect else {
        panic!("no read in {effect:?}");
    };
    for (op, account) in [(op, key(2)), (Op::new(op.value() + 9), key(1))] {
        let refusal = refused(
            &mut shell,
            port(PortAnswer::ContactProfileLoaded {
                op,
                account,
                answer: Ok(None),
            }),
        );
        assert_eq!(refusal, Refusal::Unexpected);
    }
}
