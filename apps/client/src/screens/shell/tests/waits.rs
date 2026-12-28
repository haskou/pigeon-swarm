// SPDX-License-Identifier: AGPL-3.0-only
//! What a wait shows: a chat that is not read yet says so and never looks
//! empty, and a call that takes long says in words what is being done.

use std::collections::BTreeSet;

use super::alias::{on_ada, over_ada};
use super::conversation::{ada, chatting, pending, read};
use super::stream::{region, regions};
use super::{Run, changed, requests, say, username};
use crate::model::shell::{
    AddPhase, AddStep, Alias, ChangeState, Conversation, Erase, Main, Op, PortAnswer, SecurityPage,
    SendTicket, Shell, ShellEvent, Subject, Way,
};
use crate::port::chat::{
    AcceptFault, Accepted, AddFault, AliasFault, ChatEvent, Delivery, HistoryFault, SendOutcome,
    Trust,
};
use crate::port::doubles::chat::{card_found, contact, found, key, own_line, row, slice, told};
use crate::port::space::ClearFault;
use crate::port::username::{HeldNow, UsernameFault, Written};
use crate::screens::shell::handlers::ShellControl;
use crate::test_probes::{
    PAYLOADS, Region, assert_only_texts, catalogue, escaped, regions_of, texts_in,
};
use crate::text::first_run::node;
use crate::text::history::erase;
use crate::text::notices::bar;
use crate::text::password::end;
use crate::text::requests::{accept, request};
use crate::text::shell::{add, alias as alias_text, chat, device_name, locking, name as name_text};
use crate::text::username::ends;
use crate::text::{Key, Language, NoArgs, Texts};

/// The words of `key` in `language`, as the page draws them.
fn words(key: Key<NoArgs>, language: Language) -> String {
    escaped(Texts::new(catalogue().0, language).plain(key).as_str())
}

/// How often `html` has the element with the start of a chat that holds no message.
fn starts(html: &str) -> usize {
    html.matches("<div class=\"intro-card\">").count()
}

/// The chat with Ada, just opened: its first page is asked for.
fn opening() -> Shell {
    chatting(ada(Trust::NotVerified), Conversation::new(key(1)))
}

#[test]
fn a_chat_that_is_not_read_yet_says_so_in_its_frame_and_looks_empty_only_once_it_is() {
    for language in [Language::ENGLISH, Language::SPANISH] {
        let loading = words(chat::LOADING, language);
        let mut run = Run::speaking(opening(), language);
        let html = run.html();
        for frame in ["class=\"chat-head\"", "class=\"composer\""] {
            assert!(html.contains(frame), "{frame}: {html}");
        }
        assert_eq!(html.matches(&loading).count(), 1, "{html}");
        assert_eq!(starts(&html), 0, "{html}");
        // The opening of a chat announces nothing.
        assert_eq!(region(&html), "");

        run.page_comes(None, Ok(slice(Vec::new())));
        let html = run.html();
        assert!(!html.contains(&loading), "{html}");
        assert_eq!(starts(&html), 1, "{html}");
    }
}

#[test]
fn an_empty_chat_that_is_read_again_does_not_go_back_to_the_words() {
    let mut run = Run::at(chatting(ada(Trust::NotVerified), read(Vec::new())));
    run.apply(ShellEvent::Runtime(ChatEvent::Received { from: key(1) }));
    let html = run.html();
    assert!(!html.contains(&say(chat::LOADING)), "{html}");
    assert_eq!(starts(&html), 1, "{html}");
}

#[test]
fn a_chat_whose_first_message_was_stored_and_is_not_drawn_yet_is_read_and_not_empty() {
    for language in [Language::ENGLISH, Language::SPANISH] {
        let loading = words(chat::LOADING, language);
        let empty = chatting(ada(Trust::NotVerified), read(Vec::new()));
        let mut run = Run::speaking(pending(empty, 0, "first of all", None), language);
        // The message is stored, and the page read after it failed.
        run.apply(ShellEvent::Port(PortAnswer::Sent {
            to: key(1),
            ticket: SendTicket::new(0),
            answer: Ok(SendOutcome {
                row: row(0),
                warned: false,
                slice: slice(Vec::new()),
            }),
        }));
        let html = run.html();
        assert_eq!(html.matches(&loading).count(), 1, "{html}");
        assert_eq!(starts(&html), 0, "{html}");

        let stored = own_line(0, "first of all", told(0, Delivery::Sent));
        run.page_comes(None, Ok(slice(vec![stored])));
        let html = run.html();
        assert!(!html.contains(&loading), "{html}");
        assert_eq!(starts(&html), 0, "{html}");
        assert!(html.contains("first of all"), "{html}");
    }
}

#[test]
fn a_first_page_that_was_not_read_says_why_and_neither_that_it_is_read_nor_that_it_is_empty() {
    let mut run = Run::at(opening());
    run.page_comes(None, Err(HistoryFault::Damaged));
    let html = run.html();
    assert!(!html.contains(&say(chat::LOADING)), "{html}");
    assert_eq!(starts(&html), 0, "{html}");
}

/// The add dialog over a chat, on Ana at `step`.
fn adding(step: AddStep) -> Shell {
    over_a_chat(
        Way::Username,
        AddPhase::Chosen {
            typed: super::add::typed("ana"),
            found: vec![found(5, "ana")],
            chosen: found(5, "ana"),
            step,
        },
    )
}

/// The add dialog over a chat, on the card that was read, at `step`.
fn adding_a_card(step: AddStep) -> Shell {
    let card = card_found(5);
    over_a_chat(Way::Card, AddPhase::CardRead { card, step })
}

/// The add dialog at `phase` on `way`, over the chat with Ada.
fn over_a_chat(way: Way, phase: AddPhase) -> Shell {
    changed(
        chatting(ada(Trust::NotVerified), read(Vec::new())),
        |shell| shell.add = super::add::flow(way, phase).add,
    )
}

/// The alias dialog of Ada in the state `alias`, over a chat: no press opens it
/// there, and the chat still leaves the region to it.
fn naming_over_a_chat(alias: Alias) -> Shell {
    changed(
        chatting(ada(Trust::NotVerified), read(Vec::new())),
        |shell| shell.alias = Some(alias),
    )
}

/// The save of the alias of the contact of `name` that runs.
fn saving(name: &str) -> Alias {
    Alias::Saving {
        with: Subject::of(&contact(1, name)),
        op: Op::new(0),
    }
}

/// The confirmation of the deletion of the history of the contact of `name` over
/// `behind`: before its call, while it runs as the operation 0, and after it failed.
fn erase_stages(behind: &Shell, name: &str) -> [Shell; 3] {
    let with = Subject::of(&contact(1, name));
    let asking = |fault| Erase::Asking {
        with: with.clone(),
        fault,
    };
    let runs = Erase::Deleting {
        with: with.clone(),
        op: Op::new(0),
    };
    [asking(None), runs, asking(Some(ClearFault::Store))]
        .map(|erase| changed(behind.clone(), |shell| shell.erase = Some(erase)))
}

/// The chat with a contact of `name` that holds no message.
fn with_a_chat(name: &str) -> Shell {
    chatting(contact(1, name), read(Vec::new()))
}

/// Before, during and after each of the calls that a dialog makes, and its words.
fn dialogs() -> [(Box<[Shell; 3]>, Key<NoArgs>); 8] {
    let steps = || {
        [
            AddStep::Preview,
            AddStep::Adding(Op::new(0)),
            AddStep::Refused(AddFault::Store),
        ]
    };
    let asking = |fault| Alias::Asking {
        with: Subject::of(&contact(1, "Ada")),
        fault,
    };
    let aliases = || [asking(None), saving("Ada"), asking(Some(AliasFault::Store))];
    [
        (Box::new(steps().map(adding)), add::ADDING),
        (Box::new(steps().map(adding_a_card)), add::ADDING),
        (Box::new(aliases().map(over_ada)), alias_text::SAVING),
        (
            Box::new(aliases().map(naming_over_a_chat)),
            alias_text::SAVING,
        ),
        (
            Box::new(super::device_name::stages("Laptop")),
            device_name::SAVING,
        ),
        (Box::new(requests::accept_stages("Ana")), accept::ACCEPTING),
        (
            Box::new(erase_stages(&with_a_chat("Ada"), "Ada")),
            erase::DELETING,
        ),
        (Box::new(erase_stages(&on_ada(), "Ada")), erase::DELETING),
    ]
}

#[test]
fn a_dialog_says_once_what_it_does_while_it_does_it_and_the_region_is_there_before() {
    for language in [Language::ENGLISH, Language::SPANISH] {
        for (stages, key) in dialogs() {
            let [before, during, after] = *stages;
            let said = words(key, language);
            // One region in the page: the dialog has it, the chat behind has none.
            assert_eq!(region(&Run::speaking(before, language).html()), "");
            let html = Run::speaking(during, language).html();
            assert_eq!(region(&html), format!("<p>{said}</p>"));
            assert_eq!(html.matches(&said).count(), 1, "{html}");
            // Its one button is off; the page behind it may have others.
            let (_, dialog) = html.split_once("role=\"dialog\"").expect("the dialog");
            assert_eq!(dialog.matches("disabled=true").count(), 1, "{html}");
            assert_eq!(region(&Run::speaking(after, language).html()), "");
        }
    }
}

#[test]
fn the_username_page_says_once_that_the_change_is_sent_and_the_region_is_there_before() {
    for language in [Language::ENGLISH, Language::SPANISH] {
        assert_eq!(
            region(&Run::speaking(username::showing(None), language).html()),
            ""
        );
        let html = Run::speaking(username::sending(), language).html();
        for key in [ends::SENDING_TITLE, ends::SENDING_TEXT] {
            let said = words(key, language);
            assert!(region(&html).contains(&said), "{html}");
            assert_eq!(html.matches(&said).count(), 1, "{html}");
        }
    }
}

#[test]
fn the_words_of_an_add_go_with_its_answer_and_the_chat_has_its_region_again() {
    let mut run = Run::at(adding(AddStep::Adding(Op::new(0))));
    assert_eq!(region(&run.html()), format!("<p>{}</p>", say(add::ADDING)));
    run.apply(ShellEvent::Port(PortAnswer::Added {
        op: Op::new(0),
        answer: Err(AddFault::Store),
    }));
    let html = run.html();
    assert!(!html.contains(&say(add::ADDING)), "{html}");
    assert_eq!(region(&html), "");
    assert!(run.press(ShellControl::CloseAdd));
    assert_eq!(region(&run.html()), "");
}

/// The texts that the shell may read aloud in `language`, as its region holds
/// them: the closed list of point 11 of section 3 of the security rules. The two
/// answers of a Copy button are apart: they stand under their box. So are the
/// texts of the window and of a notice: the tests of the notices have them.
fn spoken_texts(language: Language) -> Vec<Vec<String>> {
    [
        &[chat::CUT_SPOKEN_MORE][..],
        &[chat::CUT_SPOKEN_ALL],
        &[chat::SPOKEN_NEW],
        &[add::ADDING],
        &[alias_text::SAVING],
        &[device_name::SAVING],
        &[ends::SENDING_TITLE, ends::SENDING_TEXT],
        &[request::MATCHED_TITLE],
        &[accept::ACCEPTING],
        &[erase::DELETING],
        &[name_text::LATE_TITLE],
    ]
    .iter()
    .map(|keys| keys.iter().map(|key| words(*key, language)).collect())
    .collect()
}

/// Checks that `html`, the page of the lock in `language`, has one element that
/// takes the focus: its title, which is described by the sentence.
#[track_caller]
fn assert_the_title_takes_the_focus(html: &str, language: Language) {
    assert_eq!(html.matches("autofocus=true").count(), 1, "{html}");
    let title = words(locking::TITLE, language);
    let heading = format!(
        "<h1 class=\"gate-title centered\" tabindex=\"-1\" autofocus=true \
         aria-describedby=\"locking-text\">{title}</h1>"
    );
    assert_eq!(html.matches(&heading).count(), 1, "{html}");
    let text = words(locking::TEXT, language);
    let sentence =
        format!("<div id=\"locking-text\"><p class=\"gate-text centered\">{text}</p></div>");
    assert_eq!(html.matches(&sentence).count(), 1, "{html}");
}

/// Whether `shell` is where the window says that the password may have changed: a
/// change is not confirmed, and the page is not its own and not the one of a lock.
fn in_doubt(shell: &Shell) -> bool {
    matches!(shell.password.state, ChangeState::Unsure { .. })
        && shell.security != SecurityPage::Password
        && !shell.is_locking()
}

/// What the region of the window holds over `shell`, where a change of the
/// devices just came.
fn window_of(shell: &Shell, language: Language) -> String {
    let line = |key| format!("<p>{}</p>", words(key, language));
    let doubt = in_doubt(shell).then(|| line(end::UNSURE_TITLE));
    line(bar::SPOKEN) + &doubt.unwrap_or_default()
}

/// One test for each language, so that they run side by side.
mod every_state_has_at_most_one_region_and_it_speaks_only_the_closed_list {
    use super::{Language, assert_one_region_of_the_closed_list};

    #[test]
    fn in_english() {
        assert_one_region_of_the_closed_list(Language::ENGLISH);
    }

    #[test]
    fn in_spanish() {
        assert_one_region_of_the_closed_list(Language::SPANISH);
    }
}

/// Checks, in `language`, that every state has one region at most and that it
/// speaks only the texts of [`spoken_texts`].
#[track_caller]
fn assert_one_region_of_the_closed_list(language: Language) {
    let mut states = super::language::every_page();
    for (stages, _) in dialogs() {
        states.extend((*stages).map(|shell| ("a dialog".to_owned(), shell)));
    }
    states.extend(requests::matched_states());
    states.extend(super::node_copy::answered());
    states.extend(super::alike::held_questions());
    assert!(states.iter().any(|(_, shell)| in_doubt(shell)));
    let list = spoken_texts(language);
    let answers = [node::COPIED, node::NOT_COPIED].map(|key| words(key, language));
    let (mut said, mut answered) = (BTreeSet::new(), BTreeSet::new());
    for (name, shell) in states {
        // As the window draws it, with a change that just came.
        let html = Run::under_news(shell.clone(), language).html();
        let parts = regions_of(&html);
        assert_eq!(
            parts.window,
            [window_of(&shell, language)],
            "{name}: {html}"
        );
        // The box of a node ID has its own region. One of them speaks at a
        // time, and beside it there is only the one of the window.
        let (lines, all) = (parts.copy_lines, parts.others);
        assert!(all.len() <= usize::from(lines.is_empty()), "{name}: {html}");
        assert!(all.iter().all(|(kind, _)| *kind != Region::Unlock));
        if shell.is_locking() {
            assert!(all.is_empty() && lines.is_empty(), "{name}: {html}");
            assert_the_title_takes_the_focus(&html, language);
        }
        let spoken: Vec<&str> = lines.into_iter().filter(|line| !line.is_empty()).collect();
        assert!(spoken.len() <= 1, "{name}: {spoken:?}");
        for line in spoken {
            assert!(
                answers.iter().any(|answer| answer == line),
                "{name}: {line}"
            );
            answered.insert(line.to_owned());
        }
        // A chat with no dialog of its own words over it has its region.
        if html.contains("class=\"chat-stream") {
            assert_eq!(all.len(), 1, "{name}: {html}");
        }
        // So has the panel of a request, unless the add dialog has it.
        if html.contains("class=\"request-panel\"") {
            assert_eq!(all.len(), 1, "{name}: {html}");
        }
        let Some((_, region)) = all.first() else {
            continue;
        };
        let texts = texts_in(region);
        // A match under the add dialog is not said.
        let matched = [words(request::MATCHED_TITLE, language)];
        assert!(shell.add.is_none() || texts != matched, "{name}: {region}");
        if region.is_empty() {
            assert_eq!(texts, Vec::<String>::new(), "{name}");
        } else {
            assert!(region.starts_with('<'), "{name}: {region}");
            assert!(list.contains(&texts), "{name}: {region}");
        }
        assert_only_texts(region);
        said.insert(texts);
    }
    // Each text of the list was heard in a state, and so was the silence.
    assert_eq!(said.len(), list.len() + 1, "{said:?}");
    assert_eq!(answered.len(), answers.len(), "{answered:?}");
}

#[test]
fn a_name_that_is_markup_changes_nothing_in_the_region_of_a_dialog_or_a_request() {
    // An add of `name`, a save of an alias for `name`, a request of `name` whose
    // number matched, its accept, the deletion of the history of `name`, and a
    // save of the name of a device called `name`.
    let regions = |name: &str, language| {
        let phase = AddPhase::Chosen {
            typed: super::add::typed("ana"),
            found: vec![found(5, name)],
            chosen: found(5, name),
            step: AddStep::Adding(Op::new(0)),
        };
        let [_, accepting, _] = requests::accept_stages(name);
        let [_, deleting, _] = erase_stages(&with_a_chat(name), name);
        let [_, naming, _] = super::device_name::stages(name);
        vec![
            changed(with_a_chat(name), |shell| {
                shell.add = super::add::flow(Way::Username, phase).add;
            }),
            changed(with_a_chat(name), |shell| shell.alias = Some(saving(name))),
            requests::matched(name),
            accepting,
            deleting,
            naming,
        ]
        .into_iter()
        .map(|shell| {
            let html = Run::speaking(shell, language).html();
            (region(&html).to_owned(), html)
        })
        .collect::<Vec<_>>()
    };
    for language in [Language::ENGLISH, Language::SPANISH] {
        let plain = regions("Ana", language);
        for payload in PAYLOADS {
            for ((kept, before), (region, after)) in plain.iter().zip(regions(payload, language)) {
                assert_eq!(*kept, region, "{payload}");
                assert_ne!(*before, after, "the payload is not in the page: {payload}");
            }
        }
    }
}

#[test]
fn the_words_of_an_alias_go_with_its_answer() {
    let answered = |answer| {
        let mut run = Run::at(over_ada(saving("Ada")));
        let said = format!("<p>{}</p>", say(alias_text::SAVING));
        assert_eq!(region(&run.html()), said);
        run.apply(ShellEvent::Port(PortAnswer::AliasSet {
            op: Op::new(0),
            with: key(1),
            answer,
        }));
        run.html()
    };
    // Saved: the dialog goes, and its region with it.
    let html = answered(Ok(()));
    assert!(!html.contains("role=\"dialog\""), "{html}");
    assert_eq!(regions(&html), Vec::<&str>::new());
    assert!(!html.contains(&say(alias_text::SAVING)), "{html}");
    let html = answered(Err(AliasFault::Store));
    assert!(html.contains("role=\"dialog\""), "{html}");
    assert_eq!(region(&html), "");
}

#[test]
fn the_words_of_an_accept_go_with_its_answer() {
    let said = format!("<p>{}</p>", say(accept::ACCEPTING));
    for (answer, asks) in [
        (Ok(Accepted::default()), false),
        (Err(AcceptFault::Refused), true),
    ] {
        let [_, runs, _] = requests::accept_stages("Ana");
        let mut run = Run::at(runs);
        assert_eq!(region(&run.html()), said);
        run.apply(ShellEvent::Port(PortAnswer::RequestAccepted {
            op: Op::new(0),
            with: key(11),
            answer,
        }));
        let html = run.html();
        assert!(!html.contains(&say(accept::ACCEPTING)), "{html}");
        // The question and its region stay after a refusal only.
        assert_eq!(html.contains("role=\"dialog\""), asks, "{html}");
        assert_eq!(regions(&html), vec![""; usize::from(asks)], "{html}");
    }
}

#[test]
fn after_a_deletion_the_page_it_was_asked_on_says_that_it_was_done() {
    for language in [Language::ENGLISH, Language::SPANISH] {
        let [deleting, deleted] = [erase::DELETING, erase::DELETED].map(|key| words(key, language));
        for behind in [with_a_chat("Ada"), on_ada()] {
            let on_the_chat = matches!(behind.main(), Main::Conversation(_));
            for (answer, done) in [(Ok(()), 1), (Err(ClearFault::Store), 0)] {
                let [_, runs, _] = erase_stages(&behind, "Ada");
                let mut run = Run::speaking(runs, language);
                let html = run.html();
                assert_eq!(region(&html), format!("<p>{deleting}</p>"));
                assert!(!html.contains(&deleted), "{html}");
                run.apply(ShellEvent::Port(PortAnswer::HistoryDeleted {
                    op: Op::new(0),
                    with: key(1),
                    answer,
                }));
                if on_the_chat && done == 1 {
                    // The chat shows it once its empty page is read again.
                    run.page_comes(None, Ok(slice(Vec::new())));
                }
                let html = run.html();
                assert!(!html.contains(&deleting), "{html}");
                assert_eq!(html.matches(&deleted).count(), done, "{html}");
                assert_eq!(html.contains("role=\"dialog\""), done == 0, "{html}");
                // Shown on the page and not read aloud.
                let all = regions(&html);
                assert!(all.iter().all(|region| region.is_empty()), "{all:?}");
                assert_eq!(all.len(), usize::from(on_the_chat || done == 0), "{html}");
            }
        }
    }
}

#[test]
fn the_words_of_a_username_go_with_its_answer() {
    for outcome in [Ok(()), Err(UsernameFault::Unreachable)] {
        let mut run = Run::at(username::sending());
        assert_ne!(region(&run.html()), "");
        run.apply(ShellEvent::Port(PortAnswer::UsernameWritten {
            op: Op::new(9),
            answer: Written {
                outcome: outcome.map_err(Into::into),
                held: HeldNow::Read(None),
            },
        }));
        let html = run.html();
        assert_eq!(region(&html), "", "{outcome:?}");
        assert!(!html.contains(&say(ends::SENDING_TITLE)), "{html}");
    }
}
