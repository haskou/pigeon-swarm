// SPDX-License-Identifier: AGPL-3.0-only
//! The change of the password: its form after every answer, where the three
//! typed texts go, what each end says and where, and the page for an account
//! that may be compromised.

use dioxus::core::{AttributeValue, Mutation};
use pigeon_platform::utc_offset::UtcOffset;

use super::security::{TIERS, TITLE_FOCUSED, at};
use super::{Run, held, open_with_two, say, with_names};
use crate::model::first_run::strings::Notice;
use crate::model::shell::strings::password::{CLOSED, Said, UNSURE, not_done};
use crate::model::shell::{
    ChangeState, NotDone, Op, Opener, Page, PasswordField, PortAnswer, Revealed, SecurityPage,
    Shell, ShellEvent, UserEvent,
};
use crate::port::doubles::CHARACTER_SEVEN;
use crate::port::doubles::chat::{ChatCall, ChatScript, Waits};
use crate::port::first_run::{MemorySize, ProtectRefusal, Tier, UnlockFault};
use crate::port::password::{BrokenRule, ChangeFault, PasswordChanged};
use crate::screens::first_run::forms::{CURRENT_PASSWORD, PASSWORD, PASSWORD_REPEAT};
use crate::screens::notices::NoticeControl;
use crate::screens::notices::guide::assert_guide;
use crate::screens::shell::handlers::{FieldForm, ShellControl};
use crate::secret::PasswordRefusal;
use crate::test_probes::{catalogue, escaped, regions_of, texts_in};
use crate::text::common::words as common;
use crate::text::first_run::start_line::StartLine;
use crate::text::first_run::{names, protect as protect_key, unlock as unlock_key};
use crate::text::password::{busy, compromised, end, form as key};
use crate::text::{Key, Language, NoArgs, Texts};

/// Three planted texts: the current password, the new one, and the new one
/// typed another way.
const OLD: &str = "Zq7J-vx9k old";
const NEW: &str = "Wq8H-yz6x new";
const OTHER: &str = "Kp3M-tb5r other";

/// The three fields of the form, in their order.
const FIELDS: [&str; 3] = [CURRENT_PASSWORD, PASSWORD, PASSWORD_REPEAT];

/// The names of the Show control of each field.
fn shows() -> [String; 3] {
    [
        say(key::SHOW_CURRENT),
        say(key::SHOW_NEW),
        say(protect_key::SHOW_REPEAT),
    ]
}

/// An answer of the port.
type Answer = Result<PasswordChanged, ChangeFault>;

const NOT_CONFIRMED: Answer = Ok(PasswordChanged::NotConfirmed);

/// Two amounts of memory.
const SHORT: UnlockFault = UnlockFault::MemoryShort {
    needed: MemorySize::bytes(1_500_000_000),
    available: MemorySize::bytes(250_000_000),
};

/// Every kind of thing the form says of a try that changed nothing.
const REFUSED: [NotDone; 14] = [
    NotDone::NotSent(PasswordRefusal::Mismatch),
    NotDone::NotSent(PasswordRefusal::EdgeSpace),
    NotDone::NotSent(PasswordRefusal::Breaks(BrokenRule::TooShort)),
    NotDone::NotSent(PasswordRefusal::Breaks(BrokenRule::Character(
        CHARACTER_SEVEN,
    ))),
    NotDone::NotSent(PasswordRefusal::Breaks(BrokenRule::Refused)),
    NotDone::Current(UnlockFault::WrongPasswordOrFactor),
    NotDone::Current(SHORT),
    NotDone::Current(UnlockFault::AllocFailed),
    NotDone::Current(UnlockFault::KeyStoreTemporary),
    NotDone::Current(UnlockFault::KeyStoreAdapterFault),
    NotDone::Current(UnlockFault::KeyLost),
    NotDone::New(ProtectRefusal::PasswordTooShort),
    NotDone::New(ProtectRefusal::PasswordRefused),
    NotDone::Other,
];

/// Whether nothing was handed on when `why` was said, so the typed texts stay in
/// their fields.
const fn is_kept(why: NotDone) -> bool {
    matches!(
        why,
        NotDone::NotSent(
            PasswordRefusal::Mismatch | PasswordRefusal::EdgeSpace | PasswordRefusal::Breaks(_)
        )
    )
}

/// The form after a try that said `last`.
fn form(last: Option<NotDone>) -> ChangeState {
    ChangeState::Form {
        revealed: Revealed::default(),
        since: last.filter(|why| !is_kept(*why)).map(|_| Op::new(1)),
        last: last.map(|why| (Op::new(1), why)),
    }
}

/// A change that runs.
fn working() -> ChangeState {
    ChangeState::Working {
        op: Op::new(1),
        before: crate::model::first_run::PasswordDoubt::Settled,
    }
}

const UNSURE_OPEN: ChangeState = ChangeState::Unsure { closed: false };
const UNSURE_CLOSED: ChangeState = ChangeState::Unsure { closed: true };

/// The states a change can be in while another page is open.
fn behind_a_page() -> [ChangeState; 6] {
    [
        form(None),
        form(Some(NotDone::Other)),
        working(),
        ChangeState::Done,
        UNSURE_OPEN,
        UNSURE_CLOSED,
    ]
}

/// The page `security` of the settings, with the change at `state`.
fn with(security: SecurityPage, state: ChangeState) -> Shell {
    let mut shell = at(security);
    shell.password.state = state;
    shell
}

/// The page of the change at `state`.
fn page(state: ChangeState) -> Shell {
    with(SecurityPage::Password, state)
}

/// The chats, with the change at `state`.
fn chats(state: ChangeState) -> Shell {
    let mut shell = open_with_two();
    shell.password.state = state;
    shell
}

/// The states of the pages of this file, by name.
pub(super) fn states() -> Vec<(String, Shell)> {
    let mut states = vec![(
        "password, all shown".to_owned(),
        page(ChangeState::Form {
            revealed: Revealed {
                current: true,
                new: true,
                repeat: true,
            },
            since: None,
            last: None,
        }),
    )];
    let own = REFUSED.map(|why| form(Some(why))).into_iter();
    for state in own.chain(behind_a_page()) {
        states.push((format!("password {state:?}"), page(state)));
    }
    for state in behind_a_page() {
        let name = |place: &str| format!("{place}, password {state:?}");
        states.push((
            name("security"),
            with(SecurityPage::Overview, state.clone()),
        ));
        for opener in [Opener::Overview, Opener::Password] {
            let open = SecurityPage::Compromised(opener);
            states.push((
                name(&format!("compromised {opener:?}")),
                with(open, state.clone()),
            ));
        }
        states.push((name("chats"), chats(state.clone())));
    }
    states
}

/// The shell `shell` in `language`, on a device of `tier`.
fn drawn(shell: Shell, tier: Option<Tier>, language: Language) -> String {
    let words = catalogue().0;
    Run::in_language(shell, held(), tier, UtcOffset::UTC, words, language).html()
}

/// The words of `key` in `language`, as the page draws them.
fn words(key: Key<NoArgs>, language: Language) -> String {
    escaped(Texts::new(catalogue().0, language).plain(key).as_str())
}

/// Whether `html` holds both texts of `notice`.
fn shows_notice(html: &str, notice: Notice, language: Language) -> bool {
    let shown = |key| html.contains(&words(key, language));
    assert_eq!(shown(notice.title), shown(notice.text), "{html}");
    shown(notice.text)
}

/// The form over a double that answers `change`, and that waits at `waits`.
fn form_over(change: Answer, waits: Waits) -> Run {
    let script = ChatScript {
        waits,
        change,
        ..held()
    };
    let mut run = Run::with(at(SecurityPage::Overview), script, Some(Tier::SystemLogin));
    assert!(run.press(ShellControl::PasswordOpen));
    run
}

/// The fields of a submit of the form.
fn typed<'a>(current: &'a str, new: &'a str, repeat: &'a str) -> [(&'static str, &'a str); 3] {
    [
        (CURRENT_PASSWORD, current),
        (PASSWORD, new),
        (PASSWORD_REPEAT, repeat),
    ]
}

/// Sends the form with these texts.
fn send(run: &mut Run, current: &str, new: &str, repeat: &str) {
    let fields = typed(current, new, repeat);
    assert!(run.page.submit(FieldForm::Password.form(), &fields));
}

/// How many changes the port was asked for.
fn changes(run: &Run) -> usize {
    let calls = run.chat.calls();
    calls
        .iter()
        .filter(|call| **call == ChatCall::ChangePassword)
        .count()
}

/// Checks that no five characters of a planted text are in `text`.
#[track_caller]
fn assert_no_piece(text: &str, place: &str) {
    for planted in [OLD, NEW, OTHER] {
        let planted: Vec<char> = planted.chars().take(9).collect();
        for piece in planted.windows(5) {
            let piece: String = piece.iter().collect();
            assert!(!text.contains(&piece), "{piece} is in {place}: {text}");
        }
    }
}

/// The tag of the field `name` in `html`.
#[track_caller]
fn field_of<'a>(html: &'a str, name: &str) -> &'a str {
    let open = format!("<input id=\"field-{name}\"");
    let (_, rest) = html.split_once(&open).expect("the field");
    rest.split_once('>').expect("the end of the tag").0
}

// ---- the form --------------------------------------------------------------

#[test]
fn every_kind_of_refusal_gives_the_focus_to_one_field_and_describes_it() {
    for language in [Language::ENGLISH, Language::SPANISH] {
        for why in REFUSED {
            let html = drawn(page(form(Some(why))), None, language);
            let said = not_done(why);
            let (at, notice) = match said {
                Said::Under(PasswordField::Current, _) => (0, false),
                Said::Under(PasswordField::New, _) | Said::Character(_) => (1, false),
                Said::Under(PasswordField::Repeat, _) => (2, false),
                // A space at an end is corrected in the new password.
                Said::Notice(_) if why == NotDone::NotSent(PasswordRefusal::EdgeSpace) => (1, true),
                Said::Notice(_) | Said::Memory(_) => (0, true),
            };
            let emptied = !is_kept(why);
            assert_eq!(html.matches("autofocus=true").count(), 1, "{why:?}: {html}");
            for (place, name) in FIELDS.into_iter().enumerate() {
                let field = field_of(&html, name);
                let own = place == at;
                assert!(field.contains(" type=\"password\""), "{field}");
                assert!(!field.contains(" value="), "{field}");
                assert_eq!(field.contains(" autofocus=true"), own, "{why:?}: {field}");
                let fault = own && !notice;
                assert_eq!(field.contains("aria-invalid"), fault, "{why:?}: {field}");
                let cleared = field.contains("password-cleared\"");
                assert_eq!(cleared, own && emptied, "{why:?}: {field}");
                let told = field.contains("password-said");
                assert_eq!(told, own && notice, "{why:?}: {field}");
                let both = field.contains(" aria-describedby=\"password-said password-cleared\"");
                assert_eq!(both, told && emptied, "{why:?}: {field}");
            }
            let cleared = html.contains(&words(key::CLEARED, language));
            assert_eq!(cleared, emptied, "{why:?}: {html}");
            if let Said::Under(_, line) = said {
                let line = words(line, language);
                assert!(html.contains(&line), "{why:?}: {line} in {html}");
            }
            if let Said::Notice(notice) = said {
                assert!(html.contains(&words(notice.text, language)), "{html}");
            }
            // The body gives its place to a notice.
            let body = html.contains(&words(key::BODY, language));
            assert_eq!(body, !notice, "{why:?}: {html}");
        }
    }
}

#[test]
fn the_first_form_has_no_refusal_and_its_first_field_has_the_focus() {
    let html = drawn(page(form(None)), None, Language::ENGLISH);
    for text in [
        key::TITLE,
        key::BODY,
        key::CURRENT,
        key::NEW,
        key::REPEAT,
        protect_key::PASSWORD_HELP,
        common::BACK,
        compromised::OPEN,
    ] {
        assert!(html.contains(&escaped(&say(text))), "{text:?}: {html}");
    }
    assert_eq!(html.matches("autofocus=true").count(), 1, "{html}");
    assert!(field_of(&html, CURRENT_PASSWORD).contains(" autofocus=true"));
    for absent in ["aria-invalid", "password-cleared", "password-said"] {
        assert!(!html.contains(absent), "{absent}: {html}");
    }
}

#[test]
fn the_word_of_the_main_button_says_what_to_do() {
    for (why, label) in [
        (NotDone::Current(SHORT), unlock_key::RETRY),
        (NotDone::Other, common::TRY_AGAIN),
        (NotDone::NotSent(PasswordRefusal::Mismatch), key::TITLE),
    ] {
        let html = drawn(page(form(Some(why))), None, Language::ENGLISH);
        let button = format!(">{}</button>", say(label));
        assert!(html.contains(&button), "{why:?}: {html}");
    }
}

/// The marks of a region that is read aloud by itself.
const LIVE: [&str; 3] = ["role=\"status\"", "role=\"alert\"", "aria-live"];

#[test]
fn no_step_has_a_region_and_each_asks_for_the_focus_at_most_once() {
    for (name, shell) in states() {
        if shell.settings.is_none() {
            continue;
        }
        let (on_title, on_field) = match (&shell.security, &shell.password.state) {
            (SecurityPage::Password, ChangeState::Form { .. }) => (false, true),
            (SecurityPage::Password | SecurityPage::Compromised(_), _) => (true, false),
            _ => (false, false),
        };
        let html = Run::at(shell).html();
        let titles = html.matches(TITLE_FOCUSED).count();
        assert_eq!(titles, usize::from(on_title), "{name}: {html}");
        let asking = html.matches("autofocus=true").count();
        assert_eq!(asking, usize::from(on_title || on_field), "{name}: {html}");
        for live in LIVE {
            assert!(!html.contains(live), "{name}: {html}");
        }
    }
}

/// The page of the change at `state`: what the title that takes the focus is
/// described by, in `language`.
#[track_caller]
fn described_title(state: ChangeState, title: Key<NoArgs>, language: Language) -> Vec<String> {
    let html = drawn(page(state), None, language);
    let heading = format!(
        "<h1 class=\"settings-title\" tabindex=\"-1\" autofocus=true \
         aria-describedby=\"password-to-try\">{}</h1>",
        words(title, language)
    );
    assert_eq!(html.matches(&heading).count(), 1, "{html}");
    let (_, rest) = html
        .split_once("<div id=\"password-to-try\"")
        .expect("what describes the title");
    // The rows of buttons come after it.
    let (said, _) = rest.split_once("<button").expect("a button after it");
    texts_in(&said[said.find('>').expect("the end of the tag") + 1..])
}

#[test]
fn the_title_that_takes_the_focus_is_described_by_which_password_to_try_first() {
    for language in [Language::ENGLISH, Language::SPANISH] {
        let said = |keys: &[Key<NoArgs>]| -> Vec<String> {
            keys.iter().map(|key| words(*key, language)).collect()
        };
        let running = described_title(working(), busy::TITLE, language);
        assert_eq!(running, said(&[busy::TEXT]));
        let unsure = described_title(UNSURE_OPEN, key::TITLE, language);
        assert_eq!(unsure, said(&[UNSURE.title, UNSURE.text]));
        // A closed account has no button on this page: read to its end.
        let html = drawn(page(UNSURE_CLOSED), None, language);
        assert!(html.contains("aria-describedby=\"password-to-try\""));
        let (_, rest) = html
            .split_once("<div id=\"password-to-try\"")
            .expect("what describes the title");
        let all = [CLOSED.title, CLOSED.text, UNSURE.title, UNSURE.text];
        let mut from = 0;
        for text in said(&all) {
            from += rest[from..].find(&text).expect("the words in their order");
        }
    }
}

/// How often the region of the window of `run` says that the password may have
/// changed, and the whole region.
fn window_says(run: &Run) -> (usize, String) {
    let html = run.html();
    let window = regions_of(&html).window.concat();
    let title = format!("<p>{}</p>", escaped(&say(end::UNSURE_TITLE)));
    (window.matches(&title).count(), window)
}

/// The change `Op::new(1)` that runs ends with `answer`.
fn answer(answer: Answer) -> ShellEvent {
    ShellEvent::Port(PortAnswer::PasswordAnswered {
        op: Op::new(1),
        answer,
    })
}

/// The shell at every place that is not the page of the change, while it runs.
fn elsewhere() -> [Shell; 5] {
    let mut nodes = with(SecurityPage::Overview, working());
    if let Some(settings) = &mut nodes.settings {
        settings.page = Page::Privacy;
    }
    [
        chats(working()),
        nodes,
        with(SecurityPage::Overview, working()),
        with(SecurityPage::Compromised(Opener::Overview), working()),
        with(SecurityPage::Compromised(Opener::Password), working()),
    ]
}

#[test]
fn the_window_says_once_that_a_change_is_not_confirmed_over_every_other_page() {
    for shell in elsewhere() {
        for unsure in [NOT_CONFIRMED, Err(ChangeFault::Closed)] {
            let mut run = Run::under_news(shell.clone(), Language::ENGLISH);
            assert_eq!(window_says(&run).0, 0);
            run.apply(answer(unsure));
            run.page.redraw();
            assert_eq!(window_says(&run).0, 1, "{unsure:?}: {}", run.html());
        }
        // The control: every other end leaves it as it was.
        let refused = [
            ChangeFault::Current(UnlockFault::WrongPasswordOrFactor),
            ChangeFault::Current(SHORT),
            ChangeFault::New(ProtectRefusal::PasswordTooShort),
            ChangeFault::NotChanged,
        ];
        let ends = refused
            .map(Err)
            .into_iter()
            .chain([Ok(PasswordChanged::Confirmed)]);
        for end in ends {
            let mut run = Run::under_news(shell.clone(), Language::ENGLISH);
            let before = window_says(&run);
            run.apply(answer(end));
            run.page.redraw();
            assert_eq!(window_says(&run), before, "{end:?}");
        }
    }
}

#[test]
fn the_window_says_nothing_on_the_page_of_the_change_after_done_and_from_the_first_step_of_a_lock()
{
    let mut run = Run::under_news(page(working()), Language::ENGLISH);
    run.apply(answer(NOT_CONFIRMED));
    run.page.redraw();
    assert_eq!(window_says(&run).0, 0, "{}", run.html());
    // The person leaves the page without "Done".
    run.apply(ShellEvent::User(UserEvent::SettingsClosed));
    run.page.redraw();
    assert_eq!(window_says(&run).0, 1, "{}", run.html());
    let mut locked = Run::under_news(run.model(), Language::ENGLISH);
    assert_eq!(window_says(&locked).0, 1);
    assert!(run.press(ShellControl::PasswordDone));
    run.page.redraw();
    assert_eq!(window_says(&run).0, 0, "{}", run.html());
    locked.apply(ShellEvent::User(UserEvent::LockPressed));
    locked.page.redraw();
    assert!(locked.model().is_locking());
    assert_eq!(window_says(&locked).0, 0, "{}", locked.html());
}

#[test]
fn a_notice_that_covers_the_window_silences_the_password_until_it_leaves() {
    let mut run = Run::under_news(chats(UNSURE_OPEN), Language::ENGLISH);
    assert_eq!(window_says(&run).0, 1);
    for (control, says) in [(NoticeControl::View, 0), (NoticeControl::Later, 1)] {
        assert!(run.page.submit(control.form(), &[]));
        run.page.redraw();
        assert_eq!(window_says(&run).0, says, "{control:?}: {}", run.html());
    }
}

#[test]
fn going_from_page_to_page_does_not_write_the_words_of_the_window_again() {
    let mut run = Run::under_news(chats(working()), Language::ENGLISH);
    let title = say(end::UNSURE_TITLE);
    let created = |changes: &[Mutation]| {
        let holds = |change: &&Mutation| {
            matches!(change, Mutation::CreateTextNode { value, .. } | Mutation::SetText { value, .. }
                if *value == title)
        };
        changes.iter().filter(holds).count()
    };
    // The notice of the page is one, the region of the window the other.
    let mut edits = run.apply(answer(NOT_CONFIRMED));
    edits.extend(run.page.redraw());
    assert_eq!(created(&edits), 2);
    for (step, drawn) in [
        // The notice is on this page too, or is not: the window writes nothing.
        (UserEvent::SettingsPressed, 0),
        (UserEvent::SettingsPagePressed(Page::Privacy), 0),
        // The card says the same words.
        (UserEvent::SettingsPagePressed(Page::Security), 1),
        (UserEvent::CompromisedPressed, 1),
        (UserEvent::SettingsClosed, 1),
    ] {
        let name = format!("{step:?}");
        let mut edits = run.apply(ShellEvent::User(step));
        edits.extend(run.page.redraw());
        assert_eq!(created(&edits), drawn, "{name}");
        assert_eq!(window_says(&run).0, 1, "{name}");
    }
}

#[test]
fn the_notice_over_the_chats_adds_no_region_and_takes_no_focus() {
    let without = Run::at(chats(form(None))).html();
    for state in [UNSURE_OPEN, UNSURE_CLOSED] {
        let html = Run::at(chats(state)).html();
        assert!(shows_notice(&html, UNSURE, Language::ENGLISH), "{html}");
        for mark in LIVE.into_iter().chain(["autofocus=true"]) {
            let count = |html: &str| html.matches(mark).count();
            assert_eq!(count(&html), count(&without), "{mark}: {html}");
        }
    }
}

#[test]
fn the_fields_have_the_attributes_of_a_secret_before_and_after_show() {
    let mut run = form_over(Ok(PasswordChanged::Confirmed), Waits::None);
    for kind in [" type=\"password\"", " type=\"text\""] {
        let html = run.html();
        for name in FIELDS {
            let field = field_of(&html, name);
            for attribute in [
                kind,
                "autocomplete=\"off\"",
                "autocapitalize=\"none\"",
                "autocorrect=\"off\"",
                "spellcheck=\"false\"",
                "writingsuggestions=\"false\"",
                "data-1p-ignore=\"true\"",
                "required",
            ] {
                assert!(field.contains(attribute), "{attribute}: {field}");
            }
            for attribute in ["maxlength", "minlength", "pattern="] {
                assert!(!field.contains(attribute), "{attribute}: {field}");
            }
        }
        for show in shows() {
            run.page.toggle(&show);
        }
    }
}

/// How often the last changes ask for the focus.
fn asked_for_the_focus(run: &Run) -> usize {
    let asks = |change: &&Mutation| {
        matches!(change, Mutation::SetAttribute { name: "autofocus", value, .. }
            if *value == AttributeValue::Bool(true))
    };
    run.page.last_changes().iter().filter(asks).count()
}

/// How many new elements the last event gave each of the three fields. A new one
/// is empty; one that stays keeps what was typed.
fn new_fields(run: &Run) -> [usize; 3] {
    FIELDS.map(|name| run.page.made_last(&format!("field-{name}")))
}

/// Checks that the three fields of `html` are masked and hold no text.
#[track_caller]
fn assert_masked(html: &str) {
    for name in FIELDS {
        let field = field_of(html, name);
        assert!(field.contains(" type=\"password\""), "{field}");
        assert!(!field.contains(" value="), "{field}");
    }
}

#[test]
fn a_new_password_the_client_refuses_stays_in_its_masked_fields() {
    let broken = [
        BrokenRule::TooShort,
        BrokenRule::Character(CHARACTER_SEVEN),
        BrokenRule::Refused,
    ];
    let spaced = format!("{NEW} ");
    // What is typed, the rule it breaks, the new fields and the one to correct.
    let cases = broken
        .map(|rule| ([NEW, NEW], Some(rule), [0, 0, 0], PASSWORD))
        .into_iter()
        .chain([
            ([NEW, OTHER], None, [0, 0, 0], PASSWORD_REPEAT),
            ([&*spaced, &*spaced], None, [0, 0, 1], PASSWORD),
        ]);
    for ([new, repeat], rule, renewed, to_correct) in cases {
        let mut run = form_over(Ok(PasswordChanged::Confirmed), Waits::None);
        run.chat.rewrite(|script| script.rule = rule);
        for show in shows() {
            run.page.toggle(&show);
        }
        send(&mut run, OLD, new, repeat);
        assert_eq!(new_fields(&run), renewed, "{rule:?}");
        assert_eq!(asked_for_the_focus(&run), 1, "{rule:?}");
        // The Show controls are new and closed, over the same fields.
        assert_eq!(run.page.listening_last("toggle"), 3, "{rule:?}");
        assert_no_piece(&format!("{:?}", run.page.last_changes()), "the changes");
        assert_eq!(changes(&run), 0, "{rule:?}");
        let html = run.html();
        assert_masked(&html);
        assert!(!html.contains(&escaped(&say(key::CLEARED))), "{html}");
        assert_eq!(html.matches("autofocus=true").count(), 1, "{html}");
        assert!(field_of(&html, to_correct).contains(" autofocus=true"));
        assert_no_piece(&html, "the page");
        assert_no_piece(&format!("{:?}", run.model()), "the model");
        assert_no_piece(&format!("{:?}", run.page.redraw()), "a later draw");
        // One press shows each field again, and keeps it.
        for (name, show) in FIELDS.into_iter().zip(shows()) {
            run.page.toggle(&show);
            assert_eq!(new_fields(&run), [0, 0, 0], "{name}");
            assert!(field_of(&run.html(), name).contains(" type=\"text\""));
        }
        // The corrected one arrives once.
        run.chat.rewrite(|script| script.rule = None);
        send(&mut run, OLD, NEW, NEW);
        assert_eq!(run.chat.typed_passwords(), [[OLD, NEW]], "{rule:?}");
    }
}

#[test]
fn what_was_typed_and_said_goes_when_the_form_leaves_the_page() {
    let line = escaped(&say(protect_key::MISMATCH_HELP));
    for (away, back) in [
        (ShellControl::CompromisedOpen, ShellControl::CompromisedBack),
        (ShellControl::PasswordBack, ShellControl::PasswordOpen),
    ] {
        let mut run = form_over(Ok(PasswordChanged::Confirmed), Waits::None);
        send(&mut run, OLD, NEW, OTHER);
        assert!(run.html().contains(&line), "{}", run.html());
        assert!(run.press(away));
        assert!(!run.html().contains("<input"), "{}", run.html());
        assert!(run.press(back));
        assert_eq!(new_fields(&run), [1, 1, 1], "{away:?}");
        assert!(!run.html().contains(&line), "{}", run.html());
    }
    let mut run = form_over(Ok(PasswordChanged::Confirmed), Waits::None);
    send(&mut run, OLD, NEW, OTHER);
    assert!(run.press(ShellControl::Lock));
    assert!(!run.html().contains("<input id=\"field-password"));
    assert_no_piece(&format!("{:?}", run.model()), "the model");
}

#[test]
fn every_change_that_the_port_refuses_gives_three_new_empty_fields() {
    let refusals = [
        ChangeFault::Current(UnlockFault::WrongPasswordOrFactor),
        ChangeFault::Current(UnlockFault::KeyStoreTemporary),
        ChangeFault::New(ProtectRefusal::PasswordTooShort),
        ChangeFault::NotChanged,
    ];
    // Each one twice: the same answer gives new fields too.
    for answer in refusals {
        let mut run = form_over(Err(answer), Waits::None);
        for _ in 0..2 {
            let ids = FIELDS.map(|name| format!("field-{name}"));
            let before = ids.clone().map(|id| run.page.element(&id));
            for show in shows() {
                run.page.toggle(&show);
            }
            // Show keeps the elements, and with them what was typed.
            assert_eq!(ids.clone().map(|id| run.page.element(&id)), before);
            assert_eq!(asked_for_the_focus(&run), 0);
            let form = run.model().password.state.form_key();
            send(&mut run, OLD, NEW, NEW);
            assert_ne!(run.model().password.state.form_key(), form);
            assert_eq!(new_fields(&run), [1, 1, 1], "{answer:?}");
            let html = run.html();
            assert_masked(&html);
            assert!(html.contains(&escaped(&say(key::CLEARED))), "{html}");
            // The new field asks for the focus, after the title of the page of
            // the running change.
            assert_eq!(html.matches("autofocus=true").count(), 1, "{html}");
            assert_eq!(asked_for_the_focus(&run), 2, "{answer:?}");
        }
    }
}

// ---- where the typed texts go ----------------------------------------------

#[test]
fn three_planted_passwords_arrive_once_at_the_port_and_in_no_model_value() {
    for answer in [
        Ok(PasswordChanged::Confirmed),
        NOT_CONFIRMED,
        Err(ChangeFault::Closed),
        Err(ChangeFault::NotChanged),
        Err(ChangeFault::Current(UnlockFault::WrongPasswordOrFactor)),
    ] {
        let mut run = form_over(answer, Waits::None);
        send(&mut run, OLD, NEW, NEW);
        // The current one and the new one, in that order.
        assert_eq!(run.chat.typed_passwords(), [[OLD, NEW]], "{answer:?}");
        assert_eq!(changes(&run), 1, "{answer:?}");
        assert_no_piece(&run.html(), "the page");
        assert_no_piece(&format!("{:?}", run.model()), "the model");
        assert_no_piece(&format!("{:?}", run.chat.calls()), "the calls");
        assert_no_piece(&format!("{:?}", run.page.last_changes()), "the changes");
        assert_no_piece(&format!("{:?}", run.page.redraw()), "a later draw");
    }
}

#[test]
fn different_new_passwords_and_the_first_space_at_an_end_ask_no_port() {
    let mut run = form_over(Ok(PasswordChanged::Confirmed), Waits::None);
    send(&mut run, OLD, NEW, OTHER);
    let line = escaped(&say(protect_key::MISMATCH_HELP));
    assert!(run.html().contains(&line), "{}", run.html());
    let spaced = format!("{NEW} ");
    send(&mut run, OLD, &spaced, &spaced);
    let line = escaped(&say(protect_key::EDGE_SPACE_TITLE));
    assert!(run.html().contains(&line), "{}", run.html());
    assert_eq!(changes(&run), 0);
    assert_no_piece(&run.html(), "the page");
    // The repeat field is empty now, so a second press sends nothing either.
    assert_eq!(new_fields(&run), [0, 0, 1]);
    send(&mut run, OLD, &spaced, "");
    assert_eq!(changes(&run), 0);
    // The second one is taken as typed.
    send(&mut run, OLD, &spaced, &spaced);
    assert_eq!(run.chat.typed_passwords(), [[OLD, &*spaced]]);
}

#[test]
fn a_lock_during_the_hand_over_drops_the_passwords() {
    let fields = typed(OLD, NEW, NEW);
    let sent: (_, &[_]) = (FieldForm::Password.form(), &fields);
    let lock: (_, &[_]) = (ShellControl::Lock.form().expect("a form"), &[]);
    for (locks, forms) in [(false, vec![sent]), (true, vec![sent, lock])] {
        let mut run = form_over(Ok(PasswordChanged::Confirmed), Waits::Lock);
        run.page.submit_in_a_row(&forms);
        assert_eq!(run.model().is_locking(), locks);
        // The control: with no lock the port is handed the two texts.
        assert_eq!(changes(&run), usize::from(!locks));
        assert_eq!(run.chat.typed_passwords().len(), usize::from(!locks));
    }
}

#[test]
fn a_lock_while_the_change_runs_is_told_to_the_unlock_screen() {
    use crate::model::first_run::{LockNote, PasswordDoubt};
    use crate::port::chat::ContactName;
    let mut run = form_over(Ok(PasswordChanged::Confirmed), Waits::Change);
    send(&mut run, OLD, NEW, NEW);
    assert!(run.press(ShellControl::Lock));
    let note = LockNote {
        password: PasswordDoubt::MayHaveChanged,
        name: Some(ContactName::chosen("Sam Rivera".to_owned())),
        ..LockNote::default()
    };
    assert_eq!(*run.locked.borrow(), [note]);
}

#[test]
fn the_page_hears_only_what_a_secret_field_may() {
    let mut run = form_over(Err(ChangeFault::NotChanged), Waits::None);
    for show in shows() {
        run.page.toggle(&show);
    }
    send(&mut run, OLD, NEW, OTHER);
    send(&mut run, OLD, NEW, NEW);
    assert!(run.press(ShellControl::CompromisedOpen));
    assert!(run.press(ShellControl::CompromisedBack));
    assert!(run.press(ShellControl::PasswordBack));
    let kinds: Vec<&str> = run.page.listener_kinds().into_iter().collect();
    assert_eq!(kinds, ["copy", "cut", "submit", "toggle"]);
}

// ---- the ends --------------------------------------------------------------

#[test]
fn while_the_change_runs_no_field_is_there_and_the_card_says_so_in_place_of_its_button() {
    let mut run = form_over(Ok(PasswordChanged::Confirmed), Waits::Change);
    send(&mut run, OLD, NEW, NEW);
    let html = run.html();
    for text in [busy::TITLE, busy::TEXT, unlock_key::UNLOCKING_BODY] {
        assert!(html.contains(&escaped(&say(text))), "{text:?}: {html}");
    }
    assert!(!html.contains("<input"), "{html}");
    // The bar says that it runs, never how far it is.
    let (_, bar) = html.split_once("<progress").expect("the bar");
    let (bar, _) = bar.split_once('>').expect("its end");
    assert!(!bar.contains("value") && !bar.contains("max"), "{bar}");
    assert!(run.press(ShellControl::PasswordBack));
    let html = run.html();
    assert!(html.contains(&escaped(&say(busy::CARD))), "{html}");
    assert!(!run.shown().contains(&ShellControl::PasswordOpen));

    run.chat.end_the_change(Ok(PasswordChanged::Confirmed));
    run.page.redraw();
    let html = run.html();
    assert!(html.contains(&escaped(&say(end::DONE_TITLE))), "{html}");
    assert!(run.press(ShellControl::PasswordOpen));
    let html = run.html();
    for text in [end::DONE_TITLE, end::DONE_TEXT, end::DONE_OLD_COPY] {
        assert!(html.contains(&escaped(&say(text))), "{text:?}: {html}");
    }
    assert!(run.press(ShellControl::PasswordDone));
    assert_eq!(run.model().security, SecurityPage::Overview);
}

#[test]
fn a_change_that_is_not_confirmed_says_which_password_to_try_first() {
    for language in [Language::ENGLISH, Language::SPANISH] {
        for (state, closed) in [(UNSURE_OPEN, false), (UNSURE_CLOSED, true)] {
            for shell in [
                page(state.clone()),
                chats(state.clone()),
                with(SecurityPage::Compromised(Opener::Overview), state.clone()),
                with(SecurityPage::Compromised(Opener::Password), state.clone()),
            ] {
                let html = drawn(shell, None, language);
                assert!(shows_notice(&html, UNSURE, language), "{html}");
                assert_eq!(shows_notice(&html, CLOSED, language), closed, "{html}");
                // Only a new start helps with a closed account.
                let done = html.contains("id=\"shell-password-done\"");
                assert_eq!(done, !closed, "{html}");
                for text in [end::DONE_TITLE, end::NOT_CHANGED_TITLE] {
                    assert!(!html.contains(&words(text, language)), "{html}");
                }
            }
        }
        // The control: no other state has the notice, over no page.
        for state in [form(Some(NotDone::Other)), working(), ChangeState::Done] {
            for shell in [
                page(state.clone()),
                chats(state.clone()),
                with(SecurityPage::Compromised(Opener::Overview), state),
            ] {
                let html = drawn(shell, None, language);
                assert!(!shows_notice(&html, UNSURE, language), "{html}");
            }
        }
    }
}

#[test]
fn done_on_the_notice_over_the_chats_leaves_the_chats_open() {
    let mut run = Run::at(chats(UNSURE_OPEN));
    assert!(run.html().contains(&escaped(&say(names::DONE))));
    assert!(run.press(ShellControl::PasswordDone));
    let html = run.html();
    assert!(!shows_notice(&html, UNSURE, Language::ENGLISH), "{html}");
    assert!(run.model().settings.is_none());
}

#[test]
fn the_card_says_how_the_change_ended_and_its_button_leads_there() {
    for (state, line) in [
        (form(Some(NotDone::Other)), end::NOT_CHANGED_TITLE),
        (ChangeState::Done, end::DONE_TITLE),
        (UNSURE_OPEN, end::UNSURE_TITLE),
        (UNSURE_CLOSED, end::UNSURE_TITLE),
    ] {
        for language in [Language::ENGLISH, Language::SPANISH] {
            let html = drawn(with(SecurityPage::Overview, state.clone()), None, language);
            assert!(html.contains(&words(line, language)), "{html}");
        }
        let mut run = Run::at(with(SecurityPage::Overview, state.clone()));
        assert!(run.press(ShellControl::PasswordOpen));
        assert_eq!(run.model().security, SecurityPage::Password);
        assert_eq!(run.model().password.state, state);
    }
}

// ---- the page for an account that may be compromised -----------------------

#[test]
fn the_card_leads_to_the_compromised_page_at_every_level_and_during_a_change() {
    for tier in TIERS {
        for state in behind_a_page() {
            let start = with_names(with(SecurityPage::Overview, state.clone()));
            let mut run = Run::with(start.clone(), held(), tier);
            let html = run.html();
            let form = "form=\"shell-compromised-open\"";
            assert_eq!(html.matches(form).count(), 1, "{tier:?} {state:?}: {html}");
            let from = html[..html.find(form).expect("the button")]
                .rfind("<button")
                .expect("its start");
            let (tag, _) = html[from..].split_once('>').expect("its end");
            assert!(tag.contains("button neutral small"), "{tag}");
            assert!(!tag.contains("disabled"), "{tag}");
            assert!(run.press(ShellControl::CompromisedOpen));
            let open = SecurityPage::Compromised(Opener::Overview);
            let opened = with_names(with(open, state.clone()));
            assert_eq!(run.model(), opened, "{tier:?}");
            assert!(run.press(ShellControl::CompromisedBack));
            assert_eq!(run.model(), start, "{tier:?}");
            assert_eq!(run.chat.typed_passwords(), Vec::<[String; 2]>::new());
        }
    }
}

#[test]
fn the_compromised_page_has_the_line_of_linux() {
    compromised_page_on(StartLine::of_system("linux"));
}

#[test]
fn the_compromised_page_has_the_line_of_macos() {
    compromised_page_on(StartLine::of_system("macos"));
}

/// Checks the page on the system of `start`: when a new password helps, and how
/// to make a new account.
#[track_caller]
fn compromised_page_on(start: StartLine) {
    for language in [Language::ENGLISH, Language::SPANISH] {
        for opener in [Opener::Overview, Opener::Password] {
            let open = with(SecurityPage::Compromised(opener), form(None));
            let html = Run::on_system(open, language, start).html();
            let (_, main) = html.split_once("<main").expect("the page");
            let mut last = 0;
            let head = [
                compromised::TITLE,
                compromised::COPIED,
                compromised::KEYS,
                compromised::SEEN,
            ];
            for text in head {
                let place = main[last..].find(&words(text, language));
                last += place.unwrap_or_else(|| panic!("{text:?} in {main}"));
            }
            assert_guide(&main[last..], start, language);
            // It takes nothing, promises nothing and offers only the way back.
            for absent in ["<input", "todo-"] {
                assert!(!main.contains(absent), "{absent}: {main}");
            }
            assert_eq!(main.matches("<button").count(), 1, "{main}");
        }
    }
}

#[test]
fn the_button_of_the_compromised_page_stands_outside_the_form_of_the_passwords() {
    for last in [
        None,
        Some(NotDone::Other),
        Some(NotDone::NotSent(PasswordRefusal::Mismatch)),
    ] {
        let html = drawn(page(form(last)), None, Language::ENGLISH);
        let (_, rest) = html
            .split_once("<form id=\"shell-password\"")
            .expect("the form");
        let (inside, outside) = rest.split_once("</form>").expect("its end");
        assert_eq!(inside.matches("<input").count(), 3, "{inside}");
        assert!(!inside.contains("shell-compromised-open"), "{inside}");
        assert!(outside.contains("form=\"shell-compromised-open\""));
    }
    // The press asks no port, and the fields are gone.
    let mut run = form_over(Ok(PasswordChanged::Confirmed), Waits::None);
    run.page.toggle(&say(key::SHOW_NEW));
    assert!(run.press(ShellControl::CompromisedOpen));
    assert!(!run.html().contains("<input"), "{}", run.html());
    assert_eq!(changes(&run), 0);
    assert!(run.press(ShellControl::CompromisedBack));
    assert!(!run.html().contains(" type=\"text\""), "{}", run.html());
}

#[test]
fn no_text_promises_that_an_old_copy_stops_working() {
    for (language, may, tick) in [
        (Language::ENGLISH, "may still open", "tick"),
        (Language::SPANISH, "todavía puede abrirse", "marca"),
    ] {
        let texts = Texts::new(catalogue().0, language);
        assert!(texts.plain(end::DONE_OLD_COPY).as_str().contains(may));
        // Nothing sends the person back to a choice that does not exist.
        for text in [end::DONE_TEXT, end::DONE_OLD_COPY, compromised::SEEN] {
            let text = texts.plain(text);
            assert!(!text.as_str().contains(tick), "{text}");
        }
    }
}
