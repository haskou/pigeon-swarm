// SPDX-License-Identifier: AGPL-3.0-only
//! The notices about the own devices in a page, over the scripted backend:
//! what each one says, what its controls do and when, what stays behind it,
//! and the bars. A press is a real submit of the form.

use std::cell::Cell;
use std::rc::Rc;
use std::time::Duration;

use dioxus::dioxus_core::{AttributeValue, ElementId, Mutation};
use dioxus::prelude::*;

use super::guide::assert_guide;
use super::{NOTICES_ROOT, NoticeControl, NoticesHost, PasswordNews};
use crate::app::{ASSETS, STYLESHEET_PATH};
use crate::components::dialog::{Backdrop, Dialog};
use crate::model::first_run::notices::ANSWER_WAIT;
use crate::model::first_run::{Event, FirstRun, NoticesEvent, Session, Stage, Unlock, UnlockState};
use crate::port::doubles::{
    Call, PLANTED_FINGERPRINT, Script, ScriptedBackend, account_number, change_part, in_account,
    own_change,
};
use crate::port::first_run::{FirstRunBackend, Tier};
use crate::port::notices::{
    AnswerFault, NotRead, OwnAnswer, OwnChange, OwnChangeId, OwnChangeKind as Kind, OwnChanges,
    ThisDevice,
};
use crate::screens::first_run::BackendHandle;
use crate::screens::shell::OffsetHandle;
use crate::test_probes::{
    Page, Region, Regions, assert_only_texts, assert_takes_nothing_from_outside, catalogue,
    classes_of, english, escaped, has_rule_for, key_press, msg, regions_of, texts_in,
    without_comments,
};
use crate::text::first_run::start_line::StartLine;
use crate::text::notices::{answer, bar, change as change_text, guide, kind, seed, unreadable};
use crate::text::password::end;
use crate::text::removed::state;
use crate::text::shell::notice;
use crate::text::{Key, Language, NoArgs};

/// The window over a scripted backend, with one line in the place of the page.
struct Run {
    page: Page,
    backend: Rc<ScriptedBackend>,
    news: HeldNews,
}

/// The way of the page to the region of the window, to use it from a test.
#[derive(Clone, Default)]
struct HeldNews(Rc<Cell<Option<PasswordNews>>>);

/// The page in the window: one line.
#[component]
fn Behind() -> Element {
    let news = use_context::<PasswordNews>();
    use_context::<HeldNews>().0.set(Some(news));
    rsx! {
        p { "the page behind" }
    }
}

impl Run {
    /// The window at `start`, over a backend that answers from `script`.
    fn over(start: &FirstRun, script: Script) -> Self {
        Self::in_language(start, script, Language::DEFAULT)
    }

    fn in_language(start: &FirstRun, script: Script, language: Language) -> Self {
        Self::on_system(start, script, language, StartLine::Program)
    }

    /// As [`Run::in_language`], on the system whose start line is `line`.
    fn on_system(start: &FirstRun, script: Script, language: Language, line: StartLine) -> Self {
        let backend = Rc::new(ScriptedBackend::new(script));
        let news = HeldNews::default();
        let page = Page::open_in(catalogue().0, language, {
            let (start, backend) = (start.clone(), Rc::clone(&backend));
            let news = news.clone();
            move || {
                let handle: Rc<dyn FirstRunBackend> = backend.clone();
                use_context_provider(|| BackendHandle(handle));
                use_context_provider(OffsetHandle::utc);
                use_context_provider(|| news.clone());
                use_context_provider(|| line);
                let model = use_signal(|| start.clone());
                rsx! {
                    NoticesHost { model,
                        Behind {}
                    }
                }
            }
        });
        let mut run = Self {
            page,
            backend,
            news,
        };
        run.page.redraw();
        run
    }

    /// The window with `changes` on screen, the first one ready for an answer.
    fn showing(changes: Vec<OwnChange>) -> Self {
        Self::over(&open_on(changes), Script::all_good())
    }

    /// As [`Run::showing`], before the wait of the answers ended.
    fn waiting(changes: Vec<OwnChange>) -> Self {
        let script = Script {
            pause_ends: false,
            ..Script::all_good()
        };
        Self::over(&open_on(changes), script)
    }

    fn press(&mut self, control: NoticeControl) {
        assert!(self.page.submit(control.form(), &[]), "{control:?}");
        self.page.redraw();
    }

    /// The page says that the password may have changed.
    fn in_doubt(mut self) -> Self {
        let news = self.news.0.get().expect("the page was drawn");
        self.page.change(move || news.tell(true));
        self
    }

    /// The backend changes, and the page draws what follows. Returns what the
    /// window changed.
    fn rewrite(&mut self, change: impl FnOnce(&mut Script)) -> Vec<Mutation> {
        self.backend.rewrite(change);
        let mut edits = self.page.redraw();
        edits.extend(self.page.redraw());
        edits
    }

    fn html(&self) -> String {
        self.page.html()
    }

    /// The answers the backend was given.
    fn answers(&self) -> Vec<Call> {
        let given = |call: &Call| matches!(call, Call::AnswerChange(_, _));
        self.backend.calls().into_iter().filter(given).collect()
    }

    fn offers(&self, control: NoticeControl) -> bool {
        self.page.shows_id(control.form())
    }

    fn covers(&self) -> bool {
        self.page.shows_id(NOTICES_ROOT)
    }
}

/// The window over the page `children`, where a change came that no list held
/// before.
#[component]
pub(crate) fn UnderNews(children: Element) -> Element {
    use_context_provider(|| {
        let handle: Rc<dyn FirstRunBackend> = Rc::new(ScriptedBackend::all_good());
        BackendHandle(handle)
    });
    let model = use_signal(|| open_with(in_account(vec![added(1)])));
    rsx! {
        NoticesHost { model, {children} }
    }
}

/// The window over the page `children`, with the notices of `model`. The answers
/// of a notice can be pressed at once.
#[component]
pub(crate) fn UnderNotices(model: Signal<FirstRun>, children: Element) -> Element {
    use_context_provider(|| {
        let handle: Rc<dyn FirstRunBackend> = Rc::new(ScriptedBackend::all_good());
        BackendHandle(handle)
    });
    rsx! {
        NoticesHost { model, {children} }
    }
}

/// A window with an open account, on a stage that has no part in these tests.
fn open() -> FirstRun {
    let stage = Stage::Unlock(Unlock {
        tier: None,
        state: UnlockState::Opened,
        revealed: false,
    });
    let session = Session::new()
        .tier_set(Tier::PasswordOnly)
        .account_number_set(account_number("0000 0000 0000 0000"));
    FirstRun::at(stage, session)
}

/// As [`open`], with `read` as the last read of the changes.
pub(crate) fn open_with(read: OwnChanges) -> FirstRun {
    let mut model = open();
    let _ = model.apply(Event::Notices(NoticesEvent::Listed(read)));
    model
}

/// As [`open`], with the first of `changes` on screen.
pub(crate) fn open_on(changes: Vec<OwnChange>) -> FirstRun {
    let mut model = open_with(in_account(changes));
    let _ = model.apply(Event::Notices(NoticesEvent::ViewPressed));
    model
}

pub(crate) fn added(number: u64) -> OwnChange {
    own_change(number, &[Kind::DeviceAdded])
}

/// The English of a message, as the page writes it.
fn say(key: Key<NoArgs>) -> String {
    escaped(&english().plain(key).to_string())
}

/// Every kind of change, with its title and its text.
const KINDS: [(Kind, Key<NoArgs>, Key<NoArgs>); 6] = [
    (
        Kind::ThisDeviceRemoved,
        notice::OPEN_DEVICE_REMOVED_TITLE,
        kind::REMOVED_TEXT,
    ),
    (
        Kind::ThisDeviceDisplaced,
        kind::DISPLACED_TITLE,
        kind::DISPLACED_TEXT,
    ),
    (Kind::ObservationFull, kind::FULL_TITLE, kind::FULL_TEXT),
    (Kind::DeviceAdded, kind::ADDED_TITLE, kind::ADDED_TEXT),
    (
        Kind::DeviceAddedAndRemoved,
        kind::ADDED_REMOVED_TITLE,
        kind::ADDED_REMOVED_TEXT,
    ),
    (
        Kind::SiblingRemoved,
        kind::SIBLING_TITLE,
        kind::SIBLING_TEXT,
    ),
];

#[test]
fn each_kind_says_what_happened_what_it_means_and_asks_the_one_question() {
    for (kind, title, text) in KINDS {
        let run = Run::showing(vec![own_change(1, &[kind])]);
        let html = run.html();
        for words in [
            title,
            text,
            seed::LINE,
            seed::HELP_LINK,
            answer::QUESTION,
            answer::NOT_MINE,
            answer::MINE,
            answer::NOTE,
            answer::LATER,
            answer::LATER_NOTE,
            change_text::SEEN,
        ] {
            assert!(html.contains(&say(words)), "{kind:?}: {html}");
        }
        // The one title is the heading, and it takes the focus.
        assert_eq!(html.matches("<h1").count(), 1, "{kind:?}: {html}");
        assert!(html.contains("tabindex=\"-1\""), "{kind:?}: {html}");
        // Only the removal of this device has the icon of a danger.
        let calm = html.contains("gate-alert warn");
        assert_eq!(calm, kind != Kind::ThisDeviceRemoved, "{kind:?}: {html}");
        // A list that is full names no device.
        let named = html.contains(PLANTED_FINGERPRINT);
        assert_eq!(named, kind != Kind::ObservationFull, "{kind:?}: {html}");
    }
}

#[test]
fn a_count_of_devices_says_how_many_and_shows_no_fingerprint() {
    for (count, title) in [
        (1, "1 device was added to your account and removed again"),
        (3, "3 devices were added to your account and removed again"),
    ] {
        let mut part = change_part(Kind::DeviceAddedAndRemoved, 60);
        part.count = Some(count);
        part.fingerprint = None;
        let change = OwnChange::new(OwnChangeId::new(1), vec![part]).expect("one part");
        let html = Run::showing(vec![change]).html();
        assert!(html.contains(title), "{html}");
        assert!(html.contains(&say(kind::ADDED_REMOVED_MANY_TEXT)), "{html}");
        assert!(!html.contains(PLANTED_FINGERPRINT), "{html}");
    }
}

#[test]
fn the_fingerprint_is_whole() {
    let html = Run::showing(vec![added(1)]).html();
    let shown = format!(
        "<span class=\"device-fingerprint\" aria-hidden=\"true\">{PLANTED_FINGERPRINT}</span>"
    );
    assert_eq!(html.matches(&shown).count(), 1, "{html}");
    assert!(html.contains("class=\"for-assistive\""), "{html}");
    // The day and the clock are those of the zone of the device.
    assert!(html.contains("00:01"), "{html}");
}

#[test]
fn the_removal_is_the_heading_and_the_first_part_of_a_change() {
    let kinds = [
        Kind::SiblingRemoved,
        Kind::DeviceAdded,
        Kind::ThisDeviceRemoved,
    ];
    let html = Run::showing(vec![own_change(1, &kinds)]).html();
    let removal = say(notice::OPEN_DEVICE_REMOVED_TITLE);
    let heading = html.split("<h1").nth(1).expect("a heading");
    let heading = heading.split("</h1>").next().expect("its end");
    assert!(heading.contains(&removal), "{html}");
    let place = |title| {
        let part = format!("<h2 class=\"notice-part-title\">{title}</h2>");
        html.find(&part)
            .unwrap_or_else(|| panic!("no part {title}: {html}"))
    };
    assert!(place(removal) < place(say(kind::ADDED_TITLE)));
    assert!(place(say(kind::ADDED_TITLE)) < place(say(kind::SIBLING_TITLE)));
    assert!(html.contains("This change has 3 parts."), "{html}");
    assert!(!html.contains("gate-alert warn"), "{html}");
    // Without the removal the heading is the one of a change of the devices.
    let two = own_change(1, &[Kind::SiblingRemoved, Kind::DeviceAdded]);
    let html = Run::showing(vec![two]).html();
    assert!(html.contains(&say(change_text::TITLE)), "{html}");
}

#[test]
fn every_line_of_a_change_is_in_the_page() {
    // The most parts one read of the account library gives a change.
    const MOST: u64 = 2_046;
    let parts = (0..MOST)
        .map(|number| change_part(Kind::DeviceAdded, number))
        .collect();
    let change = OwnChange::new(OwnChangeId::new(1), parts).expect("parts");
    let run = Run::showing(vec![change]);
    let html = run.html();
    let shown = html.matches("class=\"notice-part\"").count();
    assert_eq!(u64::try_from(shown), Ok(MOST));
    // The keyboard reaches the area that scrolls, and the answers are there.
    assert!(html.contains("class=\"notice-parts\" role=\"group\" tabindex=\"0\""));
    assert!(run.offers(NoticeControl::NotMine) && run.offers(NoticeControl::Mine));
}

#[test]
fn the_answers_stand_in_one_order_and_weight_and_later_is_the_least() {
    let html = Run::showing(vec![added(1)]).html();
    let place = |key| {
        html.find(&format!("{}</button>", say(key)))
            .unwrap_or_else(|| panic!("{html}"))
    };
    assert!(place(answer::NOT_MINE) < place(answer::MINE));
    assert!(place(answer::MINE) < place(answer::LATER));
    for (control, look) in [
        (NoticeControl::NotMine, "button neutral wide"),
        (NoticeControl::Mine, "button neutral wide"),
        (NoticeControl::Later, "button ghost"),
    ] {
        let form = control.form();
        let button = html
            .split("<button")
            .find(|tag| tag.contains(&format!("form=\"{form}\"")))
            .unwrap_or_else(|| panic!("{html}"));
        assert!(button.contains(&format!("class=\"{look}\"")), "{button}");
    }
}

#[test]
fn an_answer_goes_to_the_backend_and_not_mine_leads_to_the_guide() {
    let change = added(7).id();
    let mut mine = Run::showing(vec![added(7)]);
    mine.press(NoticeControl::Mine);
    assert_eq!(
        mine.answers(),
        [Call::AnswerChange(change, OwnAnswer::Mine)]
    );
    assert!(!mine.covers(), "{}", mine.html());

    let mut not_mine = Run::showing(vec![added(7)]);
    not_mine.press(NoticeControl::NotMine);
    let given = [Call::AnswerChange(change, OwnAnswer::NotMine)];
    assert_eq!(not_mine.answers(), given);
    let html = not_mine.html();
    let [saved, title] = [guide::SAVED, guide::TITLE].map(|key| html.find(&escaped(&say(key))));
    assert!(saved.is_some() && saved < title, "{html}");
    assert_guide(&html, StartLine::Program, Language::DEFAULT);
    // The whole guide is there, and it takes nothing: no field for a seed.
    for absent in ["<input", "<textarea", "todo-"] {
        assert!(!html.contains(absent), "{absent}: {html}");
    }
    // It asks nothing and makes no account: one button leads on.
    assert!(!html.contains(&say(answer::QUESTION)), "{html}");
    assert_eq!(html.matches("type=\"submit\"").count(), 1, "{html}");
    not_mine.press(NoticeControl::LeaveGuide);
    assert!(!not_mine.covers());
}

/// The guide after "This was not me" on the system of `start`, in both
/// languages.
fn guide_after_an_answer(start: StartLine) {
    for &language in Language::ALL {
        let asked = open_on(vec![added(7)]);
        let mut run = Run::on_system(&asked, Script::all_good(), language, start);
        run.press(NoticeControl::NotMine);
        assert_guide(&run.html(), start, language);
    }
}

#[test]
fn the_guide_after_an_answer_has_the_line_of_linux() {
    guide_after_an_answer(StartLine::of_system("linux"));
}

#[test]
fn the_guide_after_an_answer_has_the_line_of_macos() {
    guide_after_an_answer(StartLine::of_system("macos"));
}

#[test]
fn decide_later_answers_nothing_and_leaves_the_bar() {
    let mut run = Run::showing(vec![added(1), added(2)]);
    run.press(NoticeControl::Later);
    assert_eq!(run.answers(), []);
    assert!(!run.covers());
    let html = run.html();
    assert!(
        html.contains("2 changes to the devices of your account wait for your answer."),
        "{html}"
    );
    run.press(NoticeControl::View);
    assert!(run.covers());
    // Behind the notice the bar says nothing.
    assert!(
        !run.html().contains("wait for your answer"),
        "{}",
        run.html()
    );
}

#[test]
fn a_press_that_began_in_the_wait_answers_nothing_after_it() {
    let mut run = Run::waiting(vec![added(1)]);
    let html = run.html();
    // The buttons are in their places, and they are buttons of no form.
    for control in [
        NoticeControl::NotMine,
        NoticeControl::Mine,
        NoticeControl::Later,
    ] {
        assert!(!run.offers(control), "{control:?}: {html}");
        assert!(!html.contains(&format!("form=\"{}\"", control.form())));
    }
    assert_eq!(html.matches("aria-disabled=\"true\"").count(), 3, "{html}");
    assert_eq!(html.matches("type=\"button\"").count(), 3, "{html}");
    // The link of the guide has no wait.
    assert!(html.contains(&format!("form=\"{}\"", NoticeControl::Guide.form())));

    let edits = run.rewrite(|script| script.pause_ends = true);
    assert!(run.offers(NoticeControl::Mine), "{}", run.html());
    // The button that can be pressed is a new element: a pointer that went
    // down on the old one and comes up on the new one clicks neither.
    let gone =
        |edit: &Mutation| matches!(edit, Mutation::Remove { .. } | Mutation::ReplaceWith { .. });
    assert!(edits.iter().any(gone), "{edits:?}");
    let made = |id: ElementId| {
        let of =
            |edit: &Mutation| matches!(edit, Mutation::LoadTemplate { id: new, .. } if *new == id);
        edits.iter().any(of)
    };
    let named: Vec<ElementId> = edits
        .iter()
        .filter_map(|edit| match edit {
            Mutation::SetAttribute {
                name: "form",
                value: AttributeValue::Text(_),
                id,
                ..
            } => Some(*id),
            _ => None,
        })
        .collect();
    assert_eq!(named.len(), 3, "{edits:?}");
    assert!(named.into_iter().all(made), "{edits:?}");
    assert_eq!(run.answers(), []);
    run.press(NoticeControl::Mine);
    assert_eq!(run.answers().len(), 1);
}

#[test]
fn an_answer_on_its_way_turns_the_buttons_off_and_says_so() {
    let script = Script {
        answer_change: None,
        ..Script::all_good()
    };
    let mut run = Run::over(&open_on(vec![added(1)]), script);
    run.press(NoticeControl::Mine);
    let html = run.html();
    assert!(html.contains(&say(answer::SAVING)), "{html}");
    assert_eq!(html.matches(" disabled=true").count(), 3, "{html}");
    run.rewrite(|script| script.answer_change = Some(Err(AnswerFault::NotSaved)));
    let html = run.html();
    assert!(!html.contains(&say(answer::SAVING)), "{html}");
    for words in [answer::NOT_SAVED_TITLE, answer::NOT_SAVED_TEXT] {
        assert!(html.contains(&say(words)), "{html}");
    }
    // The heading takes the focus and names the note, so it is read with it.
    assert!(html.contains("aria-describedby=\"notices-note\""), "{html}");
    assert!(html.contains("id=\"notices-note\""), "{html}");
    assert!(html.contains(&say(kind::ADDED_TITLE)), "{html}");
}

#[test]
fn a_change_that_is_not_there_any_more_is_read_again_and_not_answered() {
    let script = Script {
        answer_change: Some(Err(AnswerFault::Gone)),
        own_changes: Some(in_account(vec![own_change(2, &[Kind::SiblingRemoved])])),
        ..Script::all_good()
    };
    let mut run = Run::over(&open_on(vec![added(1)]), script);
    run.press(NoticeControl::Mine);
    assert_eq!(run.backend.count(|call| *call == Call::OwnChanges), 1);
    let html = run.html();
    assert!(html.contains(&say(change_text::CHANGED)), "{html}");
    assert!(html.contains(&say(kind::SIBLING_TITLE)), "{html}");
}

#[test]
fn the_notice_hears_no_key_and_the_page_behind_it_is_inert() {
    let mut run = Run::showing(vec![added(1)]);
    assert_eq!(run.page.listener_count("keydown"), 0);
    let html = run.html();
    assert!(html.contains("class=\"app-page\" inert"), "{html}");
    assert!(html.contains("the page behind"), "{html}");
    run.press(NoticeControl::Mine);
    assert!(!run.html().contains("inert"), "{}", run.html());
    assert_eq!(run.page.inert_set_to_false(), 0);
}

#[test]
fn escape_leaves_the_guide_of_the_link_and_not_the_guide_of_an_answer() {
    let mut run = Run::showing(vec![added(1)]);
    run.press(NoticeControl::Guide);
    let html = run.html();
    assert!(html.contains(&say(guide::TITLE)), "{html}");
    assert!(!html.contains(&say(guide::SAVED)), "{html}");
    run.page
        .send_last("keydown", key_press(dioxus::prelude::Key::Escape));
    run.page.redraw();
    assert!(
        run.html().contains(&say(answer::QUESTION)),
        "{}",
        run.html()
    );
    assert_eq!(run.answers(), []);

    let mut answered = Run::showing(vec![added(1)]);
    answered.press(NoticeControl::NotMine);
    assert!(answered.html().contains(&say(guide::SAVED)));
    assert_eq!(answered.page.listener_count("keydown"), 0);
}

#[test]
fn a_change_that_comes_while_the_app_is_open_puts_one_line_over_the_page() {
    let mut run = Run::over(&open(), Script::all_good());
    // The region of the window is there first, so its words are read out when
    // they come. The bar is no region.
    assert_eq!(regions_of(&run.html()).window, [""]);
    let changes = in_account(vec![added(1)]);
    run.rewrite(|script| script.next_changes.push_back(Some(changes)));
    let html = run.html();
    assert_eq!(regions_of(&html).window, [spoken(&[bar::SPOKEN])]);
    assert!(!bars_of(&html).contains("role="), "{html}");
    assert!(
        html.contains("1 change to the devices of your account waits for your answer."),
        "{html}"
    );
    assert!(html.contains(&say(bar::VIEW)), "{html}");
    assert!(!run.covers() && !html.contains("inert"), "{html}");
    // One button, which shows the change: nothing closes the line.
    assert_eq!(html.matches("<button").count(), 1, "{html}");
}

#[test]
fn changes_that_cannot_be_read_are_said_and_read_again_by_a_press() {
    let mut run = Run::over(&open_with(OwnChanges::NOT_READ), Script::all_good());
    assert!(
        run.html().contains(&say(unreadable::TITLE)),
        "{}",
        run.html()
    );
    run.press(NoticeControl::Retry);
    assert_eq!(run.backend.count(|call| *call == Call::OwnChanges), 1);
    assert!(
        !run.html().contains(&say(unreadable::TITLE)),
        "{}",
        run.html()
    );
}

#[test]
fn a_removed_device_waits_for_no_further_change() {
    let read = OwnChanges {
        this_device: Ok(ThisDevice::Removed),
        changes: Ok(Vec::new()),
    };
    let mut run = Run::over(&open_with(read), Script::all_good());
    let changes = in_account(vec![added(1)]);
    run.rewrite(|script| script.next_changes.push_back(Some(changes)));
    assert!(
        !run.html().contains("waits for your answer"),
        "{}",
        run.html()
    );
}

/// The bars of `html`, whole.
fn bars_of(html: &str) -> &str {
    let (_, rest) = html
        .split_once("<div class=\"notice-bars\">")
        .expect("the bars");
    rest.split("<div class=\"app-page\"")
        .next()
        .unwrap_or_default()
}

/// The texts of `keys` as the region of the window holds them.
fn spoken(keys: &[Key<NoArgs>]) -> String {
    let line = |key: &Key<NoArgs>| format!("<p>{}</p>", say(*key));
    keys.iter().map(line).collect()
}

/// The kind and the texts of each region that is not of the window.
fn waited(regions: &Regions<'_>) -> Vec<(Region, Vec<String>)> {
    let texts = |(kind, region): &(Region, &str)| (*kind, texts_in(region));
    regions.others.iter().map(texts).collect()
}

/// A read whose state of this device failed, with `changes`.
fn state_not_read(changes: Vec<OwnChange>) -> OwnChanges {
    OwnChanges {
        this_device: Err(NotRead),
        changes: Ok(changes),
    }
}

/// Every look of the notices, by name.
fn looks() -> Vec<(&'static str, Run)> {
    let mut later = Run::showing(vec![added(1)]);
    later.press(NoticeControl::Later);
    let mut link = Run::showing(vec![added(1)]);
    link.press(NoticeControl::Guide);
    let mut answered = Run::showing(vec![added(1)]);
    answered.press(NoticeControl::NotMine);
    let failing = Script {
        answer_change: Some(Err(AnswerFault::NotSaved)),
        ..Script::all_good()
    };
    let mut failed = Run::over(&open_on(vec![added(1), added(2)]), failing);
    failed.press(NoticeControl::Mine);
    let saving = Script {
        answer_change: None,
        ..Script::all_good()
    };
    let mut saving = Run::over(&open_on(vec![added(1)]), saving);
    saving.press(NoticeControl::Mine);
    let gone = Script {
        answer_change: Some(Err(AnswerFault::Gone)),
        own_changes: None,
        ..Script::all_good()
    };
    let mut reading = Run::over(&open_on(vec![added(1)]), gone);
    reading.press(NoticeControl::Mine);
    let reported = |reads: Vec<OwnChanges>| {
        let mut run = Run::over(&open(), Script::all_good());
        for read in reads {
            run.rewrite(|script| script.next_changes.push_back(Some(read)));
        }
        run
    };
    let kinds = [Kind::DeviceAdded, Kind::ThisDeviceRemoved];
    vec![
        ("one part", Run::showing(vec![added(1)])),
        ("parts", Run::showing(vec![own_change(1, &kinds)])),
        ("waiting", Run::waiting(vec![added(1), added(2)])),
        ("saving", saving),
        ("failed", failed),
        ("bar", later),
        ("guide of the link", link),
        ("guide of an answer", answered),
        (
            "not read",
            Run::over(&open_with(OwnChanges::NOT_READ), Script::all_good()),
        ),
        ("a change came", reported(vec![in_account(vec![added(1)])])),
        (
            "two changes came",
            reported(vec![
                in_account(vec![added(1)]),
                in_account(vec![added(1), added(2)]),
            ]),
        ),
        ("state not read", reported(vec![state_not_read(Vec::new())])),
        (
            "a change and a fault",
            reported(vec![state_not_read(vec![added(1)])]),
        ),
        ("read again after an answer", reading),
        (
            "a password in doubt",
            Run::over(&open(), Script::all_good()).in_doubt(),
        ),
        (
            "a password in doubt under a notice",
            Run::showing(vec![added(1)]).in_doubt(),
        ),
        (
            "a change, a fault and a password in doubt",
            reported(vec![state_not_read(vec![added(1)])]).in_doubt(),
        ),
    ]
}

/// What the look `name` reads aloud: the texts of the window and, over the card
/// of a change, the one text of its region.
fn said_in(name: &str) -> (&'static [Key<NoArgs>], Option<&'static [Key<NoArgs>]>) {
    match name {
        "one part" | "parts" | "waiting" | "failed" | "a password in doubt under a notice" => {
            (&[], Some(&[]))
        }
        "a password in doubt" => (&[end::UNSURE_TITLE], None),
        "a change, a fault and a password in doubt" => {
            (&[bar::SPOKEN, state::TITLE, end::UNSURE_TITLE], None)
        }
        "saving" => (&[], Some(&[answer::SAVING])),
        "read again after an answer" => (&[], Some(&[unreadable::READING])),
        "bar" | "guide of the link" | "guide of an answer" => (&[], None),
        "not read" => (&[unreadable::TITLE], None),
        "a change came" | "two changes came" => (&[bar::SPOKEN], None),
        "state not read" => (&[state::TITLE], None),
        "a change and a fault" => (&[bar::SPOKEN, state::TITLE], None),
        other => panic!("what does {other} say?"),
    }
}

#[test]
fn the_window_reads_only_constant_words_aloud_and_the_bars_none() {
    for (name, run) in looks() {
        let html = run.html();
        let regions = regions_of(&html);
        let (window, card) = said_in(name);
        assert_eq!(regions.window, [spoken(window)], "{name}: {html}");
        let card: Vec<_> = card
            .iter()
            .map(|keys| (Region::Doing, keys.iter().map(|key| say(*key)).collect()))
            .collect();
        assert_eq!(waited(&regions), card, "{name}: {html}");
        assert!(regions.copy_lines.is_empty(), "{name}: {html}");
        let read = regions.others.iter().map(|(_, region)| *region);
        for region in read.chain(regions.window.iter().copied()) {
            assert_only_texts(region);
            for text in texts_in(region) {
                assert!(
                    !text.contains(|c: char| c.is_ascii_digit()),
                    "{name}: {text}"
                );
            }
        }
        if run.covers() {
            assert_eq!(regions.window, [""], "{name}: {html}");
        }
        assert!(!bars_of(&html).contains("role="), "{name}: {html}");
    }
}

#[test]
fn the_bars_hold_their_number_and_their_button() {
    let one = "1 change to the devices of your account waits for your answer.";
    let two = "2 changes to the devices of your account wait for your answer.";
    let state = say(state::TITLE);
    let list = say(unreadable::TITLE);
    let (view, retry) = (NoticeControl::View.form(), NoticeControl::Retry.form());
    for (name, run) in looks() {
        let expected: &[(&str, &str)] = match name {
            "bar" | "a change came" => &[(one, view)],
            "two changes came" => &[(two, view)],
            "not read" => &[(&list, retry)],
            "state not read" => &[(&state, retry)],
            "a change and a fault" | "a change, a fault and a password in doubt" => {
                &[(one, view), (&state, retry)]
            }
            _ => &[],
        };
        let html = run.html();
        let bars = bars_of(&html);
        assert_eq!(bars.matches("<button").count(), expected.len(), "{name}");
        for (text, form) in expected {
            let said = format!("<p class=\"notice-bar-text\">{text}</p>");
            assert!(bars.contains(&said), "{name}: {bars}");
            assert!(bars.contains(&format!("form=\"{form}\"")), "{name}: {bars}");
        }
    }
}

#[test]
fn the_words_that_are_read_aloud_name_the_button_as_it_is() {
    for language in [Language::ENGLISH, Language::SPANISH] {
        let words = english().in_language(language);
        let button = words.plain(bar::VIEW).to_string();
        let said = words.plain(bar::SPOKEN).to_string();
        assert!(said.contains(&button), "{said}");
    }
}

#[test]
fn the_words_of_a_change_are_a_new_element_and_a_second_change_touches_only_the_bar() {
    let mut run = Run::over(&open(), Script::all_good());
    let report = |run: &mut Run, changes: Vec<OwnChange>| {
        let read = in_account(changes);
        run.rewrite(|script| script.next_changes.push_back(Some(read)))
    };
    let edits = report(&mut run, vec![added(1)]);
    assert_eq!(regions_of(&run.html()).window, [spoken(&[bar::SPOKEN])]);
    let words = english().plain(bar::SPOKEN).to_string();
    let made = |edit: &&Mutation| matches!(edit, Mutation::CreateTextNode { value, .. } if *value == words);
    assert_eq!(edits.iter().filter(made).count(), 1, "{edits:?}");
    // The empty places of the words and of the bar are filled, and nothing that
    // was in the page goes: the region is the one that was there.
    let filled = |edit: &&Mutation| matches!(edit, Mutation::ReplaceWith { .. });
    assert_eq!(edits.iter().filter(filled).count(), 2, "{edits:?}");
    let gone = |edit: &Mutation| matches!(edit, Mutation::Remove { .. });
    assert!(!edits.iter().any(gone), "{edits:?}");

    let edits = report(&mut run, vec![added(1), added(2)]);
    let [Mutation::SetText { value, .. }] = &edits[..] else {
        panic!("more than the text of the bar changed: {edits:?}");
    };
    assert_eq!(
        value,
        "2 changes to the devices of your account wait for your answer."
    );
    assert_eq!(regions_of(&run.html()).window, [spoken(&[bar::SPOKEN])]);
}

#[test]
fn every_class_of_a_notice_has_a_rule_and_none_takes_anything_from_outside() {
    let sheet = ASSETS
        .iter()
        .find(|asset| asset.path == STYLESHEET_PATH)
        .map(|asset| std::str::from_utf8(asset.bytes).expect("the sheet is text"))
        .expect("the sheet is an asset");
    let sheet = without_comments(sheet);
    for (name, run) in looks() {
        let html = run.html();
        for class in classes_of(&html) {
            assert!(has_rule_for(&sheet, &class), "{name}: no rule for .{class}");
        }
        assert_takes_nothing_from_outside(&html);
        // The banner of the window stays over a notice.
        if run.covers() {
            assert!(html.contains("Development build"), "{name}");
            assert!(
                html.contains("No hardware or system key store protects this account"),
                "{name}"
            );
        }
    }
}

#[test]
fn every_button_of_a_notice_names_a_form_of_the_page() {
    for (name, run) in looks() {
        let html = run.html();
        for form in html
            .split(" form=\"")
            .skip(1)
            .filter_map(|rest| rest.split('"').next())
        {
            assert!(run.page.shows_id(form), "{name}: no form {form}");
        }
    }
    let forms: std::collections::BTreeSet<_> =
        NoticeControl::ALL.iter().map(|one| one.form()).collect();
    assert_eq!(forms.len(), NoticeControl::ALL.len());
}

#[test]
fn a_notice_is_drawn_in_the_language_of_the_page() {
    let start = open_on(vec![added(1)]);
    let html = Run::in_language(&start, Script::all_good(), Language::SPANISH).html();
    let words = english().in_language(Language::SPANISH);
    for key in [kind::ADDED_TITLE, seed::LINE, answer::NOT_MINE] {
        assert!(
            html.contains(&escaped(&words.plain(key).to_string())),
            "{html}"
        );
    }
}

#[test]
fn a_displacement_is_the_heading_and_the_first_part_of_a_change() {
    let kinds = [
        Kind::SiblingRemoved,
        Kind::DeviceAdded,
        Kind::ThisDeviceDisplaced,
    ];
    let html = Run::showing(vec![own_change(1, &kinds)]).html();
    let title = say(kind::DISPLACED_TITLE);
    let heading = html.split("<h1").nth(1).expect("a heading");
    let heading = heading.split("</h1>").next().expect("its end");
    assert!(heading.contains(&title), "{html}");
    assert!(heading.contains("gate-alert warn"), "{html}");
    let first = html.split("<h2 class=\"notice-part-title\">").nth(1);
    assert!(first.is_some_and(|part| part.starts_with(&title)), "{html}");
}

#[test]
fn the_answers_wait_longer_than_a_usual_double_click() {
    assert_eq!(ANSWER_WAIT, Duration::from_millis(700));
    let mut run = Run::showing(vec![added(1), added(2)]);
    assert_eq!(run.backend.pauses(), [ANSWER_WAIT]);
    // The next change waits as long again.
    run.press(NoticeControl::Mine);
    run.page.redraw();
    assert_eq!(run.backend.pauses(), [ANSWER_WAIT; 2]);
}

/// The elements that `edits` made and that take the focus when they appear.
fn focused_by(edits: &[Mutation]) -> Vec<ElementId> {
    edits
        .iter()
        .filter_map(|edit| match edit {
            Mutation::SetAttribute {
                name: "autofocus",
                value: AttributeValue::Bool(true),
                id,
                ..
            } => Some(*id),
            _ => None,
        })
        .collect()
}

#[test]
fn the_heading_takes_the_focus_each_time_a_change_is_drawn() {
    let html = Run::showing(vec![added(1)]).html();
    let heading = html.split("<h1").nth(1).expect("a heading");
    let heading = heading.split('>').next().expect("its attributes");
    assert!(heading.contains("autofocus=true"), "{heading}");
    // The next change, and the same one after an answer that was not saved,
    // come with a heading of their own: an element that stayed would not take
    // the focus again.
    for stored in [Ok(()), Err(AnswerFault::NotSaved)] {
        let script = Script {
            answer_change: None,
            ..Script::all_good()
        };
        let mut run = Run::over(&open_on(vec![added(1), added(2)]), script);
        run.press(NoticeControl::Mine);
        let edits = run.rewrite(|script| script.answer_change = Some(stored));
        assert_eq!(focused_by(&edits).len(), 1, "{stored:?}: {edits:?}");
    }
}

#[test]
fn the_line_at_the_top_says_which_of_the_two_reads_failed() {
    for (this_device, changes, title, other) in [
        (
            Err(NotRead),
            Ok(Vec::new()),
            state::TITLE,
            unreadable::TITLE,
        ),
        (
            Ok(ThisDevice::InAccount),
            Err(NotRead),
            unreadable::TITLE,
            state::TITLE,
        ),
    ] {
        let read = OwnChanges {
            this_device,
            changes,
        };
        let html = Run::over(&open_with(read), Script::all_good()).html();
        assert!(html.contains(&say(title)), "{html}");
        assert!(!html.contains(&say(other)), "{html}");
        assert!(html.contains("form=\"notices-retry\""), "{html}");
    }
}

/// The title of the dialog asks for the focus.
const DIALOG_TITLE_ASKS: &str =
    "<h2 class=\"dialog-title\" id=\"dialog-title\" tabindex=\"-1\" autofocus=true>";

#[test]
fn a_dialog_under_a_notice_takes_the_focus_each_time_the_notice_leaves() {
    let start = open_on(vec![added(1)]);
    let mut page = Page::open(move || {
        use_context_provider(|| {
            let handle: Rc<dyn FirstRunBackend> = Rc::new(ScriptedBackend::all_good());
            BackendHandle(handle)
        });
        use_context_provider(OffsetHandle::utc);
        let start = start.clone();
        let model = use_signal(move || start);
        rsx! {
            NoticesHost { model,
                Dialog {
                    title: msg("Question"),
                    backdrop: Backdrop::SeeThrough,
                    dismiss: "close",
                    on_escape: |()| {},
                    actions: rsx! {},
                    p { "body" }
                }
            }
        }
    });
    page.redraw();
    for _ in 0..2 {
        assert!(page.shows_id(NOTICES_ROOT), "{}", page.html());
        assert!(page.submit(NoticeControl::Later.form(), &[]));
        assert!(!page.shows_id(NOTICES_ROOT), "{}", page.html());
        // The page script looks once at each batch: the title is new in the
        // batch that makes the page usable again.
        assert_eq!(focused_by(page.last_changes()).len(), 1);
        assert!(page.last_changes().iter().any(|edit| matches!(
            edit,
            Mutation::SetAttribute {
                name: "inert",
                value: AttributeValue::None,
                ..
            }
        )));
        assert!(page.html().contains(DIALOG_TITLE_ASKS), "{}", page.html());
        // "View now" puts the notice over it again, and the heading of the
        // notice is the one new element that asks.
        assert!(page.submit(NoticeControl::View.form(), &[]));
        assert_eq!(focused_by(page.last_changes()).len(), 1);
        page.redraw();
    }
}
