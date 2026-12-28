// SPDX-License-Identifier: AGPL-3.0-only
//! The window: its constants, the closed list of files the page may load, and
//! the root that links the three style sheets.

use std::collections::BTreeSet;
use std::rc::Rc;

use dioxus::prelude::*;

use super::{
    ASSETS, AppBody, CODE_FONT_PATH, FONTS_PATH, RefusalHandle, RefusalRoot, Root, STYLESHEET_PATH,
    StyleSheets, TOKENS_PATH, UI_FONT_PATH, WINDOW_BACKGROUND, WINDOW_MIN_SIZE, WINDOW_SIZE,
    config, window,
};
use crate::components::logo::LOGO_PATH;
use crate::components::texts::StartLanguage;
use crate::model::first_run::{FirstRun, Ready, ReadyFor, ReadyPhase, Session, Stage};
use crate::port::chat::{ChatBackend, ChatEvent, LinkState};
use crate::port::deletion::{DeletionEnd, DeletionFault};
use crate::port::doubles::chat::{ChatCall, ChatDouble, Waits};
use crate::port::doubles::{
    Call, PLANTED_FINGERPRINT, Script, ScriptedBackend, account_number, held, in_account,
    node_address, own_change, saved_node,
};
use crate::port::first_run::{
    AccountNode, FirstRunBackend, ProfileStart, Tier, UnlockAnswer, Unlocked,
};
use crate::port::notices::{NotRead, OwnChange, OwnChangeKind, OwnChanges, ThisDevice, Unread};
use crate::port::username::TypedName;
use crate::screens::first_run::BackendHandle;
use crate::screens::shell::card_column::CopyKeys;
use crate::screens::shell::handlers::ShellControl;
use crate::screens::shell::{ChatHandle, OffsetHandle};
use crate::start_refusal::RefusalNotice;
use crate::test_probes::{
    Page, catalogue, classes_of, english, has_rule_for, regions_of, render, without_comments,
};
use crate::text::{Key, Language, NoArgs, Texts};

mod saved_nodes;

/// The root as the window draws it, over a scripted backend in the place of
/// the account library: the root takes its backend from the context.
fn root() -> Element {
    use_context_provider(|| {
        let backend: Rc<dyn FirstRunBackend> = Rc::new(ScriptedBackend::all_good());
        BackendHandle(backend)
    });
    rsx! {
        Root {}
    }
}

fn asset(path: &str) -> &'static [u8] {
    ASSETS
        .iter()
        .find(|asset| asset.path == path)
        .map_or_else(|| panic!("{path} is not in the list"), |asset| asset.bytes)
}

fn text(path: &str) -> &'static str {
    std::str::from_utf8(asset(path)).expect("a style sheet is UTF-8 text")
}

/// The names a style sheet defines as custom properties (`--name:`).
fn defined_tokens(css: &str) -> BTreeSet<&str> {
    css.lines()
        .filter_map(|line| line.trim().strip_prefix("--"))
        .filter_map(|line| line.split_once(':'))
        .map(|(name, _)| name)
        .collect()
}

/// The names a style sheet reads with `var(--name)`.
fn used_tokens(css: &str) -> BTreeSet<&str> {
    css.split("var(--")
        .skip(1)
        .filter_map(|rest| rest.split([')', ',']).next())
        .collect()
}

#[test]
fn the_window_title_is_the_name_of_the_app() {
    assert_eq!(window(&english()).window.title, "Pigeon Swarm");
}

#[test]
fn the_window_title_takes_no_value() {
    // The title is the message `common-window-title`, a key that takes no
    // value, so no name and no text of a person can reach the title.
    let title: Key<NoArgs> = crate::text::common::window::TITLE;
    assert_eq!(english().plain(title), "Pigeon Swarm");
}

#[test]
fn the_window_opens_at_the_frame_size_of_the_design() {
    assert_eq!(WINDOW_SIZE, (1440.0, 900.0));
}

#[test]
fn the_smallest_window_is_the_one_the_design_names() {
    assert_eq!(WINDOW_MIN_SIZE, (960.0, 640.0));
}

#[test]
fn the_configuration_is_built_from_the_constants() {
    // `Config` keeps its fields to itself; that it builds is what a test can see.
    drop(config(&english()));
}

#[test]
fn the_window_is_kept_out_of_screen_captures_and_has_the_title_of_the_app() {
    let attributes = window(&english()).window;
    assert!(attributes.content_protection, "capture protection");
    assert_eq!(attributes.title, "Pigeon Swarm");
    assert!(!attributes.always_on_top);
    assert!(
        attributes.decorations,
        "the menu bar with the Edit menu needs decorations"
    );
    assert_eq!(
        attributes.inner_size,
        Some(dioxus_desktop::LogicalSize::new(WINDOW_SIZE.0, WINDOW_SIZE.1).into())
    );
    let smallest = dioxus_desktop::WindowBuilder::new().with_min_inner_size(
        dioxus_desktop::LogicalSize::new(WINDOW_MIN_SIZE.0, WINDOW_MIN_SIZE.1),
    );
    assert_eq!(
        attributes.inner_size_constraints,
        smallest.window.inner_size_constraints
    );
}

#[test]
fn the_launch_configuration_opens_that_window() {
    let launched = config(&english());
    let attributes = launched.window_attributes();
    assert!(attributes.content_protection, "capture protection");
    assert_eq!(attributes.title, "Pigeon Swarm");
    assert!(!attributes.always_on_top);
    assert_eq!(attributes.inner_size, window(&english()).window.inner_size);
}

/// The words of the menu bar in `language`, as the launch configuration holds
/// them: the two titles, then the items from the top.
fn menu_words(language: Language) -> Vec<String> {
    let catalogue = Rc::new(crate::text::load().expect("the messages parse"));
    let launched = config(&Texts::new(catalogue, language));
    let words = launched.menu_texts().clone();
    vec![
        words.window,
        words.edit,
        words.fullscreen,
        words.hide,
        words.hide_others,
        words.show_all,
        words.maximize,
        words.minimize,
        words.close_window,
        words.quit,
        words.undo,
        words.redo,
        words.cut,
        words.copy,
        words.paste,
        words.select_all,
    ]
}

#[test]
fn the_menu_bar_is_in_english_when_the_app_is() {
    assert_eq!(
        menu_words(Language::DEFAULT),
        [
            "Window",
            "Edit",
            "Toggle Full Screen",
            "Hide Pigeon Swarm",
            "Hide Others",
            "Show All",
            "Zoom",
            "Minimize",
            "Close Window",
            "Quit Pigeon Swarm",
            "Undo",
            "Redo",
            "Cut",
            "Copy",
            "Paste",
            "Select All",
        ]
    );
}

#[test]
fn the_menu_bar_is_in_spanish_when_the_app_is() {
    assert_eq!(
        menu_words(Language::SPANISH),
        [
            "Ventana",
            "Edición",
            "Pantalla completa",
            "Ocultar Pigeon Swarm",
            "Ocultar otros",
            "Mostrar todo",
            "Zoom",
            "Minimizar",
            "Cerrar ventana",
            "Salir de Pigeon Swarm",
            "Deshacer",
            "Rehacer",
            "Cortar",
            "Copiar",
            "Pegar",
            "Seleccionar todo",
        ]
    );
}

#[test]
fn the_page_may_load_six_files_and_no_other() {
    let paths: Vec<_> = ASSETS.iter().map(|asset| asset.path).collect();
    assert_eq!(
        paths,
        [
            TOKENS_PATH,
            FONTS_PATH,
            STYLESHEET_PATH,
            LOGO_PATH,
            UI_FONT_PATH,
            CODE_FONT_PATH
        ]
    );
    assert_eq!(
        paths,
        [
            "/tokens.css",
            "/fonts.css",
            "/app.css",
            "/logo.png",
            "/fonts/InterVariable.ttf",
            "/fonts/LiberationMono-Regular.ttf"
        ]
    );
}

#[test]
fn each_file_is_answered_with_its_content_type() {
    let types: Vec<_> = ASSETS.iter().map(|asset| asset.content_type).collect();
    assert_eq!(
        types,
        [
            "text/css; charset=utf-8",
            "text/css; charset=utf-8",
            "text/css; charset=utf-8",
            "image/png",
            "font/ttf",
            "font/ttf"
        ]
    );
}

#[test]
fn the_logo_is_a_png_picture() {
    let logo = asset(LOGO_PATH);
    assert!(logo.starts_with(b"\x89PNG\r\n\x1a\n"));
}

#[test]
fn each_font_is_a_truetype_file() {
    for path in [UI_FONT_PATH, CODE_FONT_PATH] {
        assert!(asset(path).starts_with(&[0, 1, 0, 0]), "{path}");
    }
}

/// The paths a style sheet names inside `url("...")`.
fn urls_of(css: &str) -> Vec<&str> {
    css.split("url(\"")
        .skip(1)
        .filter_map(|rest| rest.split('"').next())
        .collect()
}

#[test]
fn the_font_sheet_names_the_two_fonts_of_the_list_and_nothing_else() {
    let css = without_comments(text(FONTS_PATH));
    assert_eq!(urls_of(&css), [UI_FONT_PATH, CODE_FONT_PATH]);
    assert_eq!(css.matches("url(").count(), 2, "{css}");
    for forbidden in ["@import", "http:", "https:", "//", "data:"] {
        assert!(!css.contains(forbidden), "{forbidden:?} in the font sheet");
    }
}

#[test]
fn the_two_font_tokens_name_a_face_the_font_sheet_declares_first() {
    let sheet = text(STYLESHEET_PATH);
    let fonts = text(FONTS_PATH);
    for (token, family) in [("--font-ui", "Inter"), ("--font-code", "Liberation Mono")] {
        let value = sheet
            .lines()
            .find_map(|line| line.trim().strip_prefix(token)?.strip_prefix(": "))
            .unwrap_or_else(|| panic!("{token} is not defined"));
        assert!(value.starts_with(&format!("\"{family}\", ")), "{value}");
        assert!(
            fonts.contains(&format!("font-family: \"{family}\";")),
            "{family} is not declared"
        );
    }
}

#[test]
fn the_tokens_start_with_the_licence_line_and_the_root_block() {
    let tokens = text(TOKENS_PATH);
    // REUSE-IgnoreStart: the expected first line, not this file's licence.
    assert!(
        tokens.starts_with("/* SPDX-License-Identifier: AGPL-3.0-only */\n:root {\n  --bg-rail: "),
        "{tokens}"
    );
    // REUSE-IgnoreEnd
    assert!(tokens.ends_with("  --radius-pill: 999px;\n}\n"), "{tokens}");
}

#[test]
fn the_token_sheet_and_the_app_sheet_load_nothing() {
    for path in [TOKENS_PATH, STYLESHEET_PATH] {
        let css = without_comments(text(path));
        for forbidden in ["url(", "@import", "@font-face", "http:", "https:", "//"] {
            assert!(!css.contains(forbidden), "{forbidden:?} in {path}");
        }
    }
}

#[test]
fn the_style_sheet_holds_no_colour_of_its_own() {
    let css = without_comments(text(STYLESHEET_PATH));
    for forbidden in ["#", "rgb(", "rgba(", "hsl(", "hsla("] {
        assert!(!css.contains(forbidden), "{forbidden:?} in the style sheet");
    }
}

#[test]
fn every_token_the_style_sheet_reads_is_defined() {
    let tokens = text(TOKENS_PATH);
    let sheet = without_comments(text(STYLESHEET_PATH));
    let mut defined = defined_tokens(tokens);
    defined.extend(defined_tokens(&sheet));
    let used = used_tokens(&sheet);
    assert!(used.len() > 20, "{used:?}");
    for token in used {
        assert!(
            defined.contains(token),
            "--{token} is read and never defined"
        );
    }
}

#[test]
fn the_window_background_is_the_rail_colour_of_the_tokens() {
    let tokens = text(TOKENS_PATH);
    let rail = tokens
        .lines()
        .find_map(|line| line.trim().strip_prefix("--bg-rail: #"))
        .and_then(|value| value.strip_suffix(';'))
        .expect("the token --bg-rail as a six-digit colour");
    let channel = |at: usize| u8::from_str_radix(&rail[at..at + 2], 16).expect("two hex digits");
    assert_eq!(rail.len(), 6, "{rail}");
    assert_eq!(WINDOW_BACKGROUND, (channel(0), channel(2), channel(4), 255));
}

#[test]
fn the_root_links_the_tokens_then_the_fonts_and_then_the_style_sheet() {
    let html = render(StyleSheets);
    assert_eq!(
        html,
        "<link rel=\"stylesheet\" href=\"/tokens.css\"/><link rel=\"stylesheet\" href=\"/fonts.css\"/><link rel=\"stylesheet\" href=\"/app.css\"/>"
    );
}

#[test]
fn the_root_starts_with_the_three_style_sheets() {
    let html = render(root);
    assert!(
        html.starts_with(
            "<link rel=\"stylesheet\" href=\"/tokens.css\"/><link rel=\"stylesheet\" href=\"/fonts.css\"/><link rel=\"stylesheet\" href=\"/app.css\"/><div lang=\"en\"><div class=\"app\"><div class=\"window-news for-assistive\" role=\"status\"></div><div class=\"notice-bars\"></div><div class=\"app-page\"><div id=\"first-run\" class=\"flow\"><div class=\"top-row\"><p class=\"dev-notice\""
        ),
        "{html}"
    );
}

#[test]
fn everything_the_root_asks_the_page_to_load_is_in_the_list() {
    let html = render(root);
    let mut asked = Vec::new();
    for attribute in ["href=\"", "src=\""] {
        asked.extend(
            html.split(attribute)
                .skip(1)
                .filter_map(|rest| rest.split('"').next()),
        );
    }
    assert_eq!(asked, [TOKENS_PATH, FONTS_PATH, STYLESHEET_PATH, LOGO_PATH]);
}

#[test]
fn every_class_the_root_draws_has_a_rule_in_the_style_sheet() {
    let sheet = without_comments(text(STYLESHEET_PATH));
    let classes = classes_of(&render(root));
    assert!(classes.len() > 10, "{classes:?}");
    for class in classes {
        assert!(has_rule_for(&sheet, &class), "no rule for .{class}");
    }
}

#[test]
fn the_root_listens_for_submit_and_for_the_two_guards_of_the_seed() {
    // Copy and Cut carry no data; the flow stops them while a seed is shown.
    let page = Page::open(root);
    assert_eq!(
        page.listener_kinds().into_iter().collect::<Vec<_>>(),
        ["copy", "cut", "submit"]
    );
}

#[test]
fn dropping_the_page_releases_the_backend() {
    // The runtime copy drops the page when the window closes and when the event loop ends (quit),
    // and the real backend waits for its worker when it is dropped: an open account is closed.
    let backend = Rc::new(ScriptedBackend::all_good());
    let watch = Rc::downgrade(&backend);
    let handle = BackendHandle(backend);
    let mut page = VirtualDom::new(Root)
        .with_root_context(handle)
        .with_root_context(catalogue());
    page.rebuild_in_place();
    assert!(watch.upgrade().is_some());
    drop(page);
    assert!(watch.upgrade().is_none(), "the page kept the backend alive");
}

/// The body of the app over `stage`, in a page with both backends.
fn body_at(stage: Stage, chat: Rc<ChatDouble>) -> Page {
    Page::open(move || {
        use_context_provider(|| {
            let backend: Rc<dyn FirstRunBackend> = Rc::new(ScriptedBackend::all_good());
            BackendHandle(backend)
        });
        let port: Rc<dyn ChatBackend> = chat.clone();
        use_context_provider(|| ChatHandle(port));
        use_context_provider(OffsetHandle::utc);
        use_context_provider(|| CopyKeys::Control);
        let model = use_signal(|| FirstRun::at(stage.clone(), full_session()));
        rsx! {
            AppBody { model }
        }
    })
}

/// The session at the end of the first run.
fn full_session() -> Session {
    Session::new()
        .node_set(node_address("/ip4/127.0.0.1/tcp/1/p2p/node-of-a-test"))
        .tier_set(Tier::PasswordOnly)
        .account_number_set(account_number("3MY6 0AH1 K2P9 ZZ7Q"))
        .typed_username_set(TypedName::new("typed.first".to_owned()))
}

/// The last screen of the first run, at `phase`.
fn ready(phase: ReadyPhase) -> Stage {
    Stage::Ready(Ready {
        node: node_address("/ip4/127.0.0.1/tcp/1/p2p/node-of-a-test"),
        tier: Tier::PasswordOnly,
        account_number: account_number("3MY6 0AH1 K2P9 ZZ7Q"),
        username: None,
        account: ReadyFor::NewAccount,
        phase,
    })
}

#[test]
fn the_first_run_shows_until_the_app_holds_the_account() {
    for phase in [ReadyPhase::Shown, ReadyPhase::Opening] {
        let chat = Rc::new(ChatDouble::opened());
        let mut page = body_at(ready(phase), Rc::clone(&chat));
        page.redraw();
        let html = page.html();
        assert!(html.contains("id=\"first-run\""), "{html}");
        assert!(!html.contains("id=\"shell\""), "{html}");
        assert_eq!(
            chat.calls(),
            [],
            "the shell is not drawn, so the chat port is not used"
        );
    }
}

#[test]
fn the_username_typed_in_the_first_run_is_offered_on_its_page_and_a_lock_forgets_it() {
    let chat = Rc::new(ChatDouble::opened());
    chat.rewrite(|script| {
        script.username = Ok(None);
        if let Ok(report) = script.start.as_mut() {
            report.me.username = None;
        }
    });
    let mut page = body_at(ready(ReadyPhase::Opened), Rc::clone(&chat));
    page.redraw();
    assert!(!page.html().contains("typed.first"), "{}", page.html());
    let way = ShellControl::PublishUsername.form().unwrap_or_default();
    assert!(page.submit(way, &[]));
    page.redraw();
    let html = page.html();
    assert!(html.contains("value=\"typed.first\""), "{html}");

    assert!(page.submit("shell-settings-back", &[]));
    page.redraw();
    assert!(page.submit("shell-lock", &[]));
    page.redraw();
    let html = page.html();
    assert!(!html.contains("id=\"shell\""), "{html}");
    assert!(!html.contains("typed.first"), "{html}");
}

#[test]
fn once_the_app_holds_the_account_the_shell_shows_and_opens_it() {
    let chat = Rc::new(ChatDouble::opened());
    let mut page = body_at(ready(ReadyPhase::Opened), Rc::clone(&chat));
    page.redraw();
    let html = page.html();
    assert!(html.contains("id=\"shell\""), "{html}");
    assert!(!html.contains("id=\"first-run\""), "{html}");
    assert!(chat.calls().contains(&ChatCall::Start));
    assert!(html.contains("<bdi>Sam Rivera</bdi>"), "{html}");
    // The banner of the protection of this device stays on the shell.
    assert!(
        html.contains("No hardware or system key store protects this account"),
        "{html}"
    );
}

#[test]
fn dropping_the_page_releases_the_chat_backend_too() {
    let chat = ChatDouble::opened();
    let record = chat.drop_record();
    let first_run = BackendHandle(Rc::new(ScriptedBackend::all_good()));
    let port: Rc<dyn ChatBackend> = Rc::new(chat);
    let mut page = VirtualDom::new(Root)
        .with_root_context(first_run)
        .with_root_context(ChatHandle(port))
        .with_root_context(OffsetHandle::utc())
        .with_root_context(catalogue());
    page.rebuild_in_place();
    assert!(!record.dropped.get());
    drop(page);
    assert!(record.dropped.get(), "the page kept the chat backend alive");
}

#[test]
fn open_pigeon_swarm_hands_the_account_over_and_the_shell_takes_the_window() {
    let first_run = Rc::new(ScriptedBackend::all_good());
    let chat = Rc::new(ChatDouble::opened());
    let mut page = Page::open({
        let (first_run, chat) = (Rc::clone(&first_run), Rc::clone(&chat));
        move || {
            let backend: Rc<dyn FirstRunBackend> = first_run.clone();
            use_context_provider(|| BackendHandle(backend));
            let port: Rc<dyn ChatBackend> = chat.clone();
            use_context_provider(|| ChatHandle(port));
            use_context_provider(OffsetHandle::utc);
            let model = use_signal(|| FirstRun::at(ready(ReadyPhase::Shown), full_session()));
            rsx! {
                AppBody { model }
            }
        }
    });
    assert!(page.html().contains("id=\"first-run\""));
    assert_eq!(chat.calls(), []);
    assert!(page.submit("ready-open", &[]));
    page.redraw();
    let html = page.html();
    assert!(html.contains("id=\"shell\""), "{html}");
    assert!(!html.contains("id=\"first-run\""), "{html}");
    assert_eq!(first_run.calls(), [Call::OpenApp]);
    assert!(chat.calls().contains(&ChatCall::Start));
    assert!(html.contains("<bdi>Sam Rivera</bdi>"), "{html}");
}

#[test]
fn the_account_page_of_the_shell_shows_the_number_the_first_run_made() {
    let mut page = body_at(ready(ReadyPhase::Opened), Rc::new(ChatDouble::opened()));
    page.redraw();
    assert!(page.submit("shell-user-settings", &[]));
    page.redraw();
    assert!(page.submit("shell-page-account", &[]));
    page.redraw();
    let html = page.html();
    assert!(html.contains("3MY6 0AH1 K2P9 ZZ7Q"), "{html}");
    assert!(!html.contains("not available"), "{html}");
}

/// The root over a first-run backend that answers the start check with
/// `start`, with a chat double behind it.
fn root_over(start: ProfileStart) -> (Page, Rc<ScriptedBackend>) {
    let (page, first_run, _) = root_over_with_chat(start);
    (page, first_run)
}

/// As [`root_over`], and the chat double the shell will use.
fn root_over_with_chat(start: ProfileStart) -> (Page, Rc<ScriptedBackend>, Rc<ChatDouble>) {
    let first_run = Rc::new(ScriptedBackend::new(Script {
        start,
        ..Script::all_good()
    }));
    let chat = Rc::new(ChatDouble::opened());
    let page = Page::open({
        let (first_run, chat) = (Rc::clone(&first_run), Rc::clone(&chat));
        move || {
            let backend: Rc<dyn FirstRunBackend> = first_run.clone();
            use_context_provider(|| BackendHandle(backend));
            let port: Rc<dyn ChatBackend> = chat.clone();
            use_context_provider(|| ChatHandle(port));
            use_context_provider(OffsetHandle::utc);
            rsx! {
                Root {}
            }
        }
    });
    (page, first_run, chat)
}

#[test]
fn a_folder_that_holds_an_account_opens_on_the_unlock_gate_at_the_launch() {
    let (mut page, backend) = root_over(ProfileStart::ProfileExists { tier: None });
    page.redraw();
    let html = page.html();
    assert_eq!(backend.calls(), [Call::ProfileStart]);
    assert!(html.contains("Unlock Pigeon Swarm"), "{html}");
    assert!(html.contains("id=\"unlock-submit\""), "{html}");
    assert!(!html.contains("Welcome to Pigeon Swarm"), "{html}");
    // The key file named no level: the banner says that it is not known.
    assert!(html.contains("Protection level not known"), "{html}");
}

#[test]
fn a_folder_that_takes_no_account_opens_on_its_page_and_never_on_the_welcome() {
    for (start, said) in [
        (
            ProfileStart::KeyFileAlone,
            "The account data in this folder is incomplete",
        ),
        (
            ProfileStart::UnusableKeyFile,
            "The key file in this folder cannot be used",
        ),
        (ProfileStart::DatabaseAlone, "The key file is missing"),
        (
            ProfileStart::Unclassified,
            "The profile folder cannot be used",
        ),
        (
            ProfileStart::FolderMissing,
            "The profile folder does not exist",
        ),
    ] {
        let (mut page, backend) = root_over(start);
        page.redraw();
        let html = page.html();
        assert!(html.contains(said), "{html}");
        assert!(!html.contains("welcome-create"), "{html}");
        assert!(!html.contains("<input"), "{html}");
        // The app asks and does nothing by itself.
        assert_eq!(backend.calls(), [Call::ProfileStart]);
        let sheet = without_comments(text(STYLESHEET_PATH));
        for class in classes_of(&html) {
            assert!(has_rule_for(&sheet, &class), "no rule for .{class}");
        }
    }
}

#[test]
fn after_a_deletion_that_stopped_the_app_reads_the_folder_and_asks() {
    // The open account was closed by a deletion that did not finish.
    let stopped = Err(DeletionFault::Ended(DeletionEnd::NotFinished));
    let (mut page, backend) = deleted_with(stopped, ProfileStart::KeyFileAlone);
    assert!(page.submit("removed-delete-again", &[]));
    page.redraw();
    page.redraw();
    let html = page.html();
    assert!(html.contains("Delete what is left"), "{html}");
    assert_eq!(backend.count(|call| *call == Call::DeleteRemains), 0);
    backend.rewrite(|script| script.start = ProfileStart::Fresh);
    assert!(page.submit("folder-delete", &[]));
    page.redraw();
    let html = page.html();
    let done = "What was left of the account in this folder was deleted.";
    assert!(html.contains(done), "{html}");
    let account = "The account data was deleted from this device.";
    assert!(!html.contains(account), "{html}");
    assert!(html.contains("form=\"welcome-create\""), "{html}");
}

#[test]
fn a_fresh_folder_opens_on_the_welcome_at_the_launch() {
    let (mut page, backend) = root_over(ProfileStart::Fresh);
    page.redraw();
    let html = page.html();
    assert_eq!(backend.calls(), [Call::ProfileStart]);
    assert!(html.contains("Welcome to Pigeon Swarm"), "{html}");
    assert!(
        html.contains("form=\"welcome-create\">Create a new account</button>"),
        "{html}"
    );
    assert!(!html.contains("id=\"unlock-submit\""), "{html}");
}

/// The node address a test names after the unlock.
const UNLOCK_NODE: &str = "/ip4/127.0.0.1/tcp/1/p2p/node-of-a-test";

#[test]
fn a_good_password_on_the_gate_asks_for_the_node_and_then_leads_to_the_shell() {
    let (mut page, backend) = root_over(ProfileStart::ProfileExists { tier: None });
    page.redraw();
    assert!(page.submit("unlock-submit", &[("password", "planted-launch-password")]));
    page.redraw();
    // The account is open and asks for its node, on the frame of the first run.
    let html = page.html();
    assert!(html.contains("id=\"first-run\""), "{html}");
    assert!(!html.contains("id=\"shell\""), "{html}");
    assert!(html.contains("<form id=\"node-connect\""), "{html}");
    assert!(
        html.contains("Your account is open. Choose the node to connect it to."),
        "{html}"
    );
    assert!(
        html.contains("No hardware or system key store protects this account"),
        "{html}"
    );
    assert!(page.submit("node-connect", &[("node-address", UNLOCK_NODE)]));
    page.redraw();
    assert!(page.submit("node-use", &[]));
    page.redraw();
    let html = page.html();
    assert!(html.contains("id=\"shell\""), "{html}");
    assert!(!html.contains("id=\"first-run\""), "{html}");
    assert_eq!(
        backend.calls(),
        [
            Call::ProfileStart,
            Call::Unlock(
                "planted-launch-password".to_owned(),
                crate::port::first_run::UnlockPolicy::Checked
            ),
            Call::ReachNode(UNLOCK_NODE.to_owned()),
            Call::AccountAt(UNLOCK_NODE.to_owned()),
            Call::SaveNode(UNLOCK_NODE.to_owned()),
            Call::OpenUnlocked(UNLOCK_NODE.to_owned()),
        ]
    );
    assert!(!html.contains("planted-launch-password"), "{html}");
}

#[test]
fn a_bad_node_address_after_the_unlock_keeps_the_node_step_and_hands_nothing_over() {
    let (mut page, backend) = root_over(ProfileStart::ProfileExists { tier: None });
    backend.rewrite(|script| script.node = Some(crate::port::first_run::NodeRefusal::Malformed));
    page.redraw();
    assert!(page.submit("unlock-submit", &[("password", "planted-launch-password")]));
    page.redraw();
    assert!(page.submit("node-connect", &[("node-address", "not an address")]));
    page.redraw();
    let html = page.html();
    assert!(!html.contains("id=\"shell\""), "{html}");
    assert!(html.contains("<form id=\"node-connect\""), "{html}");
    assert!(
        html.contains(
            "This is not a node address. A long address ends in /p2p/ and the ID of the node."
        ),
        "{html}"
    );
    assert_eq!(
        backend.count(|call| matches!(call, Call::OpenUnlocked(_))),
        0
    );
}

/// The window after an unlock that went to the shell.
fn in_the_shell() -> (Page, Rc<ScriptedBackend>, Rc<ChatDouble>) {
    let (mut page, backend, chat) = root_over_with_chat(ProfileStart::ProfileExists { tier: None });
    page.redraw();
    assert!(page.submit("unlock-submit", &[("password", "planted-launch-password")]));
    page.redraw();
    assert!(page.submit("node-connect", &[("node-address", UNLOCK_NODE)]));
    page.redraw();
    assert!(page.submit("node-use", &[]));
    page.redraw();
    assert!(page.html().contains("id=\"shell\""));
    (page, backend, chat)
}

/// Presses the lock `control` and draws the page of the lock; then the account
/// is closed, and the unlock screen must follow with its note, and with the own
/// display name when `named` says so.
#[track_caller]
fn lock_that_ends_later(page: &mut Page, chat: &ChatDouble, control: &str, named: bool) {
    chat.rewrite(|script| script.waits = Waits::Lock);
    assert!(page.submit(control, &[]));
    page.redraw();
    let html = page.html();
    assert!(html.contains("id=\"locking\""), "{html}");
    assert!(!html.contains(&format!("id=\"{control}\"")), "{html}");
    assert!(!html.contains("id=\"unlock-submit\""), "{html}");
    assert!(!html.contains("Sam Rivera"), "{html}");

    chat.end_the_lock();
    page.redraw();
    let html = page.html();
    assert!(!html.contains("id=\"locking\""), "{html}");
    assert!(html.contains("id=\"unlock-submit\""), "{html}");
    assert!(html.contains("Pigeon Swarm is locked"), "{html}");
    assert_eq!(html.contains("<bdi>Sam Rivera</bdi>"), named, "{html}");
    assert_eq!(html.contains("Account that was open"), named, "{html}");
    let calls = chat.calls();
    let locks = calls.iter().filter(|call| **call == ChatCall::Lock);
    assert_eq!(locks.count(), 1);
}

#[test]
fn a_lock_that_ends_after_its_page_was_drawn_leads_from_the_shell_to_the_unlock() {
    let (mut page, _backend, chat) = in_the_shell();
    lock_that_ends_later(&mut page, &chat, "shell-lock", true);
}

#[test]
fn a_lock_that_ends_after_its_page_was_drawn_leads_from_a_removed_device_to_the_unlock() {
    let (mut page, backend, chat) = root_over_with_chat(ProfileStart::ProfileExists { tier: None });
    backend.rewrite(|script| script.unlock = Ok(removed_device(Ok(Vec::new()))));
    page.redraw();
    assert!(page.submit("unlock-submit", &[("password", "planted-launch-password")]));
    page.redraw();
    assert!(page.submit("removed-read", &[]));
    page.redraw();
    lock_that_ends_later(&mut page, &chat, "removed-lock", false);
}

#[test]
fn locking_from_the_user_menu_shows_the_unlock_screen_and_unlocking_goes_back_to_the_shell() {
    let (mut page, backend, chat) = in_the_shell();
    assert!(!page.html().contains("id=\"unlock-submit\""));

    // The row of the user menu locks the account.
    assert!(page.submit("shell-lock", &[]));
    page.redraw();
    let html = page.html();
    assert_eq!(
        chat.calls()
            .iter()
            .filter(|call| **call == ChatCall::Lock)
            .count(),
        1
    );
    assert!(!html.contains("id=\"shell\""), "{html}");
    assert!(html.contains("id=\"unlock-submit\""), "{html}");
    assert!(html.contains("Pigeon Swarm is locked"), "{html}");
    assert!(
        html.contains("Your account is closed on this device until you unlock it."),
        "{html}"
    );
    assert!(!html.contains("was not kept"), "{html}");
    // The own display name says which account it is; no username stands there.
    assert!(html.contains("<bdi>Sam Rivera</bdi>"), "{html}");
    assert!(!html.contains("sam"), "{html}");

    // The account keeps its node now: the unlock goes straight to the shell.
    backend.rewrite(|script| {
        script.unlock = Ok(UnlockAnswer::Opened(Unlocked {
            account_number: account_number("0000 0000 0000 0000"),
            tier: Tier::PasswordOnly,
            changes: Vec::new(),
            node: AccountNode::Kept(saved_node(UNLOCK_NODE)),
        }));
    });
    assert!(page.submit("unlock-submit", &[("password", "planted-second-password")]));
    page.redraw();
    let html = page.html();
    assert!(html.contains("id=\"shell\""), "{html}");
    assert!(!html.contains("<form id=\"node-connect\""), "{html}");
    assert!(!html.contains("Pigeon Swarm is locked"), "{html}");
    assert_eq!(
        backend.count(|call| matches!(call, Call::OpenUnlocked(node) if node == UNLOCK_NODE)),
        2
    );
    assert_eq!(
        backend.count(|call| matches!(call, Call::ReachNode(_))),
        1,
        "the node is asked for once"
    );
}

#[test]
fn the_page_of_a_refused_start_draws_over_no_backend_in_the_language_of_the_start() {
    // The root context holds no backend: a component that asked for one would
    // stop the draw.
    let mut page = VirtualDom::new(RefusalRoot)
        .with_root_context(catalogue())
        .with_root_context(StartLanguage(Language::SPANISH))
        .with_root_context(RefusalHandle(RefusalNotice::NoBase));
    page.rebuild_in_place();

    let html = dioxus_ssr::render(&page);

    assert!(
        html.starts_with("<link rel=\"stylesheet\" href=\"/tokens.css\"/>"),
        "{html}"
    );
    assert!(html.contains("<div lang=\"es\">"), "{html}");
    assert!(
        html.contains("El sistema no dio un lugar válido para la carpeta de perfil."),
        "{html}"
    );
    assert!(!html.contains("id=\"first-run\""), "{html}");
}

#[test]
fn the_app_of_a_removed_device_starts_nothing_and_its_lock_leads_to_the_unlock() {
    let (mut page, backend, chat) = root_over_with_chat(ProfileStart::ProfileExists { tier: None });
    backend.rewrite(|script| script.unlock = Ok(removed_device(Ok(Vec::new()))));
    page.redraw();
    let unlock = &[("password", "planted-launch-password")];
    assert!(page.submit("unlock-submit", unlock));
    page.redraw();
    let html = page.html();
    assert!(html.contains("id=\"removed\""), "{html}");
    assert!(!html.contains("id=\"shell\""), "{html}");
    assert!(!html.contains("id=\"first-run\""), "{html}");
    // No node was asked for, and no runtime was started.
    let calls = backend.calls();
    assert_eq!(calls.len(), 3, "{calls:?}");
    assert_eq!(calls.last(), Some(&Call::OpenToRead));
    assert_eq!(chat.calls(), []);

    assert!(page.submit("removed-read", &[]));
    page.redraw();
    assert_eq!(
        chat.calls(),
        [
            ChatCall::Chats(None, 0),
            ChatCall::OwnPerson,
            ChatCall::KnownNames,
            ChatCall::StoredRequests,
            ChatCall::Contacts(None, 0),
        ]
    );
    assert!(page.submit("removed-lock", &[]));
    page.redraw();
    let html = page.html();
    assert!(html.contains("id=\"unlock-submit\""), "{html}");
    assert!(html.contains("Pigeon Swarm is locked"), "{html}");
    assert_eq!(chat.calls().last(), Some(&ChatCall::Lock));
}

/// Asks on a removed device for the deletion, which answers `answer`; the folder
/// then holds `left`.
fn deleted_with(
    answer: Result<(), DeletionFault>,
    left: ProfileStart,
) -> (Page, Rc<ScriptedBackend>) {
    let (mut page, backend, chat) = root_over_with_chat(ProfileStart::ProfileExists { tier: None });
    backend.rewrite(|script| script.unlock = Ok(removed_device(Ok(Vec::new()))));
    unlock(&mut page);
    chat.rewrite(|script| script.deletion = answer);
    backend.rewrite(|script| script.start = left);
    assert!(page.submit("removed-delete-offer", &[]));
    page.redraw();
    assert!(page.submit("removed-delete-form", &[("password", "planted")]));
    page.redraw();
    assert_eq!(chat.calls(), [ChatCall::DeleteProfile]);
    (page, backend)
}

#[test]
fn after_the_deletion_the_app_is_at_its_first_screen_and_says_what_happened() {
    let (mut page, backend) = deleted_with(Ok(()), ProfileStart::Fresh);
    let done = "The account data was deleted from this device.";
    let html = page.html();
    assert!(html.contains("form=\"welcome-create\""), "{html}");
    assert!(html.contains(done), "{html}");
    assert!(!html.contains("id=\"removed\""), "{html}");
    assert!(!html.contains("Pigeon Swarm is locked"), "{html}");
    let sheet = without_comments(text(STYLESHEET_PATH));
    for class in classes_of(&html) {
        assert!(has_rule_for(&sheet, &class), "no rule for .{class}");
    }
    // The folder was read again: the screen is not a guess.
    assert_eq!(backend.count(|call| *call == Call::ProfileStart), 2);
    // The words are gone once a new account begins.
    assert!(page.submit("welcome-create", &[]));
    page.redraw();
    assert!(!page.html().contains(done), "{}", page.html());
}

#[test]
fn a_deletion_that_closed_the_account_and_changed_nothing_leads_to_the_unlock() {
    let away = Err(DeletionFault::Ended(DeletionEnd::KeyStoreAway));
    let (mut page, _backend) = deleted_with(away, ProfileStart::ProfileExists { tier: None });
    let html = page.html();
    assert!(html.contains("Nothing was deleted"), "{html}");
    assert!(page.submit("removed-delete-continue", &[]));
    page.redraw();
    let html = page.html();
    assert!(html.contains("id=\"unlock-submit\""), "{html}");
    assert!(!html.contains("Pigeon Swarm is locked"), "{html}");
}

#[test]
fn a_device_whose_state_cannot_be_read_gets_neither_app() {
    let (mut page, backend, chat) = root_over_with_chat(ProfileStart::ProfileExists { tier: None });
    backend.rewrite(|script| script.unlock = Ok(UnlockAnswer::NotRead(held(), Unread::State)));
    page.redraw();
    assert!(page.submit("unlock-submit", &[("password", "planted-launch-password")]));
    page.redraw();
    let html = page.html();
    assert!(
        html.contains("The state of this device cannot be read"),
        "{html}"
    );
    assert!(!html.contains("id=\"shell\""), "{html}");
    assert!(!html.contains("id=\"removed\""), "{html}");
    assert_eq!(chat.calls(), []);
}

/// Unlocks the account of the page with a planted password.
fn unlock(page: &mut Page) {
    page.redraw();
    assert!(page.submit("unlock-submit", &[("password", "planted-launch-password")]));
    page.redraw();
}

/// The account of a device that was removed from it, with its `changes`.
fn removed_device(changes: Result<Vec<OwnChange>, NotRead>) -> UnlockAnswer {
    UnlockAnswer::Removed {
        account: held(),
        changes,
    }
}

/// An account that keeps its node, with `changes` that wait for an answer.
fn pending(changes: Vec<OwnChange>) -> UnlockAnswer {
    UnlockAnswer::Opened(Unlocked {
        account_number: account_number("0000 0000 0000 0000"),
        tier: Tier::PasswordOnly,
        changes,
        node: AccountNode::Kept(saved_node(UNLOCK_NODE)),
    })
}

#[test]
fn an_unanswered_notice_covers_the_app_and_stops_no_receive() {
    let (mut page, backend, chat) = root_over_with_chat(ProfileStart::ProfileExists { tier: None });
    let change = own_change(1, &[OwnChangeKind::DeviceAdded]);
    backend.rewrite(|script| script.unlock = Ok(pending(vec![change])));
    unlock(&mut page);
    let html = page.html();
    assert!(html.contains("id=\"notices\""), "{html}");
    assert!(
        html.contains("A device was added to your account"),
        "{html}"
    );
    // Behind it the account is open and takes messages.
    assert!(html.contains("id=\"shell\""), "{html}");
    let calls = chat.calls();
    assert!(calls.contains(&ChatCall::Start), "{calls:?}");
    assert!(calls.contains(&ChatCall::NextEvent), "{calls:?}");
    // "Decide later" leads to the app, with the line that a change waits.
    assert!(page.submit("notices-later", &[]));
    page.redraw();
    let html = page.html();
    assert!(!html.contains("id=\"notices\""), "{html}");
    assert!(html.contains("waits for your answer"), "{html}");
    assert_eq!(chat.calls(), calls);
}

/// The app is open and learns that this device was removed, with `changes` as
/// its list: it locks, says why, and the next unlock starts nothing.
fn assert_a_removal_locks(changes: Result<Vec<OwnChange>, NotRead>) {
    let (mut page, backend, chat) = root_over_with_chat(ProfileStart::ProfileExists { tier: None });
    backend.rewrite(|script| script.unlock = Ok(pending(Vec::new())));
    unlock(&mut page);
    assert!(page.html().contains("id=\"shell\""), "{}", page.html());
    let removed = OwnChanges {
        this_device: Ok(ThisDevice::Removed),
        changes: changes.clone(),
    };
    backend.rewrite(|script| script.next_changes.push_back(Some(removed)));
    page.redraw();
    page.redraw();
    let html = page.html();
    assert_eq!(chat.calls().last(), Some(&ChatCall::Lock));
    assert!(html.contains("id=\"unlock-submit\""), "{html}");
    assert!(
        html.contains("This device was removed from your account."),
        "{html}"
    );
    assert!(!html.contains("Pigeon Swarm is locked"), "{html}");
    // No notice stays on a locked window.
    assert!(!html.contains("id=\"notices\""), "{html}");
    assert!(!html.contains("for your answer"), "{html}");

    let calls = chat.calls().len();
    backend.rewrite(|script| script.unlock = Ok(removed_device(changes)));
    unlock(&mut page);
    // The removed device starts nothing and does not lock again.
    assert!(page.html().contains("id=\"removed\""), "{}", page.html());
    assert_eq!(chat.calls().len(), calls);
}

#[test]
fn a_removal_while_the_app_is_open_locks_it_and_the_next_unlock_says_why() {
    let removal = own_change(1, &[OwnChangeKind::ThisDeviceRemoved]);
    assert_a_removal_locks(Ok(vec![removal]));
}

#[test]
fn a_removal_locks_when_the_changes_cannot_be_read() {
    assert_a_removal_locks(Err(NotRead));
}

#[test]
fn a_removed_device_shows_its_notice_and_then_the_screens_that_read() {
    let (mut page, backend, chat) = root_over_with_chat(ProfileStart::ProfileExists { tier: None });
    let removal = own_change(1, &[OwnChangeKind::ThisDeviceRemoved]);
    backend.rewrite(|script| script.unlock = Ok(removed_device(Ok(vec![removal]))));
    unlock(&mut page);
    assert!(page.html().contains("id=\"notices\""), "{}", page.html());
    assert!(page.submit("notices-mine", &[]));
    page.redraw();
    let html = page.html();
    assert!(!html.contains("id=\"notices\""), "{html}");
    assert!(html.contains("id=\"removed\""), "{html}");
    assert!(
        html.contains("This device was removed from your account"),
        "{html}"
    );
    assert_eq!(chat.calls(), []);
}

#[test]
fn a_removed_device_whose_changes_cannot_be_read_opens_for_reading_and_says_so() {
    let (mut page, backend, _) = root_over_with_chat(ProfileStart::ProfileExists { tier: None });
    backend.rewrite(|script| script.unlock = Ok(removed_device(Err(NotRead))));
    unlock(&mut page);
    let html = page.html();
    assert!(html.contains("id=\"removed\""), "{html}");
    let line = "There may be other changes to your devices that cannot be shown now.";
    assert!(html.contains(line), "{html}");
    // The new read finds them, and they come on screen.
    let found = OwnChanges {
        this_device: Ok(ThisDevice::Removed),
        ..in_account(vec![own_change(1, &[OwnChangeKind::ThisDeviceRemoved])])
    };
    backend.rewrite(|script| script.own_changes = Some(found));
    assert!(page.submit("notices-retry", &[]));
    page.redraw();
    let html = page.html();
    assert!(html.contains("id=\"notices\""), "{html}");
    assert!(!html.contains(line), "{html}");
}

#[test]
fn an_unlock_whose_changes_cannot_be_read_opens_nothing() {
    let (mut page, backend, chat) = root_over_with_chat(ProfileStart::ProfileExists { tier: None });
    let unread = UnlockAnswer::NotRead(held(), Unread::Notices);
    backend.rewrite(|script| script.unlock = Ok(unread));
    unlock(&mut page);
    let html = page.html();
    assert!(
        html.contains("The changes to your devices cannot be read"),
        "{html}"
    );
    assert!(!html.contains("id=\"shell\""), "{html}");
    assert_eq!(chat.calls(), []);
}

/// The page of the lock is all there is on `page`: nothing of the notices lies
/// over it or on it.
#[track_caller]
fn assert_only_the_lock(page: &Page) {
    let html = page.html();
    assert!(html.contains("id=\"locking\""), "{html}");
    // Nothing is read aloud but the title, which takes the focus.
    let regions = regions_of(&html);
    assert_eq!(regions.window, [""], "{html}");
    assert!(regions.copy_lines.is_empty() && regions.others.is_empty());
    for gone in [
        "id=\"notices\"",
        "class=\"notice-bar\"",
        "<form",
        "<button",
        PLANTED_FINGERPRINT,
    ] {
        assert!(!html.contains(gone), "{gone}: {html}");
    }
}

/// The account is closed: the unlock says `title`, and one lock was asked for.
#[track_caller]
fn assert_one_lock_then(page: &mut Page, chat: &ChatDouble, title: &str) {
    chat.end_the_lock();
    page.redraw();
    let html = page.html();
    assert!(html.contains("id=\"unlock-submit\""), "{html}");
    assert!(html.contains(title), "{html}");
    let calls = chat.calls();
    let locks = calls.iter().filter(|call| **call == ChatCall::Lock);
    assert_eq!(locks.count(), 1);
}

const REMOVED_TITLE: &str = "This device was removed from your account.";
const LOCKED_TITLE: &str = "Pigeon Swarm is locked";

/// What a read finds on a device that was removed.
fn found_removed() -> OwnChanges {
    OwnChanges {
        this_device: Ok(ThisDevice::Removed),
        ..in_account(vec![own_change(9, &[OwnChangeKind::ThisDeviceRemoved])])
    }
}

/// The backend reports the changes `read` to the open app, and the page draws
/// what follows.
fn report(page: &mut Page, backend: &ScriptedBackend, read: OwnChanges) {
    backend.rewrite(|script| script.next_changes.push_back(Some(read)));
    page.redraw();
    page.redraw();
}

#[test]
fn no_change_that_waits_or_comes_is_on_the_page_of_the_lock() {
    for removal in [false, true] {
        let start = ProfileStart::ProfileExists { tier: None };
        let (mut page, backend, chat) = root_over_with_chat(start);
        let added = |number| own_change(number, &[OwnChangeKind::DeviceAdded]);
        backend.rewrite(|script| script.unlock = Ok(pending(vec![added(1)])));
        unlock(&mut page);
        assert!(page.html().contains(PLANTED_FINGERPRINT));
        assert!(page.submit("notices-later", &[]));
        page.redraw();
        assert!(page.html().contains("waits for your answer"));

        chat.rewrite(|script| script.waits = Waits::Lock);
        assert!(page.submit("shell-lock", &[]));
        assert_only_the_lock(&page);
        report(&mut page, &backend, in_account(vec![added(1), added(2)]));
        assert_only_the_lock(&page);
        // A removal is not said there either: only the password leads to it.
        if removal {
            report(&mut page, &backend, found_removed());
            assert_only_the_lock(&page);
            assert!(!page.html().contains("removed"), "{}", page.html());
        }
        let title = if removal { REMOVED_TITLE } else { LOCKED_TITLE };
        assert_one_lock_then(&mut page, &chat, title);
    }
}

#[test]
fn a_removal_that_the_chats_report_takes_an_open_notice_off_the_window() {
    let (mut page, backend, chat) = root_over_with_chat(ProfileStart::ProfileExists { tier: None });
    let change = own_change(1, &[OwnChangeKind::DeviceAdded]);
    backend.rewrite(|script| script.unlock = Ok(pending(vec![change])));
    chat.rewrite(|script| {
        script.waits = Waits::Lock;
        let removal = ChatEvent::Link(LinkState::DeviceRemoved);
        script.events.push_back(removal);
    });
    unlock(&mut page);
    assert_only_the_lock(&page);
    // The notices find the same removal.
    report(&mut page, &backend, found_removed());
    assert_only_the_lock(&page);
    assert_one_lock_then(&mut page, &chat, REMOVED_TITLE);
}

#[test]
fn a_new_read_that_ends_during_the_lock_of_a_removed_device_shows_nothing() {
    let (mut page, backend, chat) = root_over_with_chat(ProfileStart::ProfileExists { tier: None });
    backend.rewrite(|script| {
        script.unlock = Ok(removed_device(Err(NotRead)));
        script.own_changes = None;
    });
    chat.rewrite(|script| script.waits = Waits::Lock);
    unlock(&mut page);
    assert!(page.submit("notices-retry", &[]));
    page.redraw();
    assert_eq!(backend.calls().last(), Some(&Call::OwnChanges));
    assert!(page.submit("removed-lock", &[]));
    assert_only_the_lock(&page);
    backend.rewrite(|script| script.own_changes = Some(found_removed()));
    page.redraw();
    page.redraw();
    assert_only_the_lock(&page);
    assert_one_lock_then(&mut page, &chat, LOCKED_TITLE);
}
