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
use crate::model::first_run::{FirstRun, Ready, ReadyPhase, Session, Stage};
use crate::port::chat::ChatBackend;
use crate::port::doubles::chat::{ChatCall, ChatDouble};
use crate::port::doubles::{
    Call, Script, ScriptedBackend, account_number, held, node_address, saved_node,
};
use crate::port::first_run::{
    AccountNode, FirstRunBackend, ProfileStart, Tier, UnlockAnswer, Unlocked,
};
use crate::port::username::TypedName;
use crate::screens::first_run::BackendHandle;
use crate::screens::shell::handlers::ShellControl;
use crate::screens::shell::{ChatHandle, OffsetHandle};
use crate::start_refusal::RefusalNotice;
use crate::test_probes::{
    Page, catalogue, classes_of, english, has_rule_for, render, without_comments,
};
use crate::text::{Key, Language, NoArgs};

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
            "<link rel=\"stylesheet\" href=\"/tokens.css\"/><link rel=\"stylesheet\" href=\"/fonts.css\"/><link rel=\"stylesheet\" href=\"/app.css\"/><div lang=\"en\"><div id=\"first-run\" class=\"flow\"><div class=\"top-row\"><p class=\"dev-notice\""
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
    assert!(html.contains("No hardware or system key store"), "{html}");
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
    // The level is not known before the password: the banner of the
    // password alone, never less.
    assert!(html.contains("No hardware or system key store"), "{html}");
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
    assert!(html.contains("No hardware or system key store"), "{html}");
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

#[test]
fn locking_from_the_user_menu_shows_the_unlock_screen_and_unlocking_goes_back_to_the_shell() {
    let (mut page, backend, chat) = root_over_with_chat(ProfileStart::ProfileExists { tier: None });
    page.redraw();
    assert!(page.submit("unlock-submit", &[("password", "planted-launch-password")]));
    page.redraw();
    assert!(page.submit("node-connect", &[("node-address", UNLOCK_NODE)]));
    page.redraw();
    assert!(page.submit("node-use", &[]));
    page.redraw();
    assert!(page.html().contains("id=\"shell\""));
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
    assert!(html.contains("You locked Pigeon Swarm"), "{html}");
    assert!(
        html.contains("Your account is closed on this device until you unlock it."),
        "{html}"
    );
    assert!(!html.contains("was not kept"), "{html}");

    // The account keeps its node now: the unlock goes straight to the shell.
    backend.rewrite(|script| {
        script.unlock = Ok(UnlockAnswer::Opened(Unlocked {
            account_number: account_number("0000 0000 0000 0000"),
            tier: Tier::PasswordOnly,
            node: AccountNode::Kept(saved_node(UNLOCK_NODE)),
        }));
    });
    assert!(page.submit("unlock-submit", &[("password", "planted-second-password")]));
    page.redraw();
    let html = page.html();
    assert!(html.contains("id=\"shell\""), "{html}");
    assert!(!html.contains("<form id=\"node-connect\""), "{html}");
    assert!(!html.contains("You locked Pigeon Swarm"), "{html}");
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
    backend.rewrite(|script| script.unlock = Ok(UnlockAnswer::Removed(held())));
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
            ChatCall::OwnPerson,
            ChatCall::StoredRequests,
            ChatCall::Contacts(None, 0),
        ]
    );
    assert!(page.submit("removed-lock", &[]));
    page.redraw();
    let html = page.html();
    assert!(html.contains("id=\"unlock-submit\""), "{html}");
    assert!(html.contains("You locked Pigeon Swarm"), "{html}");
    assert_eq!(chat.calls().last(), Some(&ChatCall::Lock));
}

#[test]
fn a_device_whose_state_cannot_be_read_gets_neither_app() {
    let (mut page, backend, chat) = root_over_with_chat(ProfileStart::ProfileExists { tier: None });
    backend.rewrite(|script| script.unlock = Ok(UnlockAnswer::StateNotRead(held())));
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
