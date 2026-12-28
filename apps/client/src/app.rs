// SPDX-License-Identifier: AGPL-3.0-only
//! The one window of the client: its constants, its configuration, its root, and
//! the root of the same window for a start that was refused.
//!
//! What the configuration fixes, and why:
//!
//! - One window, with a title that takes no value: the title is read by other programs
//!   and shown outside the app, so it is one message of the client and never
//!   holds a name or a message of a person.
//! - The page loads only the files of [`ASSETS`]. Their bytes are part of the
//!   program; nothing is read from the disk or from the network at run time.
//! - The content of the window is kept out of screen captures, always. No
//!   argument, variable or setting switches that off.
//! - Everything else is the default of the runtime copy in
//!   `vendor/dioxus-desktop`: its content security policy, its menu bar with
//!   the Edit menu (paste needs it on macOS; Linux has no menu bar), no
//!   navigation handler, no custom head, index, protocol or event handler, no
//!   data directory.

use dioxus::prelude::*;
use dioxus_desktop::{
    Config, DesktopContext, EmbeddedAsset, LogicalSize, MenuTexts, WindowBuilder,
};
use pigeon_platform::utc_offset::SystemLocalOffset;

use std::rc::Rc;
use std::sync::Arc;

use crate::backend::Backends;
use crate::components::logo::LOGO_PATH;
use crate::components::texts::{CatalogueHandle, StartLanguage, provide_texts, texts};
use crate::model::first_run::{Event, FirstRun, LockNote, NoticesEvent};
use crate::screens::first_run::node_list::{SavedNodesHandle, use_node_list};
use crate::screens::first_run::{self, BackendHandle, FirstRunFlow};
use crate::screens::node_copy::PasteboardHandle;
use crate::screens::notices::NoticesHost;
use crate::screens::removed::RemovedScreen;
use crate::screens::removed::deletion::ProfileFolder;
use crate::screens::shell::card_column::CopyKeys;
use crate::screens::shell::{
    ChatHandle, LanguageHandle, OffsetHandle, PreviewsHandle, SendersHandle, ShellScreen,
};
use crate::screens::start_refusal::StartRefusalView;
use crate::start_refusal::RefusalNotice;
use crate::text::common::{menu as menu_key, window as window_key};
use crate::text::first_run::start_line::StartLine;
use crate::text::{Catalogue, Language, Texts};

/// The size the window opens with, in logical pixels: the frame of the design.
pub const WINDOW_SIZE: (f64, f64) = (1440.0, 900.0);

/// The smallest size of the window, in logical pixels.
pub const WINDOW_MIN_SIZE: (f64, f64) = (960.0, 640.0);

/// The colour behind the page before it is drawn: the token `--bg-rail`.
pub const WINDOW_BACKGROUND: (u8, u8, u8, u8) = (14, 15, 35, 255);

/// The path of the design tokens in the page.
pub const TOKENS_PATH: &str = "/tokens.css";

/// The path of the sheet that declares the two font faces in the page.
pub const FONTS_PATH: &str = "/fonts.css";

/// The path of the style sheet in the page.
pub const STYLESHEET_PATH: &str = "/app.css";

/// The path of the font of the UI text in the page: Inter, one variable face
/// that holds every weight the design uses.
pub const UI_FONT_PATH: &str = "/fonts/InterVariable.ttf";

/// The path of the font of codes in the page: Liberation Mono, Regular.
pub const CODE_FONT_PATH: &str = "/fonts/LiberationMono-Regular.ttf";

/// The content type of a style sheet.
const CSS: &str = "text/css; charset=utf-8";

/// The content type of a font file.
const FONT: &str = "font/ttf";

/// Every file the page may load besides its own two scripts.
pub static ASSETS: &[EmbeddedAsset] = &[
    EmbeddedAsset {
        path: TOKENS_PATH,
        content_type: CSS,
        bytes: include_bytes!("../assets/tokens.css"),
    },
    EmbeddedAsset {
        path: FONTS_PATH,
        content_type: CSS,
        bytes: include_bytes!("../assets/fonts.css"),
    },
    EmbeddedAsset {
        path: STYLESHEET_PATH,
        content_type: CSS,
        bytes: include_bytes!("../assets/app.css"),
    },
    // The one copy of the picture in the repository, read when the crate is compiled.
    EmbeddedAsset {
        path: LOGO_PATH,
        content_type: "image/png",
        bytes: include_bytes!("../../../docs/assets/logo.png"),
    },
    // The fonts are shipped as released (Liberation has reserved font names), under the
    // SIL Open Font License; the sidecar of each file records it.
    EmbeddedAsset {
        path: UI_FONT_PATH,
        content_type: FONT,
        bytes: include_bytes!("../assets/fonts/InterVariable.ttf"),
    },
    EmbeddedAsset {
        path: CODE_FONT_PATH,
        content_type: FONT,
        bytes: include_bytes!("../assets/fonts/LiberationMono-Regular.ttf"),
    },
];

/// The one window: its title, its sizes, and capture protection, which is on
/// from the moment the window exists. The title is the message
/// [`window_key::TITLE`], a key that takes no value, so no name and no text of
/// a person can reach it.
#[must_use]
pub fn window(texts: &Texts) -> WindowBuilder {
    WindowBuilder::new()
        .with_title(texts.plain(window_key::TITLE).as_str())
        .with_inner_size(LogicalSize::new(WINDOW_SIZE.0, WINDOW_SIZE.1))
        .with_min_inner_size(LogicalSize::new(WINDOW_MIN_SIZE.0, WINDOW_MIN_SIZE.1))
        .with_content_protection(true)
}

/// The words of the menu bar of macOS in the language of `texts`. The items and
/// their shortcuts are fixed in the runtime copy.
#[must_use]
pub fn menu_texts(texts: &Texts) -> MenuTexts {
    let word = |key| texts.plain(key).as_str().to_owned();
    MenuTexts {
        window: word(menu_key::WINDOW),
        edit: word(menu_key::EDIT),
        fullscreen: word(menu_key::FULLSCREEN),
        hide: word(menu_key::HIDE),
        hide_others: word(menu_key::HIDE_OTHERS),
        show_all: word(menu_key::SHOW_ALL),
        maximize: word(menu_key::ZOOM),
        minimize: word(menu_key::MINIMIZE),
        close_window: word(menu_key::CLOSE_WINDOW),
        quit: word(menu_key::QUIT),
        undo: word(menu_key::UNDO),
        redo: word(menu_key::REDO),
        cut: word(menu_key::CUT),
        copy: word(menu_key::COPY),
        paste: word(menu_key::PASTE),
        select_all: word(menu_key::SELECT_ALL),
    }
}

/// The configuration the window is launched with, its title and its menu bar in
/// the language of `texts`.
#[must_use]
pub fn config(texts: &Texts) -> Config {
    // `with_window` replaces the builder `Config::new` made.
    Config::new()
        .with_window(window(texts))
        .with_menu_texts(menu_texts(texts))
        .with_embedded_assets(ASSETS)
        .with_background_color(WINDOW_BACKGROUND)
}

/// Opens the window and runs the app over the two backends of `backends`, with
/// the words of `catalogue` in the language `start`. Call it on the main
/// thread, after the process guards and the start arguments. It never returns: the event loop ends the
/// process once the window is closed, and only after the page is dropped and
/// with it both backends, so every open account is closed first.
pub fn launch(
    backends: Backends,
    catalogue: Catalogue,
    start: Language,
    folder: ProfileFolder,
) -> ! {
    let catalogue = Rc::new(catalogue);
    let texts = Texts::new(Rc::clone(&catalogue), start);
    open_window(page(backends, catalogue, start, folder), &texts)
}

/// The page of the app over the two backends of `backends`, with the words of
/// `catalogue` in the language `start`: what [`launch`] opens the window over.
///
/// The backends are two values of the root context, the system source of the
/// local UTC offset the third, the keys that copy on this system the fourth, the
/// catalogue the fifth, then the start language, the place the choice of
/// language is kept, the one that keeps whether the chat list shows the last
/// messages, the pasteboard for public values, the profile folder as
/// words and the nodes of the settings file. The first-run flow
/// takes the first-run backend and those nodes from there, the shell and the screen of a removed
/// device the chat backend, the offset source, the folder and the pause of the
/// first-run backend, and the first-run flow and the shell the pasteboard; nothing else of the page reaches them. Closing the
/// window drops the page, and with it both backends: the chat backend stops its
/// runtime and closes the account it holds before its drop returns.
#[must_use]
pub fn page(
    backends: Backends,
    catalogue: Rc<Catalogue>,
    start: Language,
    folder: ProfileFolder,
) -> VirtualDom {
    let Backends {
        first_run,
        chat,
        language,
        previews,
        senders,
        pasteboard,
        saved_nodes,
    } = backends;
    VirtualDom::new(Root)
        .with_root_context(BackendHandle(Rc::new(first_run)))
        .with_root_context(ChatHandle(Rc::new(chat)))
        .with_root_context(OffsetHandle(Arc::new(SystemLocalOffset)))
        .with_root_context(CopyKeys::of_system(std::env::consts::OS))
        .with_root_context(StartLine::of_system(std::env::consts::OS))
        .with_root_context(CatalogueHandle(catalogue))
        .with_root_context(StartLanguage(start))
        .with_root_context(LanguageHandle(Rc::new(language)))
        .with_root_context(PreviewsHandle(Rc::new(previews)))
        .with_root_context(SendersHandle(Rc::new(senders)))
        .with_root_context(PasteboardHandle(Rc::new(pasteboard)))
        .with_root_context(folder)
        .with_root_context(SavedNodesHandle(Rc::new(saved_nodes)))
}

/// Opens the one window over `page`, titled in the language of `texts`, and runs
/// its event loop: the only place that opens a window, for the app and for a
/// refused start alike.
fn open_window(page: VirtualDom, texts: &Texts) -> ! {
    dioxus_desktop::launch::launch_virtual_dom(page, config(texts))
}

/// Why the client did not start, as a value of the root context of
/// [`RefusalRoot`].
#[derive(Clone)]
struct RefusalHandle(RefusalNotice);

/// Opens the window of a refused start: the same configuration as the app, over
/// a root of its own. It takes no [`Backends`], so no profile, no key store and
/// no connection is in its reach. Call it on the main thread. It never
/// returns: the event loop ends the process once the window is closed.
pub fn launch_refusal(notice: RefusalNotice, catalogue: Catalogue, language: Language) -> ! {
    let catalogue = Rc::new(catalogue);
    let texts = Texts::new(Rc::clone(&catalogue), language);
    let page = VirtualDom::new(RefusalRoot)
        .with_root_context(CatalogueHandle(catalogue))
        .with_root_context(StartLanguage(language))
        .with_root_context(RefusalHandle(notice));
    open_window(page, &texts)
}

/// The root of the page of a refused start: the style sheets, then the notice
/// of the [`RefusalHandle`] of the root context, in the language of the
/// [`StartLanguage`]. Its button closes the window.
#[component]
fn RefusalRoot() -> Element {
    let language = provide_texts(use_context::<CatalogueHandle>().0).language();
    let notice = use_context::<RefusalHandle>().0;
    rsx! {
        StyleSheets {}
        div { lang: language.tag(),
            StartRefusalView { notice, on_close: move |()| dioxus_desktop::window().close() }
        }
    }
}

/// The three style sheets of the page, as link elements: the tokens, the two
/// font faces, then the sheet that uses them. All are files of [`ASSETS`].
#[component]
pub fn StyleSheets() -> Element {
    rsx! {
        link { rel: "stylesheet", href: TOKENS_PATH }
        link { rel: "stylesheet", href: FONTS_PATH }
        link { rel: "stylesheet", href: STYLESHEET_PATH }
    }
}

/// The root of the page: the style sheets, then the app in an element that
/// carries the language of the page. The page gets its words here, in the
/// language of the [`StartLanguage`] of the root context (English without
/// one). It needs a [`CatalogueHandle`]
/// in the root context; the first-run flow needs a [`BackendHandle`] and a
/// [`StartLine`], the shell a [`ChatHandle`], an [`OffsetHandle`] and [`CopyKeys`], the screen of a
/// removed device the first two of these and the [`BackendHandle`].
/// At the launch the root looks at the profile folder once
/// ([`first_run::launch`]).
#[component]
pub fn Root() -> Element {
    let catalogue = use_context::<CatalogueHandle>().0;
    let language = provide_texts(catalogue).language();
    // The menu bar follows the page when the person chooses another language.
    use_effect(|| {
        let words = menu_texts(&texts());
        if let Some(window) = try_consume_context::<DesktopContext>() {
            window.set_menu_texts(&words);
        }
    });
    let model = use_signal(FirstRun::new);
    let backend = use_context::<BackendHandle>().0;
    // Once, at the launch: a folder that holds an account opens on its
    // unlock gate, any other on the welcome.
    use_hook(move || first_run::launch(model, backend));
    // Here, not in the unlock screen: the checks outlive its draws.
    let list_ended = model.read().ends_the_saved_nodes();
    use_node_list(list_ended);
    rsx! {
        StyleSheets {}
        div { lang: language.tag(), AppBody { model } }
    }
}

/// The first-run flow over `model` until the open account went over to the
/// app; then the shell, which keeps the banner of the protection of this
/// device. The account of a device that was removed gets the screens that only
/// read, never the shell. The notices about the own devices lie over all three.
#[component]
pub fn AppBody(model: Signal<FirstRun>) -> Element {
    let (finished, only_read, tier, number, typed_username, removed, unreadable) = {
        let state = model.read();
        let notices = state.session().notices();
        (
            state.is_finished(),
            state.is_opened_to_read(),
            state.session().tier(),
            state.session().account_number().cloned(),
            state.session().typed_username().cloned(),
            notices.removed(),
            notices.unread().map(|_| notices.reading()),
        )
    };
    let backend = use_context::<BackendHandle>().0;
    let (after_deletion, after_end) = (Rc::clone(&backend), Rc::clone(&backend));
    // The account begins to close: the notices about the own devices leave the
    // window together with the account.
    let on_lock = use_callback(move |()| {
        model
            .write()
            .apply(Event::Notices(NoticesEvent::LockStarted));
    });
    // The account is locked: the flow starts again and looks at the profile
    // folder as at the launch, so it opens on the unlock gate. The unlock reads
    // the node of the account, so nothing of the locked window goes over.
    let on_locked = use_callback(move |note: LockNote| {
        model.set(FirstRun::after_lock(note));
        first_run::launch(model, Rc::clone(&backend));
    });
    // The account data is gone: the flow starts again and looks at the folder,
    // which holds no account, and its first screen says what happened.
    let on_deleted = use_callback(move |()| {
        model.set(FirstRun::after_deletion());
        first_run::launch(model, Rc::clone(&after_deletion));
    });
    // The deletion closed the account and left something: what the folder holds
    // now says which screen comes, and no lock is told.
    let on_again = use_callback(move |()| {
        model.set(FirstRun::new());
        first_run::launch(model, Rc::clone(&after_end));
    });
    let on_close = use_callback(|()| dioxus_desktop::window().close());
    rsx! {
        NoticesHost { model,
            if finished {
                ShellScreen { tier, number, typed_username, removed, on_lock, on_locked }
            } else if only_read {
                RemovedScreen {
                    tier,
                    unreadable,
                    on_lock,
                    on_locked,
                    on_deleted,
                    on_again,
                    on_close,
                }
            } else {
                FirstRunFlow { model, on_close }
            }
        }
    }
}

#[cfg(test)]
mod tests;
