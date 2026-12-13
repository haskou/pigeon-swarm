// SPDX-License-Identifier: AGPL-3.0-only
//! The one window of the client: its constants, its configuration, its root.
//!
//! What the configuration fixes, and why:
//!
//! - One window, with a constant title: the title is read by other programs
//!   and shown outside the app, so it never holds a name or a message.
//! - The page loads only the files of [`ASSETS`]. Their bytes are part of the
//!   program; nothing is read from the disk or from the network at run time.
//! - The content of the window is kept out of screen captures, always. No
//!   argument, variable or setting switches that off.
//! - Everything else is the default of the runtime copy in
//!   `vendor/dioxus-desktop`: its content security policy, its menu bar with
//!   the Edit menu (paste needs it on macOS), no navigation handler, no custom
//!   head, index, protocol or event handler, no data directory.

use dioxus::prelude::*;
use dioxus_desktop::{Config, EmbeddedAsset, LogicalSize, WindowBuilder};
use pigeon_platform::utc_offset::SystemLocalOffset;

use std::rc::Rc;
use std::sync::Arc;

use crate::backend::Backends;
use crate::components::logo::LOGO_PATH;
use crate::components::texts::{CatalogueHandle, provide_texts};
use crate::model::first_run::FirstRun;
use crate::screens::first_run::{self, BackendHandle, FirstRunFlow};
use crate::screens::shell::{ChatHandle, OffsetHandle, ShellScreen};
use crate::text::Catalogue;

/// The title of the window: a constant.
pub const WINDOW_TITLE: &str = "Pigeon Swarm";

/// The size the window opens with, in logical pixels: the frame of the design.
pub const WINDOW_SIZE: (f64, f64) = (1440.0, 900.0);

/// The smallest size of the window, in logical pixels.
pub const WINDOW_MIN_SIZE: (f64, f64) = (960.0, 640.0);

/// The colour behind the page before it is drawn: the token `--bg-rail`.
pub const WINDOW_BACKGROUND: (u8, u8, u8, u8) = (14, 15, 35, 255);

/// The path of the design tokens in the page.
pub const TOKENS_PATH: &str = "/tokens.css";

/// The path of the style sheet in the page.
pub const STYLESHEET_PATH: &str = "/app.css";

/// The content type of a style sheet.
const CSS: &str = "text/css; charset=utf-8";

/// Every file the page may load besides its own two scripts.
pub static ASSETS: &[EmbeddedAsset] = &[
    EmbeddedAsset {
        path: TOKENS_PATH,
        content_type: CSS,
        bytes: include_bytes!("../assets/tokens.css"),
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
];

/// The one window: its constant title, its sizes, and capture protection,
/// which is on from the moment the window exists.
#[must_use]
pub fn window() -> WindowBuilder {
    WindowBuilder::new()
        .with_title(WINDOW_TITLE)
        .with_inner_size(LogicalSize::new(WINDOW_SIZE.0, WINDOW_SIZE.1))
        .with_min_inner_size(LogicalSize::new(WINDOW_MIN_SIZE.0, WINDOW_MIN_SIZE.1))
        .with_content_protection(true)
}

/// The configuration the window is launched with.
#[must_use]
pub fn config() -> Config {
    // `with_window` replaces the builder `Config::new` made.
    Config::new()
        .with_window(window())
        .with_embedded_assets(ASSETS)
        .with_background_color(WINDOW_BACKGROUND)
}

/// Opens the window and runs the app over the two backends of `backends`, with
/// the words of `catalogue`. Call it on the main thread, after the process
/// guards and the start arguments. It never returns: the process ends when
/// the window is closed.
///
/// The backends are two values of the root context, the system source of the
/// local UTC offset the third and the catalogue the fourth. The first-run
/// flow takes the first-run backend from there, the shell the chat backend
/// and the offset source; nothing else of the page reaches them. Closing the
/// window drops the page, and with it both: the chat backend stops its runtime
/// and closes the account it holds before its drop returns.
pub fn launch(backends: Backends, catalogue: Catalogue) -> ! {
    let Backends { first_run, chat } = backends;
    let page = VirtualDom::new(Root)
        .with_root_context(BackendHandle(Rc::new(first_run)))
        .with_root_context(ChatHandle(Rc::new(chat)))
        .with_root_context(OffsetHandle(Arc::new(SystemLocalOffset)))
        .with_root_context(CatalogueHandle(Rc::new(catalogue)));
    dioxus_desktop::launch::launch_virtual_dom(page, config())
}

/// The two style sheets of the page, as link elements: the tokens first, then
/// the sheet that uses them. Both are files of [`ASSETS`].
#[component]
pub fn StyleSheets() -> Element {
    rsx! {
        link { rel: "stylesheet", href: TOKENS_PATH }
        link { rel: "stylesheet", href: STYLESHEET_PATH }
    }
}

/// The root of the page: the style sheets, then the app in an element that
/// carries the language of the page. The page gets its words here, in the
/// language [`crate::text::Language::DEFAULT`]. It needs a [`CatalogueHandle`]
/// in the root context; the first-run flow needs a [`BackendHandle`], the
/// shell a [`ChatHandle`] and an [`OffsetHandle`].
/// At the launch the root looks at the profile folder once
/// ([`first_run::launch`]).
#[component]
pub fn Root() -> Element {
    let catalogue = use_context::<CatalogueHandle>().0;
    let language = provide_texts(catalogue).language();
    let model = use_signal(FirstRun::new);
    let backend = use_context::<BackendHandle>().0;
    // Once, at the launch: a folder that holds an account opens on its
    // unlock gate, any other on the welcome.
    use_hook(move || first_run::launch(model, backend));
    rsx! {
        StyleSheets {}
        div { lang: language.tag(), AppBody { model } }
    }
}

/// The first-run flow over `model` until the open account went over to the
/// app; then the shell, which keeps the banner of the protection of this
/// device.
#[component]
pub fn AppBody(model: Signal<FirstRun>) -> Element {
    let (finished, tier) = {
        let state = model.read();
        (state.is_finished(), state.session().tier())
    };
    if finished {
        rsx! { ShellScreen { tier } }
    } else {
        rsx! { FirstRunFlow { model } }
    }
}

#[cfg(test)]
mod tests;
