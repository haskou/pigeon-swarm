// SPDX-License-Identifier: AGPL-3.0-only
//! The desktop client of Pigeon Swarm.
//!
//! Order of `main`, and why:
//!
//! 1. [`pigeon_client::secure_start`] is the first statement: core
//!    dumps off, the random generator checked (`pigeon_sdk::check_generator`),
//!    `SSLKEYLOGFILE` refused and the cryptographic self-test passed
//!    (`pigeon_sdk::self_test`) before anything else exists.
//! 2. [`pigeon_client::startup::install_panic_hook`]: a panic of any thread
//!    prints one fixed line from here on, with no message and no place. It
//!    comes before any thread is started and before any secret is held.
//! 3. The log filter ([`pigeon_client::logging::subscriber`]) over stderr, as
//!    the global subscriber: fixed levels, the runtime and the libraries
//!    capped, no file, no system log. A subscriber that is already set ends the
//!    start. It comes before any thread is started.
//! 4. On macOS the process starts itself again, same program and arguments,
//!    with the switch that makes the system allocator wipe every freed block
//!    ([`dioxus_desktop::scribble_freed_memory`]); [`ALLOCATOR`] wipes the Rust
//!    blocks. Both before any window, thread of the client or secret exists.
//! 5. On Linux the process starts itself again in the same way, with the variables
//!    that make the webview library run its web process in its sandbox
//!    ([`dioxus_desktop::prepare_webkit_environment`]).
//! 6. The start arguments, a closed list. A wrong list ends the process before
//!    any call of the window system, which on macOS would read `-Key value`
//!    pairs as settings of its own.
//! 7. The messages of every shipped language, parsed once
//!    ([`pigeon_client::text::load`]): a file that does not parse, or a key with
//!    no English text, ends the process. They come before the folder, so a
//!    refused folder can be told in a window.
//! 8. A look whether this system can run that sandbox
//!    ([`dioxus_desktop::check_webkit_sandbox`]). When it cannot, a message with
//!    no webview says so and the process ends. It comes before the folder,
//!    whose choice already makes the parent folders.
//! 9. The profile folder: the one of the arguments or, with none, the default
//!    folder of the user ([`pigeon_client::start_folder::choose`]). It is made
//!    for its owner only when it is missing, judged by the platform, and its
//!    `client.lock` is held to the end of the process
//!    ([`pigeon_client::start_folder::open`]): a folder that others can reach,
//!    or that another client uses, ends the start.
//! 10. The backends on that folder: the real account library on the thread of
//!     the first run, and the chat runtime on a thread of its own, which holds no
//!     account until the first run hands it one. No account in the folder is
//!     opened until the person starts a setup or an unlock.
//! 11. The language: the one the settings file keeps, else that of the system
//!     when the client ships it, else English
//!     ([`pigeon_client::start_language`]).
//! 12. The one window, over those backends and those messages, in that
//!     language. Closing it drops the page and with it both backends, each of
//!     which awaits `Handle::close` on its account; only then does the event
//!     loop end the process. Nothing in the client calls `std::process::exit`
//!     (`clippy.toml`).
//!
//! Every refusal prints one line on standard error. The one of step 8 also shows
//! a plain message. From step 9 on, the ones that
//! [`pigeon_client::start_refusal::form`] names also open a window that says
//! why, over no backend.

// A release build of this binary is compiled through `clippy-driver`
// (`bash tools/dev/product-artifact-check.sh build --release -p pigeon-client`; a release test
// build: `bash tools/dev/product-artifact-check.sh wrap cargo test --release -p pigeon-client`),
// so the shipped program is the linted program. A plain release build stops here.
#[cfg(all(not(clippy), not(debug_assertions)))]
compile_error!("release build without clippy-driver: use tools/dev/product-artifact-check.sh");

use std::io::Write as _;
use std::process::ExitCode;
use std::rc::Rc;

use pigeon_client::screens::removed::deletion::ProfileFolder;
use pigeon_client::start_refusal::{
    RefusalForm, SandboxNotAsked, StartRefusal, form, sandbox_words,
};
use pigeon_client::text::names::whole_path;
use pigeon_client::text::{Catalogue, Texts};
use pigeon_client::{app, report_hardening, secure_start, start_folder, start_language};
use pigeon_platform::default_dir::default_profile_dir;
use pigeon_platform::error_chain::chain_text;

/// Every block that Rust code frees is zeroed first, in every crate: text nodes of a shown seed,
/// the copies of edit batches and event bodies the UI runtime drops, and their growth copies.
#[global_allocator]
static ALLOCATOR: dioxus_desktop::WipeOnFree = dioxus_desktop::WipeOnFree::system();

/// Ends a refused start: its one line on standard error, then the window its
/// kind asks for, in the language of the system. Before the messages are
/// parsed there are no `words`, and so no window.
fn refuse(refusal: &StartRefusal, words: Option<Catalogue>) -> ExitCode {
    // A closed standard error must not keep the window from the person.
    let _ = writeln!(
        std::io::stderr(),
        "pigeon-client: {}",
        chain_text(refusal.error())
    );
    match (form(refusal), words) {
        (RefusalForm::Window(notice), Some(catalogue)) => {
            app::launch_refusal(notice, catalogue, start_language(None))
        }
        (RefusalForm::PlainWindow, Some(catalogue)) => {
            let texts = Texts::new(Rc::new(catalogue), start_language(None));
            let [title, text, close] = sandbox_words(&texts);
            dioxus_desktop::show_plain_message(&title, &text, &close);
            ExitCode::FAILURE
        }
        (RefusalForm::Window(_) | RefusalForm::PlainWindow, None) | (RefusalForm::NoWindow, _) => {
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    match secure_start() {
        Ok(hardening) => report_hardening(hardening, &mut std::io::stderr()),
        Err(error) => return refuse(&StartRefusal::Guards(error), None),
    }
    pigeon_client::startup::install_panic_hook();
    if let Err(error) =
        tracing::subscriber::set_global_default(pigeon_client::logging::subscriber(std::io::stderr))
    {
        return refuse(&StartRefusal::LogFilter(error.into()), None);
    }
    if let Err(error) = dioxus_desktop::scribble_freed_memory() {
        return refuse(&StartRefusal::Allocator(error), None);
    }
    if let Err(error) = dioxus_desktop::prepare_webkit_environment() {
        return refuse(&StartRefusal::WebviewSandbox(SandboxNotAsked(error)), None);
    }
    let args = match pigeon_client::args::parse(std::env::args_os().skip(1)) {
        Ok(args) => args,
        Err(error) => return refuse(&StartRefusal::Arguments(error), None),
    };
    let catalogue = match pigeon_client::text::load() {
        Ok(catalogue) => catalogue,
        Err(error) => return refuse(&StartRefusal::Words(error), None),
    };
    // Before the folder is chosen: the choice already makes the parent folders.
    if let Err(error) = dioxus_desktop::check_webkit_sandbox() {
        return refuse(&StartRefusal::NoSandbox(error), Some(catalogue));
    }
    // Held by this binding to the end of the process: neither window returns.
    // `backend::start`, the only way `main` starts a backend, takes this value,
    // so the build refuses a start without the lock. That `main` keeps it while
    // the window is open is seen only by hand, with a second start on the same
    // folder: no automated test repeats it.
    let folder = match start_folder::choose(args.profile_dir, default_profile_dir)
        .and_then(|folder| start_folder::open(&folder))
    {
        Ok(folder) => folder,
        Err(refusal) => return refuse(&refusal, Some(catalogue)),
    };
    let shown = ProfileFolder(whole_path(folder.path()));
    let backends = match pigeon_client::backend::start(&folder) {
        Ok(backends) => backends,
        Err(cause) => {
            let refusal = StartRefusal::Backend {
                folder: folder.path().to_owned(),
                cause,
            };
            return refuse(&refusal, Some(catalogue));
        }
    };
    let start = start_language(backends.language.saved());
    app::launch(backends, catalogue, start, shown)
}
