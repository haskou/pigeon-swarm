// SPDX-License-Identifier: AGPL-3.0-only
//! The desktop client of Pigeon Swarm.
//!
//! Order of `main`, and why:
//!
//! 1. [`pigeon_client::secure_start`] is the first statement: core
//!    dumps off, `SSLKEYLOGFILE` refused and the random generator checked
//!    (`pigeon_sdk::check_generator`) before anything else exists.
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
//! 5. The start arguments, a closed list. A wrong list ends the process before
//!    any call of the window system, which on macOS would read `-Key value`
//!    pairs as settings of its own.
//! 6. The profile folder of the arguments, made for its owner only when it is
//!    missing and judged by the platform ([`pigeon_client::profile_dir::prepare`]):
//!    a link, a folder or a parent that others can reach ends the process before
//!    any window, and nothing is opened through a path the platform did not
//!    resolve.
//! 7. The messages of every shipped language, parsed once
//!    ([`pigeon_client::text::load`]): a file that does not parse, or a key with
//!    no English text, ends the process before any backend or window exists.
//! 8. The backends on that folder: the real account library on the thread of
//!    the first run, and the chat runtime on a thread of its own, which holds no
//!    account until the first run hands it one. Nothing in the folder is opened
//!    until the person starts a setup.
//! 9. The language: the one the settings file keeps, else that of the system
//!    when the client ships it, else English
//!    ([`pigeon_client::start_language`]).
//! 10. The one window, over those backends and those messages, in that
//!     language. Closing it drops the page and with it both backends, each of
//!     which awaits `Handle::close` on its account; only then does the event
//!     loop end the process. Nothing in the client calls `std::process::exit`
//!     (`clippy.toml`).

// A release build of this binary is compiled through `clippy-driver`
// (`bash tools/dev/product-artifact-check.sh build --release -p pigeon-client`; a release test
// build: `bash tools/dev/product-artifact-check.sh wrap cargo test --release -p pigeon-client`),
// so the shipped program is the linted program. A plain release build stops here.
#[cfg(all(not(clippy), not(debug_assertions)))]
compile_error!("release build without clippy-driver: use tools/dev/product-artifact-check.sh");

use std::process::ExitCode;

use pigeon_client::{report_hardening, secure_start};
use pigeon_platform::error_chain::chain_text;

/// Every block the process frees is zeroed first, in every crate: text nodes of a shown seed,
/// the copies of edit batches and event bodies the UI runtime drops, and their growth copies.
#[global_allocator]
static ALLOCATOR: dioxus_desktop::WipeOnFree = dioxus_desktop::WipeOnFree::system();

/// Prints the one error line of a refused start and gives the failure code.
fn refuse(error: &(dyn std::error::Error + 'static)) -> ExitCode {
    eprintln!("pigeon-client: {}", chain_text(error));
    ExitCode::FAILURE
}

fn main() -> ExitCode {
    match secure_start() {
        Ok(hardening) => report_hardening(hardening, &mut std::io::stderr()),
        Err(error) => return refuse(&error),
    }
    pigeon_client::startup::install_panic_hook();
    if let Err(error) =
        tracing::subscriber::set_global_default(pigeon_client::logging::subscriber(std::io::stderr))
    {
        return refuse(&error);
    }
    if let Err(error) = dioxus_desktop::scribble_freed_memory() {
        return refuse(&error);
    }
    let args = match pigeon_client::args::parse(std::env::args_os().skip(1)) {
        Ok(args) => args,
        Err(error) => return refuse(&error),
    };
    let profile_dir = match pigeon_client::profile_dir::prepare(&args.profile_dir) {
        Ok(profile_dir) => profile_dir,
        Err(error) => return refuse(&error),
    };
    let catalogue = match pigeon_client::text::load() {
        Ok(catalogue) => catalogue,
        Err(error) => return refuse(&error),
    };
    let backends = match pigeon_client::backend::start(profile_dir) {
        Ok(backends) => backends,
        Err(error) => return refuse(&error),
    };
    let start = pigeon_client::start_language(backends.language.saved());
    pigeon_client::app::launch(backends, catalogue, start)
}
