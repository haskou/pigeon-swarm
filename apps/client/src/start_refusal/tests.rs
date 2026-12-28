// SPDX-License-Identifier: AGPL-3.0-only
//! The table of the refusals, one row for each variant, and the line each
//! prints.

use std::io;
use std::path::{Path, PathBuf};

use dioxus_desktop::SandboxUnavailable;
use pigeon_platform::data_dir::DataDirError;
use pigeon_platform::default_dir::DefaultDirError;
use pigeon_platform::error_chain::chain_text;
use pigeon_platform::key_files::SettingsFileError;
use pigeon_platform::target_gate::TargetRefused;

use super::{
    ClientLockBroken, RefusalForm, RefusalNotice, SandboxNotAsked, StartRefusal, form,
    sandbox_words,
};
use crate::args::ArgsError;
use crate::backend::BackendStartError;
use crate::backend::settings::{LibraryRefusal, LibrarySettings, LoadError};
use crate::model::settings::{Limits, Range, Settings};
use crate::profile_dir::ProfileDirError;
use crate::startup::StartupError;
use crate::test_probes::{catalogue, user};
use crate::text::{Language, StartError, Texts, UserText};

const FOLDER: &str = "/home/ada/profile";

fn folder() -> PathBuf {
    PathBuf::from(FOLDER)
}

fn failed() -> io::Error {
    io::Error::other("planted system text")
}

/// The refusal of a folder the platform judged.
fn judged(refused: DataDirError) -> StartRefusal {
    StartRefusal::Folder(ProfileDirError::Folder(refused))
}

fn backend(cause: BackendStartError) -> StartRefusal {
    StartRefusal::Backend {
        folder: folder(),
        cause,
    }
}

fn assert_no_window(refusal: &StartRefusal) {
    assert_eq!(form(refusal), RefusalForm::NoWindow, "{refusal:?}");
}

fn assert_window(refusal: &StartRefusal, notice: fn(UserText) -> RefusalNotice, path: &str) {
    assert_eq!(
        form(refusal),
        RefusalForm::Window(notice(user(path))),
        "{refusal:?}"
    );
}

#[test]
fn a_refused_guard_opens_no_window() {
    assert_no_window(&StartRefusal::Guards(StartupError::Process(
        pigeon_platform::KeyLogEnvSet.into(),
    )));
}

#[test]
fn a_log_filter_that_is_already_set_opens_no_window() {
    assert_no_window(&StartRefusal::LogFilter(failed().into()));
}

#[test]
fn an_allocator_that_does_not_wipe_opens_no_window() {
    assert_no_window(&StartRefusal::Allocator(failed()));
}

#[test]
fn a_webview_without_its_sandbox_opens_no_window() {
    let refusal = StartRefusal::WebviewSandbox(SandboxNotAsked(failed()));
    assert_no_window(&refusal);
    assert_eq!(
        chain_text(refusal.error()),
        "the client could not start itself again with the sandbox of its webview: planted system text"
    );
}

#[test]
fn a_system_that_cannot_run_the_sandbox_gets_a_message_with_no_webview() {
    let refusal = StartRefusal::NoSandbox(SandboxUnavailable);
    assert_eq!(form(&refusal), RefusalForm::PlainWindow);
    assert_eq!(
        chain_text(refusal.error()),
        "the sandbox of the webview cannot run on this system: bubblewrap (bwrap) could not make \
         a user namespace, or bwrap or xdg-dbus-proxy is missing; refusing to start without it"
    );
}

#[test]
fn the_message_about_the_sandbox_is_whole_in_both_languages() {
    let words =
        |language| sandbox_words(&Texts::new(catalogue().0, language)).map(|m| m.to_string());
    assert_eq!(
        words(Language::ENGLISH),
        [
            "Pigeon Swarm",
            "Pigeon Swarm cannot start on this computer. The part that draws its window runs only in a sandbox, which limits what that part can reach. This system does not allow the sandbox, or a program it needs is missing. No account was opened and nothing was changed. Ask the person who manages this computer to install bubblewrap and xdg-dbus-proxy, and to allow bubblewrap to make user namespaces.",
            "Close",
        ]
    );
    assert_eq!(
        words(Language::SPANISH),
        [
            "Pigeon Swarm",
            "Pigeon Swarm no puede iniciarse en este equipo. La parte que dibuja su ventana solo funciona dentro de un entorno aislado (sandbox), que limita a qué puede acceder esa parte. Este sistema no permite ese entorno, o falta un programa que necesita. No se abrió ninguna cuenta y no se cambió nada. Pide a la persona que administra este equipo que instale bubblewrap y xdg-dbus-proxy, y que permita a bubblewrap crear user namespaces (espacios de nombres de usuario).",
            "Cerrar",
        ]
    );
}

#[test]
fn the_look_at_the_sandbox_comes_after_the_words_and_before_the_folder() {
    let main = include_str!("../main.rs");
    let at = |call: &str| {
        assert_eq!(main.matches(call).count(), 1, "{call}");
        main.find(call).unwrap()
    };
    let look = at("= dioxus_desktop::check_webkit_sandbox() {");
    assert!(at("= dioxus_desktop::prepare_webkit_environment() {") < look);
    assert!(at("match pigeon_client::text::load() {") < look);
    assert!(look < at("match start_folder::choose(args.profile_dir, default_profile_dir)"));
}

#[test]
fn a_refused_argument_opens_no_window() {
    for error in [
        ArgsError::MissingValue,
        ArgsError::Repeated,
        ArgsError::EmptyPath,
        ArgsError::RelativePath,
        ArgsError::ParentStep,
        ArgsError::Unknown { position: 1 },
    ] {
        assert_no_window(&StartRefusal::Arguments(error));
    }
}

#[test]
fn messages_that_cannot_be_used_open_no_window() {
    assert_no_window(&StartRefusal::Words(StartError::Parse { tag: "en" }));
}

#[test]
fn a_target_that_opens_no_profile_opens_no_window() {
    assert_no_window(&StartRefusal::Target(TargetRefused));
    assert_no_window(&StartRefusal::DefaultFolder(DefaultDirError::Unsupported));
}

#[test]
fn a_folder_nobody_can_judge_opens_no_window() {
    let unsupported = || DataDirError::Unsupported { path: folder() };
    assert_no_window(&StartRefusal::Folder(ProfileDirError::Unjudged(
        unsupported(),
    )));
    assert_no_window(&judged(unsupported()));
}

#[test]
fn a_runtime_or_a_thread_that_did_not_start_opens_no_window() {
    for cause in [
        BackendStartError::Runtime(failed()),
        BackendStartError::Thread(failed()),
        BackendStartError::ChatRuntime(failed()),
        BackendStartError::ChatThread(failed()),
    ] {
        assert_no_window(&backend(cause));
    }
}

#[test]
fn no_home_and_a_relative_base_say_that_there_is_no_place_for_the_folder() {
    for error in [
        DefaultDirError::NoHome,
        DefaultDirError::RelativeBase {
            base: PathBuf::from("data"),
        },
    ] {
        assert_eq!(
            form(&StartRefusal::DefaultFolder(error)),
            RefusalForm::Window(RefusalNotice::NoBase)
        );
    }
}

#[test]
fn a_base_that_is_not_there_is_named_as_a_place_with_no_access() {
    for error in [
        DefaultDirError::BaseUnavailable {
            base: PathBuf::from("/media/disk"),
        },
        DefaultDirError::ParentNotMade {
            parent: PathBuf::from("/media/disk"),
            os_error: Some(28),
        },
    ] {
        assert_window(
            &StartRefusal::DefaultFolder(error),
            RefusalNotice::NoAccess,
            "/media/disk",
        );
    }
}

#[test]
fn a_folder_others_can_reach_names_the_object_to_correct() {
    for (refused, object) in [
        (
            DataDirError::UnsafeAncestor {
                path: folder(),
                ancestor: PathBuf::from("/home/ada"),
                owner: 1000,
                mode: 0o775,
                user: 1000,
            },
            "/home/ada",
        ),
        (
            DataDirError::NotOwned {
                path: folder(),
                owner: 0,
                user: 1000,
            },
            FOLDER,
        ),
        (
            DataDirError::OpenToOthers {
                path: folder(),
                mode: 0o755,
            },
            FOLDER,
        ),
        (
            DataDirError::ExtendedAcl {
                path: folder(),
                object: PathBuf::from("/home"),
                reason: pigeon_platform::AclRefusal::GrantsAccess,
            },
            "/home",
        ),
        (
            DataDirError::ForeignEntry {
                path: folder(),
                entry: "planted.db".to_owned(),
                owner: 1001,
                user: 1000,
            },
            "/home/ada/profile/planted.db",
        ),
    ] {
        assert_window(&judged(refused), RefusalNotice::NotPrivate, object);
    }
}

#[test]
fn an_access_list_that_could_not_be_read_names_its_object_and_blames_no_other_user() {
    let refusal = judged(DataDirError::ExtendedAcl {
        path: folder(),
        object: PathBuf::from("/home"),
        reason: pigeon_platform::AclRefusal::Unreadable,
    });
    assert_window(&refusal, RefusalNotice::AccessNotChecked, "/home");
}

#[test]
fn a_file_with_a_second_name_names_that_file_and_blames_no_other_user() {
    let refusal = judged(DataDirError::HardLinked {
        path: folder(),
        entry: "profile.db".to_owned(),
        links: 2,
    });
    assert_window(
        &refusal,
        RefusalNotice::SecondName,
        "/home/ada/profile/profile.db",
    );
    let line = chain_text(refusal.error());
    assert!(!line.contains("another user"), "{line}");
}

#[test]
fn a_temporary_that_cannot_be_removed_says_so_and_names_it() {
    let refusal = judged(DataDirError::Sweep {
        path: folder(),
        entry: "profile.db.rootkey.tmp-0".to_owned(),
        source: failed(),
    });
    assert_window(
        &refusal,
        RefusalNotice::Leftover,
        "/home/ada/profile/profile.db.rootkey.tmp-0",
    );
    let line = chain_text(refusal.error());
    assert!(!line.contains("another user"), "{line}");
}

#[test]
fn a_link_or_a_file_in_place_of_the_folder_says_so() {
    for refused in [
        DataDirError::Symlink { path: folder() },
        DataDirError::NotADirectory { path: folder() },
    ] {
        assert_window(&judged(refused), RefusalNotice::LinkOrFile, FOLDER);
    }
}

#[test]
fn a_folder_that_cannot_be_made_or_opened_says_so() {
    for refused in [
        DataDirError::NoName { path: folder() },
        DataDirError::ParentMissing {
            path: folder(),
            source: failed(),
        },
        DataDirError::Missing { path: folder() },
        DataDirError::Create {
            path: folder(),
            source: failed(),
        },
        DataDirError::Open {
            path: folder(),
            source: failed(),
        },
        DataDirError::Read {
            path: folder(),
            source: failed(),
        },
        DataDirError::Locked { path: folder() },
        DataDirError::Lock {
            path: folder(),
            source: failed(),
        },
    ] {
        assert_window(&judged(refused), RefusalNotice::NoAccess, FOLDER);
    }
}

#[test]
fn a_folder_in_use_and_a_broken_lock_have_windows_of_their_own() {
    assert_window(
        &StartRefusal::InUse { folder: folder() },
        RefusalNotice::InUse,
        FOLDER,
    );
    assert_window(
        &StartRefusal::LockBroken {
            folder: folder(),
            cause: ClientLockBroken(failed()),
        },
        RefusalNotice::LockBroken,
        FOLDER,
    );
}

/// The refusal of a page size the parser took, over limits wider than those of
/// the library.
fn refused_by_the_library() -> LibraryRefusal {
    let range = |default| Range {
        min: 0,
        max: 10_000,
        default,
    };
    let wide = Limits::new(range(50), 1, (15, 45), range(1000));
    let settings = Settings::parse(b"history_page_size = 0", &wide, |_address| true)
        .expect("the wide limits take the file");
    LibrarySettings::of(&settings).expect_err("the library refuses an empty page")
}

#[test]
fn a_refused_settings_file_names_its_folder() {
    for cause in [
        BackendStartError::Settings(LoadError::File(SettingsFileError::TooLarge)),
        BackendStartError::Library(refused_by_the_library()),
    ] {
        assert_window(&backend(cause), RefusalNotice::Settings, FOLDER);
    }
}

#[test]
fn a_path_in_a_notice_holds_no_control_character() {
    let refusal = StartRefusal::InUse {
        folder: Path::new("/home/a\nda\u{1b}[2J/p").to_owned(),
    };

    assert_window(
        &refusal,
        RefusalNotice::InUse,
        "/home/a\u{fffd}da\u{fffd}[2J/p",
    );
}

#[test]
fn the_line_of_a_refusal_is_the_chain_of_its_own_error() {
    for (refusal, line) in [
        (
            StartRefusal::Arguments(ArgsError::MissingValue),
            "--profile-dir needs a path after it",
        ),
        (
            StartRefusal::InUse { folder: folder() },
            "the profile folder is in use: another start of the client holds its client.lock",
        ),
        (
            StartRefusal::LockBroken {
                folder: folder(),
                cause: ClientLockBroken(failed()),
            },
            "the lock of the profile folder is broken: its client.lock cannot be used: \
             planted system text",
        ),
        (
            backend(BackendStartError::ChatThread(failed())),
            "cannot start the chat thread: planted system text",
        ),
    ] {
        assert_eq!(chain_text(refusal.error()), line);
    }
}
