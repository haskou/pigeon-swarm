// SPDX-License-Identifier: AGPL-3.0-only
//! Why a start was refused, and whether the person sees it in a window.
//!
//! Every way `main` can stop is one variant of [`StartRefusal`], and [`form`]
//! is the one place that says which of them open a window
//! (`docs/security/desktop-client.md` rule 22). No window opens when the
//! process is not safe, when an argument was refused (the window system of
//! macOS reads the arguments as settings), or when there are no words, no
//! judged target or no thread for a webview. A system that cannot run the
//! sandbox of the webview gets a message with no webview. A window holds a fixed sentence
//! and at most one path: the text of a system error and the values of the
//! settings file go to standard error only.

use std::error::Error;
use std::io;
use std::path::{Path, PathBuf};

use dioxus_desktop::SandboxUnavailable;
use pigeon_platform::AclRefusal;
use pigeon_platform::data_dir::DataDirError;
use pigeon_platform::default_dir::DefaultDirError;
use pigeon_platform::target_gate::TargetRefused;
use thiserror::Error as ThisError;

use crate::args::ArgsError;
use crate::backend::BackendStartError;
use crate::profile_dir::ProfileDirError;
use crate::startup::StartupError;
use crate::text::common::{controls, window};
use crate::text::names::plain_path;
use crate::text::start::refusal;
use crate::text::{Message, StartError, Texts, UserText};

/// Another client holds `client.lock` of the folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ThisError)]
#[error("the profile folder is in use: another start of the client holds its client.lock")]
pub struct FolderInUse;

/// `client.lock` of the folder cannot be opened or locked.
#[derive(Debug, ThisError)]
#[error("the lock of the profile folder is broken: its client.lock cannot be used")]
pub struct ClientLockBroken(#[source] pub io::Error);

/// The process could not be started again with the variables that ask for the
/// sandbox of the webview.
#[derive(Debug, ThisError)]
#[error("the client could not start itself again with the sandbox of its webview")]
pub struct SandboxNotAsked(#[source] pub io::Error);

/// Why the client did not start.
#[derive(Debug)]
pub enum StartRefusal {
    /// A process guard failed or a refused variable is set.
    Guards(StartupError),
    /// Another log subscriber is already in place: the error of the log library.
    LogFilter(Box<dyn Error + Send + Sync>),
    /// The system allocator does not wipe freed blocks.
    Allocator(io::Error),
    /// The web process of the webview cannot be told to run in its sandbox.
    WebviewSandbox(SandboxNotAsked),
    /// The arguments are not the closed list.
    Arguments(ArgsError),
    /// The messages of the client cannot be used.
    Words(StartError),
    /// This system cannot run the web process of the webview in its sandbox.
    NoSandbox(SandboxUnavailable),
    /// No folder is named and the system gave no default one.
    DefaultFolder(DefaultDirError),
    /// The platform refused the profile folder.
    Folder(ProfileDirError),
    /// A client already runs on the folder.
    InUse {
        /// The folder, as the platform resolved it.
        folder: PathBuf,
    },
    /// The lock file of the client in the folder cannot be used.
    LockBroken {
        /// The folder, as the platform resolved it.
        folder: PathBuf,
        /// What the system answered.
        cause: ClientLockBroken,
    },
    /// This target opens no profile.
    Target(TargetRefused),
    /// The settings file was refused, or a backend did not start.
    Backend {
        /// The folder, as the platform resolved it.
        folder: PathBuf,
        /// What did not start.
        cause: BackendStartError,
    },
}

impl StartRefusal {
    /// The error of the line on standard error, with its causes.
    #[must_use]
    pub fn error(&self) -> &(dyn Error + 'static) {
        match self {
            Self::Guards(error) => error,
            Self::LogFilter(error) => error.as_ref(),
            Self::Allocator(error) => error,
            Self::WebviewSandbox(error) => error,
            Self::Arguments(error) => error,
            Self::Words(error) => error,
            Self::NoSandbox(error) => error,
            Self::DefaultFolder(error) => error,
            Self::Folder(error) => error,
            Self::InUse { .. } => &FolderInUse,
            Self::LockBroken { cause, .. } => cause,
            Self::Target(error) => error,
            Self::Backend { cause, .. } => cause,
        }
    }
}

/// What the window of a refused start says: one sentence, about one path at
/// most.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefusalNotice {
    /// A client already runs on this folder.
    InUse(UserText),
    /// `client.lock` in this folder cannot be used.
    LockBroken(UserText),
    /// Another user may reach this folder, parent or entry.
    NotPrivate(UserText),
    /// Nobody could check who may reach this folder, parent or entry.
    AccessNotChecked(UserText),
    /// This file of the folder has a second name, and nobody knows whose.
    SecondName(UserText),
    /// This temporary file of an earlier setup cannot be removed.
    Leftover(UserText),
    /// A link or a file is in the place of this folder.
    LinkOrFile(UserText),
    /// This folder could not be made or opened.
    NoAccess(UserText),
    /// The system gave no usable place for the folder.
    NoBase,
    /// `settings.toml` in this folder cannot be used.
    Settings(UserText),
}

/// How a refused start ends, after its line on standard error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefusalForm {
    /// The process ends with no window.
    NoWindow,
    /// A window says why, and the process ends when it is closed.
    Window(RefusalNotice),
    /// The same with no webview, because none may run: a message of the system
    /// with [`sandbox_words`].
    PlainWindow,
}

/// The title, the text and the button of the message about a system that cannot
/// run the sandbox of the webview.
#[must_use]
pub fn sandbox_words(texts: &Texts) -> [Message; 3] {
    [window::TITLE, refusal::SANDBOX, controls::CLOSE].map(|key| texts.plain(key))
}

/// The window of `refusal`, or none. The one table of this rule: a new refusal
/// does not compile until it has a row here.
#[must_use]
#[deny(clippy::wildcard_enum_match_arm)]
pub fn form(refusal: &StartRefusal) -> RefusalForm {
    let notice = match refusal {
        StartRefusal::Guards(_)
        | StartRefusal::LogFilter(_)
        | StartRefusal::Allocator(_)
        | StartRefusal::WebviewSandbox(_)
        | StartRefusal::Arguments(_)
        | StartRefusal::Words(_)
        | StartRefusal::Target(_)
        | StartRefusal::DefaultFolder(DefaultDirError::Unsupported)
        | StartRefusal::Folder(ProfileDirError::Unjudged(_))
        | StartRefusal::Backend {
            cause:
                BackendStartError::Runtime(_)
                | BackendStartError::Thread(_)
                | BackendStartError::ChatRuntime(_)
                | BackendStartError::ChatThread(_),
            ..
        } => return RefusalForm::NoWindow,
        StartRefusal::NoSandbox(_) => return RefusalForm::PlainWindow,
        StartRefusal::DefaultFolder(
            DefaultDirError::NoHome | DefaultDirError::RelativeBase { .. },
        ) => RefusalNotice::NoBase,
        StartRefusal::DefaultFolder(
            DefaultDirError::BaseUnavailable { base: path }
            | DefaultDirError::ParentNotMade { parent: path, .. },
        ) => RefusalNotice::NoAccess(shown(path)),
        StartRefusal::Folder(ProfileDirError::Folder(refused)) => match refused {
            DataDirError::UnsafeAncestor {
                ancestor: object, ..
            }
            | DataDirError::NotOwned { path: object, .. }
            | DataDirError::OpenToOthers { path: object, .. }
            | DataDirError::ExtendedAcl {
                object,
                reason: AclRefusal::GrantsAccess,
                ..
            } => RefusalNotice::NotPrivate(shown(object)),
            DataDirError::ExtendedAcl {
                object,
                reason: AclRefusal::Unreadable,
                ..
            } => RefusalNotice::AccessNotChecked(shown(object)),
            DataDirError::ForeignEntry { path, entry, .. } => {
                RefusalNotice::NotPrivate(shown(&path.join(entry)))
            }
            DataDirError::HardLinked { path, entry, .. } => {
                RefusalNotice::SecondName(shown(&path.join(entry)))
            }
            DataDirError::Sweep { path, entry, .. } => {
                RefusalNotice::Leftover(shown(&path.join(entry)))
            }
            DataDirError::Symlink { path } | DataDirError::NotADirectory { path } => {
                RefusalNotice::LinkOrFile(shown(path))
            }
            // The last two belong to the lock of the node: the folder of a
            // profile never answers them.
            DataDirError::NoName { path }
            | DataDirError::ParentMissing { path, .. }
            | DataDirError::Missing { path }
            | DataDirError::Create { path, .. }
            | DataDirError::Open { path, .. }
            | DataDirError::Read { path, .. }
            | DataDirError::Locked { path }
            | DataDirError::Lock { path, .. } => RefusalNotice::NoAccess(shown(path)),
            DataDirError::Unsupported { .. } => return RefusalForm::NoWindow,
        },
        StartRefusal::InUse { folder } => RefusalNotice::InUse(shown(folder)),
        StartRefusal::LockBroken { folder, .. } => RefusalNotice::LockBroken(shown(folder)),
        StartRefusal::Backend {
            folder,
            cause: BackendStartError::Settings(_) | BackendStartError::Library(_),
        } => RefusalNotice::Settings(shown(folder)),
    };
    RefusalForm::Window(notice)
}

/// `path` as a text from outside the program, ready for a sentence.
fn shown(path: &Path) -> UserText {
    UserText::new(plain_path(path))
}

#[cfg(test)]
mod tests;
