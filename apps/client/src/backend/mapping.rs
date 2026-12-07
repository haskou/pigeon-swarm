// SPDX-License-Identifier: AGPL-3.0-only
//! From a value of the account library to a typed state of the port. One
//! function per call.
//!
//! The error types of the library are open (`non_exhaustive`), so each
//! function ends in one wildcard arm. That arm gives the one generic state of
//! its call, after the class of a key-store failure where the library names
//! one. No other file of the client has a wildcard arm over a library value,
//! and no text of an error is read here or anywhere: a state is picked by
//! variant only.

use pigeon_sdk::{
    HandleError, LinkingCodeError, ProfileError,
    error::{SdkError, TransportError},
    handle::PublicationState,
    profile::{FirstRunChoice, KeyProtection, KeyStoreClass},
};

use crate::port::first_run::{
    CreateFault, Findability, LowerTierChoice, NamesFault, NodeRefusal, ProfileStart,
    ProtectRefusal, PublishFault, SeedFault, SessionFault, Tier, UnlockFault,
};

/// The first-run choice of the library for the choice of the person.
pub(super) const fn first_run_choice(choice: LowerTierChoice) -> FirstRunChoice {
    match choice {
        LowerTierChoice::FollowSelection => FirstRunChoice::FollowSelection,
        LowerTierChoice::PasswordOnlyIfStoreCannotAnswer => {
            FirstRunChoice::PasswordOnlyIfStoreCannotAnswer
        }
    }
}

/// The publication state of the library for the choice of the person.
pub(super) const fn publication_state(findable: Findability) -> PublicationState {
    match findable {
        Findability::NotPublished => PublicationState::NotPublished,
        Findability::FullUsernameOnly => PublicationState::FullHandleOnly,
        Findability::ByName => PublicationState::FindableByName,
    }
}

/// What the profile folder holds, from the answer to "is a profile made here".
pub(super) const fn profile_start(exists: &Result<bool, ProfileError>) -> ProfileStart {
    match exists {
        Ok(false) => ProfileStart::Fresh,
        // The library reads no protection before the password yet.
        Ok(true) => ProfileStart::ProfileExists { tier: None },
        Err(ProfileError::TargetRefused(_)) => ProfileStart::TargetRefused,
        Err(_) => ProfileStart::Unclassified,
    }
}

/// Why a typed node address was refused. The check of the library has one
/// refusal and does not say which rule failed, so the port has one too.
pub(super) const fn node_refusal(_refusal: LinkingCodeError) -> NodeRefusal {
    NodeRefusal::Malformed
}

/// The class of a key-store failure, as the library names it.
enum KeyStore {
    /// The store cannot answer now.
    Temporary,
    /// The store lost what it held.
    Lost,
    /// The error is no key-store failure.
    NotTheCause,
}

const fn key_store(error: &ProfileError) -> KeyStore {
    match error.key_store_class() {
        Some(KeyStoreClass::Temporary) => KeyStore::Temporary,
        Some(KeyStoreClass::KeyLost) => KeyStore::Lost,
        None => KeyStore::NotTheCause,
    }
}

/// Why the password was not taken for a new profile.
pub(super) const fn protect_refusal(error: &ProfileError) -> ProtectRefusal {
    match error {
        ProfileError::AlreadyExists | ProfileError::AccountMismatch => {
            ProtectRefusal::ProfileExists
        }
        ProfileError::AlreadyOpen => ProtectRefusal::ProfileOpenElsewhere,
        ProfileError::TargetRefused(_) => ProtectRefusal::TargetRefused,
        ProfileError::Password(_) | ProfileError::PasswordEncoding => {
            ProtectRefusal::PasswordRefused
        }
        _ => match key_store(error) {
            KeyStore::Temporary => ProtectRefusal::KeyStoreTemporary,
            KeyStore::Lost => ProtectRefusal::KeyStoreLost,
            KeyStore::NotTheCause => ProtectRefusal::Unclassified,
        },
    }
}

/// Why the profile was not made.
pub(super) const fn create_fault(error: &ProfileError) -> CreateFault {
    match error {
        ProfileError::AlreadyExists | ProfileError::AccountMismatch => CreateFault::ProfileExists,
        ProfileError::AlreadyOpen => CreateFault::ProfileOpenElsewhere,
        ProfileError::TargetRefused(_) => CreateFault::TargetRefused,
        ProfileError::IncompleteCreation => CreateFault::IncompleteCreation,
        _ => match key_store(error) {
            KeyStore::Temporary => CreateFault::KeyStoreTemporary,
            KeyStore::Lost => CreateFault::KeyStoreLost,
            KeyStore::NotTheCause => CreateFault::Unclassified,
        },
    }
}

/// The protection of a profile that was just made. A level this client has no
/// name for, and a level the profile cannot give, are both "not recognised":
/// no level is guessed.
pub(super) const fn tier(protection: &Result<KeyProtection, ProfileError>) -> Tier {
    match protection {
        Ok(KeyProtection::OsKeychain) => Tier::SystemLogin,
        Ok(KeyProtection::PasswordOnly) => Tier::PasswordOnly,
        Ok(_) | Err(_) => Tier::Unrecognised,
    }
}

/// Why no seed could be made and shown.
pub(super) const fn reveal_fault(error: &SdkError) -> SeedFault {
    match error {
        SdkError::SeedAlreadyDisplayed(_) => SeedFault::AlreadyShown,
        SdkError::SeedConfirmation(_) => SeedFault::NotShown,
        // `SdkError::Crypto` is the one error of the generation; anything
        // else has the same meaning for the person: no seed.
        _ => SeedFault::CouldNotMake,
    }
}

/// Why the typed group could not be checked.
pub(super) const fn confirm_fault(error: &SdkError) -> SeedFault {
    match error {
        SdkError::SeedAlreadyDisplayed(_) => SeedFault::AlreadyShown,
        SdkError::SeedConfirmation(_) => SeedFault::NotShown,
        _ => SeedFault::NoSeed,
    }
}

/// What a failure of the transport means for the person.
pub(super) enum Reach {
    /// The address was refused before any dial.
    AddressRefused,
    /// The node did not answer.
    Unreachable,
    /// The node answered and refused.
    Refused,
}

pub(super) const fn reach(error: &TransportError) -> Reach {
    match error {
        TransportError::InvalidAddress => Reach::AddressRefused,
        TransportError::Build(_)
        | TransportError::Connect(_)
        | TransportError::Request(_)
        | TransportError::TimedOut => Reach::Unreachable,
        TransportError::Rejected(_)
        | TransportError::DirectoryRefused { .. }
        | TransportError::TimestampRefused { .. }
        | TransportError::UnexpectedResponse
        | TransportError::Proof(_) => Reach::Refused,
    }
}

/// Why the account was not published.
pub(super) const fn publish_fault(error: &SdkError) -> PublishFault {
    match error {
        SdkError::Transport(transport) => match reach(transport) {
            Reach::AddressRefused => PublishFault::AddressRefused,
            Reach::Unreachable => PublishFault::Unreachable,
            Reach::Refused => PublishFault::Refused,
        },
        SdkError::NotServedBack => PublishFault::Refused,
        _ => PublishFault::Unclassified,
    }
}

/// Why the account was not opened.
pub(super) const fn session_fault(error: &HandleError) -> SessionFault {
    match error {
        HandleError::OpenFailed(profile) => match key_store(profile) {
            KeyStore::Temporary => SessionFault::KeyStoreTemporary,
            KeyStore::Lost | KeyStore::NotTheCause => SessionFault::Unclassified,
        },
        _ => SessionFault::Unclassified,
    }
}

/// The kind of a failed open, read from the variants the client can match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum OpenKind {
    /// Another process holds the lock of the profile.
    AlreadyOpen,
    /// This build opens no profile on this operating system.
    TargetRefused,
    /// The profile changed between the check and the open.
    IncompleteCreation,
    /// Any other refusal of the open.
    Other,
    /// The account library failed after the open, or before it began.
    NotOpenFailed,
}

/// Why an unlock did not open the account, from the class of a key-store
/// failure and the kind of the failure.
///
/// The library does not yet tell a wrong password from short memory, a failed
/// allocation, a damaged file or a missing profile, nor a key store that
/// cannot answer from one that answered with something unexpected. Each of
/// those is [`UnlockFault::Unclassified`]: no class is guessed, and a key
/// store that cannot answer is never shown as a lost key.
pub(super) const fn classify(class: Option<KeyStoreClass>, kind: OpenKind) -> UnlockFault {
    match (class, kind) {
        (Some(KeyStoreClass::KeyLost), _) => UnlockFault::KeyLost,
        // TODO(PS-1837): the key store that cannot answer, apart from the
        // one that answered with something unexpected (G3).
        (Some(KeyStoreClass::Temporary), _) => UnlockFault::Unclassified,
        (None, OpenKind::AlreadyOpen) => UnlockFault::OpenElsewhere,
        (None, OpenKind::TargetRefused) => UnlockFault::TargetRefused,
        (None, OpenKind::IncompleteCreation | OpenKind::Other | OpenKind::NotOpenFailed) => {
            UnlockFault::Unclassified
        }
    }
}

/// Why an unlock did not open the account.
pub(super) const fn unlock_fault(error: &HandleError) -> UnlockFault {
    match error {
        HandleError::OpenFailed(profile) => classify(profile.key_store_class(), open_kind(profile)),
        _ => classify(None, OpenKind::NotOpenFailed),
    }
}

/// The kind of a refused open.
const fn open_kind(error: &ProfileError) -> OpenKind {
    match error {
        ProfileError::AlreadyOpen => OpenKind::AlreadyOpen,
        ProfileError::TargetRefused(_) => OpenKind::TargetRefused,
        ProfileError::IncompleteCreation => OpenKind::IncompleteCreation,
        _ => OpenKind::Other,
    }
}

/// Why the display name or the username was not published.
pub(super) const fn names_fault(error: &HandleError) -> NamesFault {
    match error {
        HandleError::Sdk(SdkError::ProfileRefused(_)) => NamesFault::DisplayNameRefused,
        HandleError::UsernameName(_) => NamesFault::UsernameFormat,
        HandleError::Username(_) => NamesFault::UsernameNotPublished,
        HandleError::Sdk(SdkError::Transport(transport)) => match reach(transport) {
            Reach::Unreachable => NamesFault::Unreachable,
            Reach::Refused => NamesFault::Refused,
            Reach::AddressRefused => NamesFault::Unclassified,
        },
        _ => NamesFault::Unclassified,
    }
}

#[cfg(test)]
mod tests;
