// SPDX-License-Identifier: AGPL-3.0-only
//! From a value of the account library to a typed state of the port, for the
//! calls of the first run, the unlock and the nodes, and for what the other
//! mappings of the backend share. One function per call.
//!
//! The error types of the library are open (`non_exhaustive`), so each
//! function ends in one wildcard arm. That arm gives the one generic state of
//! its call, after the class of a key-store failure where the library names
//! one. Only the backend has such an arm: the other mappings, beside the calls
//! they serve, end the same way, and nothing above the port sees a library
//! value. No text of an error is read here or anywhere: a state is picked by
//! variant only. The one exception is [`long_address_refusal`], which chooses the
//! words of a refused long node address from the text the person typed, never
//! from an error text; whether the address is accepted stays the library's
//! decision.
//!
//! Why a rotation waits is a closed type of the library, so [`removal_wait`]
//! names every cause and has no wildcard arm: a new cause does not compile.

use std::num::NonZeroUsize;
use std::time::SystemTime;

use pigeon_sdk::{
    HandleError, ProfileError, RecoveryError, RotationRetryCause, UnfinishedState,
    error::{SdkError, SeedRefusalKind, TransportError},
    handle::PublicationState,
    node_address::{ConnectFailure, NodeAddressError, ReachError},
    profile::{
        FirstRunChoice, KeyStoreClass, MemoryShortfall, NodeFaultCause, PasswordRefusalKind,
        ProfileRemoved, ProtectionLevel, StoredProfile, TierOffer, UnlockHint, UnlockMode,
        UnlockRefusal,
    },
    recovery::Removal,
};

use super::sdk_first_run::node::{reached_of, stored_node};
use crate::port::chat::Findable;
use crate::port::deletion::{LeftBehind, RemainsEnd, RemainsFault};
use crate::port::devices::RemovalWait;
use crate::port::first_run::{
    CharacterPlace, CreateFault, DifferentNode, FindFault, GroupPlaces, IdOrigin, Leftover, Lookup,
    LowerTierChoice, MemorySize, NamesFault, NodeId, NodeRefusal, OpenStop, ProfileStart,
    ProtectRefusal, PublishFault, RemovedBecause, RestoreFault, SeedFault, SeedProblem,
    SendAgainFault, SessionFault, Tier, UnlockFault, Unsendable,
};
use crate::port::password::{BrokenRule, ChangeFault};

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
pub(super) const fn publication_state(findable: Findable) -> PublicationState {
    match findable {
        Findable::NotPublished => PublicationState::NotPublished,
        Findable::FullUsernameOnly => PublicationState::FullHandleOnly,
        Findable::ByName => PublicationState::FindableByName,
    }
}

/// What the profile folder holds, from what the library read in it. `hint` is
/// the label of the key file of a whole profile. `new` is what the library says
/// of a new profile where it found nothing stored: it says nothing of a database
/// that has no key file, and refuses to make a profile over it.
///
/// The check is asked with an empty password, so its refusal is the last one of
/// a folder that takes a new profile.
pub(super) const fn profile_start(
    stored: &Result<StoredProfile, ProfileError>,
    hint: Option<&Result<UnlockHint, ProfileError>>,
    new: Option<&Result<(), ProfileError>>,
) -> ProfileStart {
    match stored {
        Ok(StoredProfile::Nothing) => match new {
            Some(Ok(()) | Err(ProfileError::Password(_))) => ProfileStart::Fresh,
            Some(Err(ProfileError::AlreadyExists)) => ProfileStart::DatabaseAlone,
            Some(Err(ProfileError::TargetRefused(_))) => ProfileStart::TargetRefused,
            Some(Err(_)) | None => ProfileStart::Unclassified,
        },
        Ok(StoredProfile::Profile) => ProfileStart::ProfileExists {
            tier: hinted_tier(hint),
        },
        Ok(StoredProfile::KeyFileWithoutDatabase) => ProfileStart::KeyFileAlone,
        Ok(StoredProfile::UnusableKeyFile) => ProfileStart::UnusableKeyFile,
        Err(_) => ProfileStart::Unclassified,
    }
}

/// How the deletion of what a stopped one left ended. An error never says that
/// nothing was deleted: a part was gone before the call.
pub(super) const fn after_the_remains(
    removed: &Result<Option<ProfileRemoved>, ProfileError>,
) -> Result<(), RemainsFault> {
    Err(RemainsFault::Ended(match removed {
        Ok(Some(removed)) => match left_of(*removed) {
            None => return Ok(()),
            Some(left) => RemainsEnd::Left(left),
        },
        Ok(None) => return Err(RemainsFault::NotAlone),
        Err(ProfileError::AlreadyOpen) => RemainsEnd::OpenElsewhere,
        Err(_) => RemainsEnd::NotFinished,
    }))
}

/// What a removal of a profile left; `None` when nothing.
pub(super) const fn left_of(removed: ProfileRemoved) -> Option<LeftBehind> {
    match removed {
        ProfileRemoved::Complete => None,
        ProfileRemoved::T1ItemKept => Some(LeftBehind::KeyStoreEntry),
        ProfileRemoved::LocatorKept => Some(LeftBehind::KeyStoreNote),
        ProfileRemoved::UnusableT1LocatorKept => Some(LeftBehind::DamagedNote),
    }
}

/// The tier the gate shows before the password: what the header of the key
/// file claims (ADR 0008 section 2.9). The claim is not proof; the unlock
/// replaces it with the protection the opened account names. A header the
/// library cannot read, and an unlock without a password (never on Linux),
/// name no tier, so the gate shows no level.
const fn hinted_tier(hint: Option<&Result<UnlockHint, ProfileError>>) -> Option<Tier> {
    match hint {
        Some(Ok(UnlockHint::Claimed(claimed))) => match claimed.mode() {
            UnlockMode::Password => Some(tier(claimed.level())),
            _ => None,
        },
        Some(Ok(_) | Err(_)) | None => None,
    }
}

/// Why a long node address was refused. The library has one refusal for it and
/// does not say which rule failed. The one rule a person can fix at once, the
/// missing `/p2p/<peer id>`, gets its own words: an address path (it starts
/// with `/`) with no `p2p` part. This only picks the words; the library alone
/// decides what is accepted.
pub(super) fn long_address_refusal(typed: &str) -> NodeRefusal {
    if typed.starts_with('/') && !typed.split('/').any(|part| part == "p2p") {
        NodeRefusal::NoPeerId
    } else {
        NodeRefusal::Malformed
    }
}

/// Why a typed `name:port` is not a node: the rule of the typed form that it
/// broke, as the library names it.
pub(super) const fn endpoint_refusal(error: NodeAddressError) -> NodeRefusal {
    match error {
        NodeAddressError::MissingPort
        | NodeAddressError::PortNotANumber
        | NodeAddressError::PortOutOfRange => NodeRefusal::Port,
        NodeAddressError::EmptyHost
        | NodeAddressError::HostTooLong
        | NodeAddressError::AddressTooLong
        | NodeAddressError::HostCharacter
        | NodeAddressError::EmptyLabel => NodeRefusal::Name,
        _ => NodeRefusal::Malformed,
    }
}

/// Why the node was not reached. `named` is the id the handshake had to prove,
/// when one was named: the answer that another node proved a different id is
/// only possible then, and it carries both ids whole, with the node that
/// answered so that a person who was shown it can choose it.
///
/// The failures the connection tells apart each have a state of their own: a
/// name that was not found, a destination no node is dialled at, a connection
/// nothing accepts, and a node that proved another id. The learning
/// connection does not say whether the node took new accounts: that is known
/// only after the first publication at the node ([`publish_fault`]).
pub(super) fn reach_refusal(error: ReachError, named: Option<&str>) -> NodeRefusal {
    match error {
        ReachError::Connect(failure) => connect_refusal(failure),
        ReachError::Address(error) => endpoint_refusal(error),
        ReachError::Transport(transport) => match reach(&transport) {
            Reach::AddressRefused => NodeRefusal::NoAddress,
            Reach::Unreachable => NodeRefusal::Unreachable,
            Reach::Refused => NodeRefusal::Refused,
        },
        ReachError::DifferentNodeAnswered(different) => {
            named.map_or(NodeRefusal::Refused, |named| {
                // The node the handshake proved is only read here. It is saved
                // only if the person is shown its id and chooses it.
                NodeRefusal::DifferentNode(DifferentNode::new(
                    NodeId::new(named.to_owned()),
                    reached_of(&different.accept_new_id(), IdOrigin::Learned),
                ))
            })
        }
        _ => NodeRefusal::Unreachable,
    }
}

/// The state of a connection that failed for a reason the library tells apart.
const fn connect_refusal(failure: ConnectFailure) -> NodeRefusal {
    match failure {
        ConnectFailure::DnsLookupFailed => NodeRefusal::LookupFailed,
        ConnectFailure::DestinationRefused => NodeRefusal::DestinationRefused,
        ConnectFailure::ConnectionRefused => NodeRefusal::ConnectionRefused,
        ConnectFailure::NodeIdChanged => NodeRefusal::IdChanged,
        _ => NodeRefusal::Unreachable,
    }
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
        ProfileError::Password(_) => password_rule(error).refusal(),
        ProfileError::PasswordEncoding => ProtectRefusal::PasswordRefused,
        _ => match error.unlock_refusal() {
            Some(UnlockRefusal::NotEnoughMemory(shortfall)) => {
                let (needed, available) = memory_sizes(shortfall);
                ProtectRefusal::MemoryShort { needed, available }
            }
            Some(UnlockRefusal::AllocFailed) => ProtectRefusal::AllocFailed,
            Some(
                UnlockRefusal::WrongPasswordOrFactor
                | UnlockRefusal::Temporary
                | UnlockRefusal::AnotherKeyStore
                | UnlockRefusal::KeyOfAnotherBuild
                | UnlockRefusal::AdapterFault
                | UnlockRefusal::KeyLost,
            )
            | None => match key_store(error) {
                KeyStore::Temporary => ProtectRefusal::KeyStoreTemporary,
                KeyStore::Lost => ProtectRefusal::KeyStoreLost,
                KeyStore::NotTheCause => ProtectRefusal::Unclassified,
            },
        },
    }
}

/// Which rule a refused new password broke, from the kind the library names.
/// A character it cannot hold is told by its place; a password with nothing in
/// it is as short as a password can be.
const fn password_rule(error: &ProfileError) -> BrokenRule {
    match error.password_refusal_kind() {
        Some(PasswordRefusalKind::CharacterNotAllowed) => {
            match error.refused_character_position() {
                Some(position) => BrokenRule::Character(CharacterPlace::new(position)),
                None => BrokenRule::Refused,
            }
        }
        Some(PasswordRefusalKind::Empty | PasswordRefusalKind::TooShort) => BrokenRule::TooShort,
        Some(PasswordRefusalKind::TooLong) | None => BrokenRule::Refused,
    }
}

/// The rule of a new password that `error` names, or `None` for an error that is
/// not about the password.
pub(super) const fn broken_rule(error: &HandleError) -> Option<BrokenRule> {
    match error {
        HandleError::PasswordUnchanged(
            error @ (ProfileError::Password(_) | ProfileError::PasswordEncoding),
        ) => Some(password_rule(error)),
        _ => None,
    }
}

/// Why a change of the password was refused, for an error that says that nothing
/// was changed. A refusal of the unlock names the current password, or why the
/// key file could not be opened.
pub(super) const fn change_fault(error: &ProfileError) -> ChangeFault {
    match error {
        ProfileError::Password(_) | ProfileError::PasswordEncoding => {
            ChangeFault::New(password_rule(error).refusal())
        }
        _ => match error.unlock_refusal() {
            Some(refusal) => ChangeFault::Current(classify(Some(refusal), OpenKind::Other)),
            None => ChangeFault::NotChanged,
        },
    }
}

/// What a refusal for memory counted: what the derivation needs and what was
/// free.
const fn memory_sizes(shortfall: MemoryShortfall) -> (MemorySize, MemorySize) {
    (
        MemorySize::bytes(shortfall.needed_bytes()),
        MemorySize::bytes(shortfall.available_bytes()),
    )
}

/// Why the profile was not made.
pub(super) const fn create_fault(error: &ProfileError) -> CreateFault {
    match error {
        ProfileError::AlreadyExists | ProfileError::AccountMismatch => CreateFault::ProfileExists,
        ProfileError::AlreadyOpen => CreateFault::ProfileOpenElsewhere,
        ProfileError::TargetRefused(_) => CreateFault::TargetRefused,
        ProfileError::IncompleteCreation => CreateFault::IncompleteCreation,
        _ => match error.unlock_refusal() {
            Some(UnlockRefusal::AllocFailed) => CreateFault::AllocFailed,
            Some(UnlockRefusal::NotEnoughMemory(shortfall)) => {
                let (needed, available) = memory_sizes(shortfall);
                CreateFault::MemoryShort { needed, available }
            }
            Some(
                UnlockRefusal::WrongPasswordOrFactor
                | UnlockRefusal::Temporary
                | UnlockRefusal::AnotherKeyStore
                | UnlockRefusal::KeyOfAnotherBuild
                | UnlockRefusal::AdapterFault
                | UnlockRefusal::KeyLost,
            )
            | None => match key_store(error) {
                KeyStore::Temporary => CreateFault::KeyStoreTemporary,
                KeyStore::Lost => CreateFault::KeyStoreLost,
                KeyStore::NotTheCause => CreateFault::Unclassified,
            },
        },
    }
}

/// The tier of the protection level of a profile that was just made. A level
/// this client has no name for is "not recognised": no level is guessed.
pub(super) const fn tier(level: ProtectionLevel) -> Tier {
    match level {
        ProtectionLevel::Hardware => Tier::Hardware,
        ProtectionLevel::SystemLogin => Tier::SystemLogin,
        ProtectionLevel::PasswordOnly => Tier::PasswordOnly,
        _ => Tier::Unrecognised,
    }
}

/// The protection a first run would write, from the offer of the library. A
/// store that may be there and cannot answer now has no level: it is the
/// retry of ADR 0008 section 2.3 rule 3, never a lower level by itself. An
/// offer this client has no name for is "not recognised".
pub(super) const fn offered_tier(offer: TierOffer) -> Result<Tier, ProtectRefusal> {
    match offer {
        TierOffer::Selected(level) => Ok(tier(level)),
        TierOffer::Retry => Err(ProtectRefusal::KeyStoreTemporary),
        _ => Ok(Tier::Unrecognised),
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

/// Why a typed recovery seed was not taken, from the kind the library names.
/// The library counts a character from 0 and a group from 1.
pub(super) fn seed_problem(error: &RecoveryError) -> SeedProblem {
    let RecoveryError::Seed(cause) = error else {
        return SeedProblem::Unclassified;
    };
    match cause.kind() {
        SeedRefusalKind::TooShort => SeedProblem::TooShort,
        SeedRefusalKind::TooLong => SeedProblem::TooLong,
        SeedRefusalKind::BetweenForms => SeedProblem::BetweenForms,
        SeedRefusalKind::Character { index } => {
            SeedProblem::Character(CharacterPlace::new(NonZeroUsize::MIN.saturating_add(index)))
        }
        SeedRefusalKind::Groups(groups) => SeedProblem::Groups(GroupPlaces::new(groups)),
        SeedRefusalKind::Other => SeedProblem::Unclassified,
    }
}

/// What a lookup that found no account says: the node has none for the seed,
/// or why it gave no answer. Every other error of the library belongs to the
/// restore that follows a found account.
pub(super) const fn lookup_failure(error: &RecoveryError) -> Result<Lookup, FindFault> {
    Err(match error {
        RecoveryError::NoIdentity => return Ok(Lookup::NoAccount),
        RecoveryError::DeviceListMissing => FindFault::DeviceListMissing,
        RecoveryError::IdentityDoc(_) | RecoveryError::DeviceList(_) => FindFault::RecordsRefused,
        // An answer the client cannot read is not called a refusal.
        RecoveryError::Sdk(SdkError::Transport(
            TransportError::UnexpectedResponse | TransportError::Proof(_),
        )) => FindFault::Unclassified,
        RecoveryError::Sdk(SdkError::Transport(transport)) => match reach(transport) {
            Reach::AddressRefused => FindFault::AddressRefused,
            Reach::Unreachable => FindFault::Unreachable,
            Reach::Refused => FindFault::Refused,
        },
        _ => FindFault::Unclassified,
    })
}

/// Why a restore was removed, as the account library says it.
pub(super) const fn removed_because(removal: Removal) -> RemovedBecause {
    match removal {
        Removal::NothingWasSent => RemovedBecause::NothingWasSent,
        Removal::KeyRevoked => RemovedBecause::KeyRevoked,
    }
}

/// Why a restore did not end, at the time `now`. It says nothing of what is
/// left on this computer: only the folder does.
///
/// The refusals that cannot come (the password was checked, the preview is the
/// one of this profile) have no words of their own.
pub(super) fn restore_fault(error: &RecoveryError, now: SystemTime) -> RestoreFault {
    match error {
        RecoveryError::DeviceIdTaken => RestoreFault::DevicesChanged,
        RecoveryError::DeviceListConflict
        | RecoveryError::VersionFloorNotReached
        | RecoveryError::StaleNotConfirmed => RestoreFault::ListNotTaken,
        // The resume of a restore sends no list: it reads the one of the node.
        RecoveryError::ListingNotConfirmed => RestoreFault::DeviceNotListed,
        RecoveryError::DeviceRemoved => RestoreFault::DeviceRemoved,
        // This node does not serve a list that says that the key was revoked, and
        // without that proof nothing is deleted. The first two are answers about a
        // profile that holds a removal itself.
        RecoveryError::Sdk(SdkError::OwnDeviceRemoved)
        | RecoveryError::RevocationNotServed
        | RecoveryError::RemovalNotShown => RestoreFault::RemovalNotShown,
        RecoveryError::Profile(error) => restored_profile_fault(error),
        RecoveryError::PublicationForAnotherNode {
            node_address,
            may_move_after,
            ..
        } => stored_node(node_address).map_or(RestoreFault::Unclassified, |node| {
            RestoreFault::OtherNode {
                node,
                hours: hours_until(*may_move_after, now),
            }
        }),
        RecoveryError::DeviceListMissing
        | RecoveryError::IdentityDoc(_)
        | RecoveryError::DeviceList(_)
        | RecoveryError::Sdk(SdkError::Transport(_)) => match lookup_failure(error) {
            Err(fault) if !matches!(fault, FindFault::Unclassified) => RestoreFault::Node(fault),
            Ok(_) | Err(_) => RestoreFault::Unclassified,
        },
        _ => RestoreFault::Unclassified,
    }
}

/// Why the profile of a restore was not made or not used. The class of a
/// refusal for memory or of the key store is the one of the unlock.
const fn restored_profile_fault(error: &ProfileError) -> RestoreFault {
    match error {
        ProfileError::AlreadyExists => RestoreFault::ProfileExists,
        ProfileError::AlreadyOpen => RestoreFault::OpenElsewhere,
        ProfileError::IncompleteCreation => RestoreFault::NoProfile,
        ProfileError::AccountMismatch => RestoreFault::OtherAccount,
        ProfileError::PublicationNodeFault {
            cause: NodeFaultCause::BeyondWindow,
            ..
        } => RestoreFault::Stuck,
        ProfileError::PublicationNodeFault { .. } => RestoreFault::LastStepRefused,
        _ => match unlock_fault(error) {
            UnlockFault::MemoryShort { .. } | UnlockFault::AllocFailed => RestoreFault::Memory,
            UnlockFault::KeyStoreTemporary => RestoreFault::KeyStoreTemporary,
            UnlockFault::AnotherKeyStore
            | UnlockFault::KeyStoreAdapterFault
            | UnlockFault::KeyOfAnotherBuild
            | UnlockFault::KeyLost => RestoreFault::KeyStoreUnusable,
            UnlockFault::WrongPasswordOrFactor
            | UnlockFault::OpenElsewhere
            | UnlockFault::TargetRefused
            | UnlockFault::IncompleteCreation
            | UnlockFault::Damaged
            | UnlockFault::Stopped(_)
            | UnlockFault::Busy
            | UnlockFault::Unclassified => match key_store(error) {
                KeyStore::Temporary => RestoreFault::KeyStoreTemporary,
                KeyStore::Lost => RestoreFault::KeyStoreUnusable,
                KeyStore::NotTheCause => RestoreFault::Unclassified,
            },
        },
    }
}

/// Why the password was not confirmed before a restore is given up, when the
/// person can try again at once. Any other refusal ends the question.
pub(super) const fn password_not_confirmed(error: &RecoveryError) -> Option<UnlockFault> {
    let RecoveryError::Profile(error) = error else {
        return None;
    };
    let fault = unlock_fault(error);
    match fault {
        UnlockFault::WrongPasswordOrFactor
        | UnlockFault::MemoryShort { .. }
        | UnlockFault::AllocFailed
        | UnlockFault::KeyStoreTemporary
        | UnlockFault::AnotherKeyStore
        | UnlockFault::KeyStoreAdapterFault
        | UnlockFault::KeyOfAnotherBuild => Some(fault),
        UnlockFault::KeyLost
        | UnlockFault::OpenElsewhere
        | UnlockFault::TargetRefused
        | UnlockFault::IncompleteCreation
        | UnlockFault::Damaged
        | UnlockFault::Stopped(_)
        | UnlockFault::Busy
        | UnlockFault::Unclassified => None,
    }
}

/// The seconds of an hour.
const HOUR: u64 = 3600;

/// The hours from `now` to the Unix second `then`, rounded up and at least 1.
fn hours_until(then: u64, now: SystemTime) -> u64 {
    let now = now
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |passed| passed.as_secs());
    then.saturating_sub(now).div_ceil(HOUR).max(1)
}

/// What a failure of the transport means for the person.
pub(super) enum Reach {
    /// The text is not an address the library can dial.
    AddressRefused,
    /// No connection, or no answer; a destination refused before the dial too.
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

/// Why the account was not published. Finer than [`reach`]: the screen of a
/// publication the node did not confirm says only what is known, so an answer
/// the client cannot read is not called a refusal.
pub(super) const fn publish_fault(error: &SdkError) -> PublishFault {
    match error {
        SdkError::Transport(TransportError::UnexpectedResponse | TransportError::Proof(_)) => {
            PublishFault::Unclassified
        }
        SdkError::Transport(transport) => match reach(transport) {
            Reach::AddressRefused => PublishFault::AddressRefused,
            Reach::Unreachable => PublishFault::Unreachable,
            Reach::Refused => PublishFault::Refused,
        },
        SdkError::NotServedBack => PublishFault::NotServedBack,
        SdkError::RegistrationClosed => PublishFault::RegistrationClosed,
        SdkError::AccountLimitReached => PublishFault::NodeFull,
        _ => PublishFault::Unclassified,
    }
}

/// Why the kept first records were not confirmed by a send, from the state the
/// account library read after it and the error of the send.
///
/// The state decides first: with no records on this device there is nothing to
/// send. A second try is offered for every error but the ones it cannot get
/// past, and "damaged" is said only of a record that cannot be read.
pub(super) const fn send_again_fault(state: &UnfinishedState, error: &SdkError) -> SendAgainFault {
    match state {
        UnfinishedState::NotSigned => SendAgainFault::NeverSigned,
        UnfinishedState::Unconfirmed { .. } => match error {
            SdkError::OwnDeviceRemoved => SendAgainFault::Unsendable(Unsendable::DeviceRemoved),
            SdkError::KeptFirstRecordsDoNotMatch => {
                SendAgainFault::Unsendable(Unsendable::RecordsDoNotMatch)
            }
            SdkError::CustodyLedgerMalformed => SendAgainFault::Unsendable(Unsendable::Damaged),
            _ => SendAgainFault::NotConfirmed(publish_fault(error)),
        },
    }
}

/// What the folder holds after the removal of an account that was never signed:
/// `stored`, read after the call, decides. Over an empty folder `removed`
/// (`None` when no account was held) adds what is left beside the files: a
/// removal that ended says it, and one that did not end may not have reached
/// the entry in the key store. The kind of its error says nothing here.
pub(super) const fn after_removal(
    stored: &Result<StoredProfile, ProfileError>,
    removed: Option<&Result<ProfileRemoved, ProfileError>>,
) -> Result<(), Leftover> {
    match stored {
        Ok(StoredProfile::Nothing) => match removed {
            None => Ok(()),
            Some(Err(_)) => Err(Leftover::KeyStore(LeftBehind::KeyStoreEntry)),
            Some(Ok(removed)) => match left_of(*removed) {
                None => Ok(()),
                Some(left) => Err(Leftover::KeyStore(left)),
            },
        },
        Ok(StoredProfile::Profile) => Err(Leftover::Account),
        Ok(StoredProfile::KeyFileWithoutDatabase) => Err(Leftover::KeyFile),
        Ok(StoredProfile::UnusableKeyFile) | Err(_) => Err(Leftover::NotRead),
    }
}

/// Why the account was not opened.
pub(super) const fn session_fault(error: &ProfileError) -> SessionFault {
    match key_store(error) {
        KeyStore::Temporary => SessionFault::KeyStoreTemporary,
        KeyStore::Lost | KeyStore::NotTheCause => SessionFault::Unclassified,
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
    /// A record of the profile is stored and cannot be read.
    Damaged,
    /// The typed text is no password that an account can have.
    NoPassword,
    /// The open stopped for a cause that the library names.
    Stopped(OpenStop),
    /// Any other refusal of the open.
    Other,
}

/// Why an unlock did not open the account, from the refusal the library names
/// and the kind of the failure when it names none.
///
/// The library tells each refusal of an unlock apart; a failure it names none
/// for is [`UnlockFault::Unclassified`], never a guess at a class, and a key
/// store that cannot answer is never shown as a lost key.
pub(super) const fn classify(refusal: Option<UnlockRefusal>, kind: OpenKind) -> UnlockFault {
    match (refusal, kind) {
        // A text that is no password opens nothing, like a wrong one, and the
        // screen says no more.
        (Some(UnlockRefusal::WrongPasswordOrFactor), _) | (None, OpenKind::NoPassword) => {
            UnlockFault::WrongPasswordOrFactor
        }
        (Some(UnlockRefusal::NotEnoughMemory(shortfall)), _) => {
            let (needed, available) = memory_sizes(shortfall);
            UnlockFault::MemoryShort { needed, available }
        }
        (Some(UnlockRefusal::AllocFailed), _) => UnlockFault::AllocFailed,
        (Some(UnlockRefusal::Temporary), _) => UnlockFault::KeyStoreTemporary,
        (Some(UnlockRefusal::AnotherKeyStore), _) => UnlockFault::AnotherKeyStore,
        (Some(UnlockRefusal::AdapterFault), _) => UnlockFault::KeyStoreAdapterFault,
        (Some(UnlockRefusal::KeyOfAnotherBuild), _) => UnlockFault::KeyOfAnotherBuild,
        (Some(UnlockRefusal::KeyLost), _) => UnlockFault::KeyLost,
        (None, OpenKind::Other) => UnlockFault::Unclassified,
        (None, OpenKind::AlreadyOpen) => UnlockFault::OpenElsewhere,
        (None, OpenKind::TargetRefused) => UnlockFault::TargetRefused,
        (None, OpenKind::IncompleteCreation) => UnlockFault::IncompleteCreation,
        (None, OpenKind::Damaged) => UnlockFault::Damaged,
        (None, OpenKind::Stopped(stop)) => UnlockFault::Stopped(stop),
    }
}

/// Why an unlock did not open the account.
pub(super) const fn unlock_fault(error: &ProfileError) -> UnlockFault {
    classify(error.unlock_refusal(), open_kind(error))
}

/// The kind of a refused open.
const fn open_kind(error: &ProfileError) -> OpenKind {
    match error {
        ProfileError::AlreadyOpen => OpenKind::AlreadyOpen,
        ProfileError::TargetRefused(_) => OpenKind::TargetRefused,
        ProfileError::IncompleteCreation => OpenKind::IncompleteCreation,
        ProfileError::StoredRecordMalformed(_) => OpenKind::Damaged,
        ProfileError::Password(_) | ProfileError::PasswordEncoding => OpenKind::NoPassword,
        // Without a refusal of its own (`classify` reads that first), it is the
        // key file or the database that could not be used.
        ProfileError::Store(_) => OpenKind::Stopped(OpenStop::Files),
        ProfileError::RecordMissing => OpenKind::Stopped(OpenStop::RecordMissing),
        ProfileError::SelfTestFailed(_) => OpenKind::Stopped(OpenStop::SelfTest),
        _ => OpenKind::Other,
    }
}

/// Why the display name was not published. A username has a mapping of its own,
/// [`change_fault`](super::chat::username::change_fault).
pub(super) const fn display_name_fault(error: &HandleError) -> NamesFault {
    match error {
        HandleError::Sdk(SdkError::ProfileRefused(_)) => NamesFault::DisplayNameRefused,
        HandleError::Sdk(SdkError::Transport(transport)) => match reach(transport) {
            Reach::Unreachable => NamesFault::Unreachable,
            Reach::Refused => NamesFault::Refused,
            Reach::AddressRefused => NamesFault::Unclassified,
        },
        _ => NamesFault::Unclassified,
    }
}

/// Why the removal of a device is not finished, from why its rotation waits. A
/// node that was full and one that gave no answer are one cause here: in both
/// cases the node has not taken the new key yet, and the app tries again.
pub(super) const fn removal_wait(cause: RotationRetryCause) -> RemovalWait {
    match cause {
        RotationRetryCause::Refused => RemovalWait::Refused,
        RotationRetryCause::LocalFailure => RemovalWait::LocalFailure,
        RotationRetryCause::NoAnswer | RotationRetryCause::QuotaExceeded => RemovalWait::NoAnswer,
        RotationRetryCause::GrantMessages => RemovalWait::ContactsNotTold,
    }
}

#[cfg(test)]
mod tests;
