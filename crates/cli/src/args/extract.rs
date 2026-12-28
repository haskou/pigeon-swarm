// SPDX-License-Identifier: AGPL-3.0-only
//! Reads the typed argument structs out of the `clap` matches that
//! [`super::definition`] describes.
//!
//! A value `clap` already parsed and checked is moved out by its identifier.
//! A miss here means the definition and this reader disagree, which the parse
//! tests of [`super`] catch; it is reported as a `clap` error, never a panic.

use std::{any::Any, path::PathBuf};

use clap::{ArgMatches, error::ErrorKind, parser::MatchesError};
use pigeon_platform::error_chain::chain_text;
use pigeon_sdk::{
    ContactDeviceChangeKind, DeviceId, NoticeAnswer, RetentionSetting,
    handle::FullHandle,
    node_address::{NodeEndpoint, ThirdPartyAddresses},
    profile::FirstRunChoice,
};

use super::{
    AcceptInvitationArgs, AccountIdBytes, AddContactArgs, AnswerChangeArgs, ApproveLinkArgs,
    ChangePasswordArgs, Command, ContactDevicesArgs, ContactSource, CreateIdentityArgs,
    DeleteHistoryArgs, DevicesArgs, DialArgs, EndNetworkArgs, ForgetKeyStoreAttemptsArgs,
    HistoryRetentionArgs, JoinNetworkArgs, LinkDeviceArgs, ListNetworksArgs, NetworkIdBytes,
    NodeIdArgs, ProfileArgs, PublishDeviceListArgs, ReceiveArgs, RecoverArgs, RecoverMode,
    ResendArgs, ResendFirstPublicationArgs, RevokeDeviceArgs, SeenChange, SendArgs, TrustArgs,
    UnlockArgs, UseNetworkArgs,
    definition::{self, id},
};

/// Why the matches could not be read into the typed structs. Carries argument
/// identifiers only, never a value.
#[derive(Debug, thiserror::Error)]
pub(super) enum ExtractError {
    /// An argument the definition marks required, or gives a default, has no value.
    #[error("the argument `{0}` has no value")]
    Missing(&'static str),
    /// An argument is not defined, or holds a value of another type.
    #[error("the argument cannot be read")]
    Matches(#[from] MatchesError),
    /// The subcommand is none of the commands of the program.
    #[error("no such command")]
    UnknownCommand,
}

impl From<ExtractError> for clap::Error {
    fn from(error: ExtractError) -> Self {
        let kind = match error {
            ExtractError::Missing(_) => ErrorKind::MissingRequiredArgument,
            ExtractError::Matches(_) => ErrorKind::UnknownArgument,
            ExtractError::UnknownCommand => ErrorKind::InvalidSubcommand,
        };
        Self::raw(kind, chain_text(&error))
    }
}

fn required<T: Any + Clone + Send + Sync + 'static>(
    matches: &mut ArgMatches,
    argument: &'static str,
) -> Result<T, ExtractError> {
    matches
        .try_remove_one::<T>(argument)?
        .ok_or(ExtractError::Missing(argument))
}

fn optional<T: Any + Clone + Send + Sync + 'static>(
    matches: &mut ArgMatches,
    argument: &'static str,
) -> Result<Option<T>, ExtractError> {
    Ok(matches.try_remove_one::<T>(argument)?)
}

fn repeated<T: Any + Clone + Send + Sync + 'static>(
    matches: &mut ArgMatches,
    argument: &'static str,
) -> Result<Vec<T>, ExtractError> {
    Ok(matches
        .try_remove_many::<T>(argument)?
        .map(Iterator::collect)
        .unwrap_or_default())
}

fn switch(matches: &mut ArgMatches, argument: &'static str) -> Result<bool, ExtractError> {
    Ok(optional::<bool>(matches, argument)?.unwrap_or(false))
}

/// The command the user typed, with its arguments.
pub(super) fn command(matches: &mut ArgMatches) -> Result<Command, ExtractError> {
    let (name, mut matches) = matches
        .remove_subcommand()
        .ok_or(ExtractError::UnknownCommand)?;
    match name.as_str() {
        "send" => send(&mut matches).map(Command::Send),
        "resend" => resend(&mut matches).map(Command::Resend),
        "receive" => receive(&mut matches).map(Command::Receive),
        "add-contact" => add_contact(&mut matches).map(Command::AddContact),
        "accept-invitation" => accept_invitation(&mut matches).map(Command::AcceptInvitation),
        "end-network" => Ok(Command::EndNetwork(EndNetworkArgs {
            profile: profile(&mut matches)?,
            network: required::<NetworkIdBytes>(&mut matches, id::NETWORK)?,
            even_if_revocation_waits: switch(&mut matches, id::EVEN_IF_REVOCATION_WAITS)?,
        })),
        "use-network" => Ok(Command::UseNetwork(UseNetworkArgs {
            profile: profile(&mut matches)?,
            network: required::<NetworkIdBytes>(&mut matches, id::NETWORK)?,
        })),
        "verify" => trust(&mut matches).map(Command::Verify),
        "reconfirm" => trust(&mut matches).map(Command::Reconfirm),
        "delete-history" => delete_history(&mut matches).map(Command::DeleteHistory),
        "history-retention" => history_retention(&mut matches).map(Command::HistoryRetention),
        "create-identity" => create_identity(&mut matches).map(Command::CreateIdentity),
        "recover" => recover(&mut matches).map(Command::Recover),
        "answer-change" => answer_change(&mut matches).map(Command::AnswerChange),
        "unlock" => Ok(Command::Unlock(UnlockArgs {
            profile: profile(&mut matches)?,
        })),
        "change-password" => change_password(&mut matches).map(Command::ChangePassword),
        "devices" => Ok(Command::Devices(DevicesArgs {
            profile: profile(&mut matches)?,
        })),
        "contact-devices" => contact_devices(&mut matches).map(Command::ContactDevices),
        "revoke-device" => revoke_device(&mut matches).map(Command::RevokeDevice),
        "resend-first-publication" => Ok(Command::ResendFirstPublication(
            ResendFirstPublicationArgs {
                profile: profile(&mut matches)?,
                node: optional::<String>(&mut matches, id::NODE)?,
                dial: dial(&mut matches)?,
            },
        )),
        "list-networks" => Ok(Command::ListNetworks(ListNetworksArgs {
            profile: profile(&mut matches)?,
            node: required::<String>(&mut matches, id::NODE)?,
            dial: dial(&mut matches)?,
        })),
        "join-network" => Ok(Command::JoinNetwork(JoinNetworkArgs {
            profile: profile(&mut matches)?,
            node: required::<String>(&mut matches, id::NODE)?,
            network: required::<NetworkIdBytes>(&mut matches, id::NETWORK)?,
            member_file: required::<PathBuf>(&mut matches, id::MEMBER_FILE)?,
            dial: dial(&mut matches)?,
        })),
        "publish-device-list" => Ok(Command::PublishDeviceList(PublishDeviceListArgs {
            profile: profile(&mut matches)?,
            node: required::<String>(&mut matches, id::NODE)?,
            network: required::<NetworkIdBytes>(&mut matches, id::NETWORK)?,
            dial: dial(&mut matches)?,
        })),
        "link-device" => Ok(Command::LinkDevice(LinkDeviceArgs {
            profile: profile(&mut matches)?,
            node: required::<String>(&mut matches, id::NODE)?,
            first_run: first_run_choice(&mut matches)?,
            dial: dial(&mut matches)?,
        })),
        "forget-key-store-attempts" => Ok(Command::ForgetKeyStoreAttempts(
            ForgetKeyStoreAttemptsArgs {
                profile: required::<PathBuf>(&mut matches, id::PROFILE)?,
            },
        )),
        "node-id" => Ok(Command::NodeId(NodeIdArgs {
            endpoint: required::<NodeEndpoint>(&mut matches, id::ADDRESS)?,
        })),
        "approve-link" => Ok(Command::ApproveLink(ApproveLinkArgs {
            profile: profile(&mut matches)?,
            node: required::<String>(&mut matches, id::NODE)?,
            network: required::<NetworkIdBytes>(&mut matches, id::NETWORK)?,
            dial: dial(&mut matches)?,
        })),
        _ => Err(ExtractError::UnknownCommand),
    }
}

fn profile(matches: &mut ArgMatches) -> Result<ProfileArgs, ExtractError> {
    Ok(ProfileArgs {
        profile: required::<PathBuf>(matches, id::PROFILE)?,
        password_file: optional::<PathBuf>(matches, id::PASSWORD_FILE)?,
    })
}

fn send(matches: &mut ArgMatches) -> Result<SendArgs, ExtractError> {
    Ok(SendArgs {
        profile: profile(matches)?,
        node: repeated::<String>(matches, id::NODE)?,
        network: required::<NetworkIdBytes>(matches, id::NETWORK)?,
        to: required::<PathBuf>(matches, id::TO)?,
        card_out: optional::<PathBuf>(matches, id::CARD_OUT)?,
        dial: dial(matches)?,
    })
}

fn resend(matches: &mut ArgMatches) -> Result<ResendArgs, ExtractError> {
    Ok(ResendArgs {
        profile: profile(matches)?,
        node: repeated::<String>(matches, id::NODE)?,
        network: required::<NetworkIdBytes>(matches, id::NETWORK)?,
        to: required::<PathBuf>(matches, id::TO)?,
        dial: dial(matches)?,
    })
}

fn receive(matches: &mut ArgMatches) -> Result<ReceiveArgs, ExtractError> {
    Ok(ReceiveArgs {
        profile: profile(matches)?,
        node: repeated::<String>(matches, id::NODE)?,
        network: required::<NetworkIdBytes>(matches, id::NETWORK)?,
        card_out: required::<PathBuf>(matches, id::CARD_OUT)?,
        timeout_secs: required::<u64>(matches, id::TIMEOUT_SECS)?,
        expect_stdin: switch(matches, id::EXPECT_STDIN)?,
        expect_sender: optional::<PathBuf>(matches, id::EXPECT_SENDER)?,
        dial: dial(matches)?,
    })
}

fn add_contact(matches: &mut ArgMatches) -> Result<AddContactArgs, ExtractError> {
    Ok(AddContactArgs {
        profile: profile(matches)?,
        contact: contact_source(matches)?,
        network: required::<NetworkIdBytes>(matches, id::NETWORK)?,
        dial: dial(matches)?,
    })
}

/// `--card`, or `--username` with its `--node`: the definition requires exactly one of the two.
fn contact_source(matches: &mut ArgMatches) -> Result<ContactSource, ExtractError> {
    if let Some(card) = optional::<PathBuf>(matches, id::CARD)? {
        return Ok(ContactSource::Card(card));
    }
    Ok(ContactSource::Username {
        username: required::<FullHandle>(matches, id::USERNAME)?,
        node: required::<String>(matches, id::NODE)?,
    })
}

fn accept_invitation(matches: &mut ArgMatches) -> Result<AcceptInvitationArgs, ExtractError> {
    Ok(AcceptInvitationArgs {
        profile: profile(matches)?,
        network: required::<NetworkIdBytes>(matches, id::NETWORK)?,
        invitation: required::<PathBuf>(matches, id::INVITATION)?,
    })
}

fn trust(matches: &mut ArgMatches) -> Result<TrustArgs, ExtractError> {
    Ok(TrustArgs {
        profile: profile(matches)?,
        card: required::<PathBuf>(matches, id::CARD)?,
    })
}

fn delete_history(matches: &mut ArgMatches) -> Result<DeleteHistoryArgs, ExtractError> {
    Ok(DeleteHistoryArgs {
        profile: profile(matches)?,
        to: required::<PathBuf>(matches, id::TO)?,
    })
}

/// `--keep` or `--off`: the definition requires exactly one of them, so neither is a miss
/// of the definition.
fn history_retention(matches: &mut ArgMatches) -> Result<HistoryRetentionArgs, ExtractError> {
    let keep = optional::<RetentionSetting>(matches, id::KEEP)?;
    if keep.is_none() && !switch(matches, id::OFF)? {
        return Err(ExtractError::Missing(id::KEEP));
    }
    Ok(HistoryRetentionArgs {
        profile: profile(matches)?,
        keep,
    })
}

fn create_identity(matches: &mut ArgMatches) -> Result<CreateIdentityArgs, ExtractError> {
    Ok(CreateIdentityArgs {
        profile: profile(matches)?,
        node: required::<String>(matches, id::NODE)?,
        networks: repeated::<Vec<u8>>(matches, id::NETWORKS)?,
        one_time_prekeys: required::<usize>(matches, id::ONE_TIME_PREKEYS)?,
        allow_non_terminal_seed_output: switch(matches, id::ALLOW_NON_TERMINAL_SEED_OUTPUT)?,
        first_run: first_run_choice(matches)?,
        dial: dial(matches)?,
    })
}

fn recover(matches: &mut ArgMatches) -> Result<RecoverArgs, ExtractError> {
    Ok(RecoverArgs {
        profile: profile(matches)?,
        node: required::<String>(matches, id::NODE)?,
        one_time_prekeys: required::<usize>(matches, id::ONE_TIME_PREKEYS)?,
        mode: recover_mode(matches)?,
        accept_data_loss: switch(matches, id::ACCEPT_DATA_LOSS)?,
        first_run: first_run_choice(matches)?,
        dial: dial(matches)?,
    })
}

/// The setting of `--allow-internal-addresses`: [`ThirdPartyAddresses::PublicOnly`] unless the
/// flag or its variable is set.
fn dial(matches: &mut ArgMatches) -> Result<DialArgs, ExtractError> {
    Ok(DialArgs {
        third_party: if switch(matches, id::ALLOW_INTERNAL_ADDRESSES)? {
            ThirdPartyAddresses::AdmitInternal
        } else {
            ThirdPartyAddresses::PublicOnly
        },
    })
}

/// The first-run choice: only the typed `--password-only` flag gives the
/// password-only choice, so no missing flag can lower the tier.
fn first_run_choice(matches: &mut ArgMatches) -> Result<FirstRunChoice, ExtractError> {
    Ok(if switch(matches, id::PASSWORD_ONLY)? {
        FirstRunChoice::PasswordOnlyIfStoreCannotAnswer
    } else {
        FirstRunChoice::FollowSelection
    })
}

/// The mode of `recover`: the three flags exclude each other (the definition
/// refuses two of them), and none means a plain recovery.
fn recover_mode(matches: &mut ArgMatches) -> Result<RecoverMode, ExtractError> {
    let finish = switch(matches, id::FINISH)?;
    let give_up = switch(matches, id::GIVE_UP)?;
    let resume = switch(matches, id::RESUME)?;
    Ok(match (finish, give_up, resume) {
        (true, _, _) => RecoverMode::Finish,
        (false, true, _) => RecoverMode::GiveUp,
        (false, false, true) => RecoverMode::Resume,
        (false, false, false) => RecoverMode::Recover,
    })
}

fn answer_change(matches: &mut ArgMatches) -> Result<AnswerChangeArgs, ExtractError> {
    let answer = match required::<String>(matches, id::ANSWER)?.as_str() {
        definition::ANSWER_MINE => NoticeAnswer::Mine,
        definition::ANSWER_NOT_MINE => NoticeAnswer::NotMine,
        // The value parser admits the two words above and no other.
        _ => return Err(ExtractError::Missing(id::ANSWER)),
    };
    Ok(AnswerChangeArgs {
        profile: profile(matches)?,
        change: required::<u64>(matches, id::CHANGE)?,
        answer,
    })
}

/// `--got-it` and `--count` come together or not at all (the definition), so one without the
/// other is a miss of the definition.
fn contact_devices(matches: &mut ArgMatches) -> Result<ContactDevicesArgs, ExtractError> {
    let count = optional::<u32>(matches, id::COUNT)?;
    let kind = match optional::<String>(matches, id::GOT_IT)?.as_deref() {
        None => None,
        Some(definition::GOT_IT_REMOVED) => Some(ContactDeviceChangeKind::Removed),
        Some(definition::GOT_IT_ADDED) => Some(ContactDeviceChangeKind::Added),
        // The value parser admits the words above and no other.
        Some(_) => return Err(ExtractError::Missing(id::GOT_IT)),
    };
    let got_it = match (kind, count) {
        (None, None) => None,
        (Some(kind), Some(count)) => Some(SeenChange { kind, count }),
        (Some(_), None) => return Err(ExtractError::Missing(id::COUNT)),
        (None, Some(_)) => return Err(ExtractError::Missing(id::GOT_IT)),
    };
    Ok(ContactDevicesArgs {
        profile: profile(matches)?,
        account: required::<AccountIdBytes>(matches, id::ACCOUNT)?,
        got_it,
    })
}

fn change_password(matches: &mut ArgMatches) -> Result<ChangePasswordArgs, ExtractError> {
    Ok(ChangePasswordArgs {
        profile: profile(matches)?,
        new_password_file: optional::<PathBuf>(matches, id::NEW_PASSWORD_FILE)?,
    })
}

fn revoke_device(matches: &mut ArgMatches) -> Result<RevokeDeviceArgs, ExtractError> {
    Ok(RevokeDeviceArgs {
        profile: profile(matches)?,
        node: required::<String>(matches, id::NODE)?,
        device: required::<DeviceId>(matches, id::DEVICE)?,
        dial: dial(matches)?,
    })
}

#[cfg(test)]
mod error_text_tests {
    use std::error::Error as _;

    use super::*;

    #[test]
    fn an_unreadable_argument_names_itself_and_leaves_its_cause_to_the_source() {
        let matches = clap::Command::new("probe").get_matches_from(["probe"]);
        let cause = matches.try_get_one::<String>("absent").unwrap_err();
        let error = ExtractError::from(cause.clone());
        assert_eq!(error.to_string(), "the argument cannot be read");
        assert_eq!(
            error.source().map(ToString::to_string),
            Some(cause.to_string())
        );
    }

    #[test]
    fn the_message_of_the_clap_error_shows_the_cause_once() {
        let matches = clap::Command::new("probe").get_matches_from(["probe"]);
        let cause = matches.try_get_one::<String>("absent").unwrap_err();
        let shown = clap::Error::from(ExtractError::from(cause.clone())).to_string();
        assert_eq!(shown.matches(&cause.to_string()).count(), 1, "{shown}");
    }
}
