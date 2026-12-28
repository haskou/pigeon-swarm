// SPDX-License-Identifier: AGPL-3.0-only
//! `add-contact --username`: the lookup of a full username at the typed node, and the add of the
//! one account that holds it. The SDK reads the username, checks every record and adds the contact;
//! this module only gives each way a lookup ends its own [`CommandError`].

use std::sync::Arc;

use pigeon_libp2p_client::Libp2pConnector;
use pigeon_platform::clock::SystemClock;
use pigeon_sdk::{
    Handle, HandleError, HandleLimits, NetworkId, NodeRoles, Profile,
    error::{SdkError, TransportError},
    handle::FullHandle,
    messenger::AddedContact,
    profile::username::{AccountHandle, HandleLookup, LookedUp, UsernameError},
};

use super::CommandError;

/// Adds the account that holds `username` in `network`, looked up at `node`.
///
/// # Errors
/// [`CommandError::UsernameNotFound`], [`CommandError::UsernameHeldTwice`],
/// [`CommandError::LookupRefused`] and [`CommandError::LookupNotAnswered`] for the lookup, and the
/// errors of the add, as for a card.
pub(super) async fn add(
    connector: Libp2pConnector,
    profile: Profile,
    network: &NetworkId,
    username: &FullHandle,
    node: &String,
) -> Result<AddedContact, CommandError> {
    let roles = NodeRoles::choose(std::slice::from_ref(node))?;
    let limits = HandleLimits::default();
    let handle = Handle::spawn(limits, Arc::new(SystemClock), connector, move || {
        Ok(profile)
    })
    .await?;
    let added = find_and_add(&handle, network, &roles, username).await;
    // Closes the profile, also after a failure. The answer of the add stands, however it closes.
    let _ = handle.close().await;
    added
}

async fn find_and_add(
    handle: &Handle,
    network: &NetworkId,
    roles: &NodeRoles,
    username: &FullHandle,
) -> Result<AddedContact, CommandError> {
    let lookup = handle
        .find_full_handle(network, roles, &username.to_string())
        .await
        .map_err(lookup_failed)?;
    let holder = one_holder(lookup)?;
    Ok(handle
        .add_contact_from_entry(network, &holder, roles)
        .await?)
}

/// The one account that holds the username now. An account that withdrew it does not hold it, and
/// of several holders none is picked.
pub(in crate::commands) fn one_holder(lookup: HandleLookup) -> Result<AccountHandle, CommandError> {
    let HandleLookup::Accounts(accounts) = lookup else {
        return Err(CommandError::UsernameNotFound);
    };
    let mut holders = accounts.into_iter().filter_map(|account| match account {
        LookedUp::Found(entry) => Some(entry),
        _ => None,
    });
    let holder = holders.next().ok_or(CommandError::UsernameNotFound)?;
    match holders.next() {
        None => Ok(holder),
        Some(_) => Err(CommandError::UsernameHeldTwice),
    }
}

fn lookup_failed(error: HandleError) -> CommandError {
    match error {
        HandleError::Username(UsernameError::Transport(transport))
        | HandleError::Sdk(SdkError::Transport(transport)) => not_looked_up(transport),
        other => other.into(),
    }
}

/// Tells apart a node that gave no answer and one that refused. An answer of the wrong kind and a
/// proof that this device could not build are neither, and keep the text of the library.
fn not_looked_up(error: TransportError) -> CommandError {
    match error {
        TransportError::InvalidAddress
        | TransportError::Build(_)
        | TransportError::Connect(_)
        | TransportError::Request(_)
        | TransportError::TimedOut => CommandError::LookupNotAnswered(error),
        TransportError::Rejected(_)
        | TransportError::TimestampRefused { .. }
        | TransportError::DirectoryRefused { .. } => CommandError::LookupRefused(error),
        TransportError::UnexpectedResponse | TransportError::Proof(_) => {
            CommandError::Sdk(SdkError::Transport(error))
        }
    }
}

#[cfg(test)]
mod tests {
    use pigeon_crypto::mailbox_proof::MailboxProofError;
    use pigeon_sdk::error::TransportError;

    use super::{CommandError, not_looked_up};

    fn a_cause() -> std::io::Error {
        std::io::Error::other("a cause of the transport")
    }

    #[test]
    fn a_node_that_gave_no_answer_is_told_apart_from_one_that_refused() {
        for error in [
            TransportError::InvalidAddress,
            TransportError::build(a_cause()),
            TransportError::connect(a_cause()),
            TransportError::request(a_cause()),
            TransportError::TimedOut,
        ] {
            let told = not_looked_up(error.clone());
            assert!(
                matches!(&told, CommandError::LookupNotAnswered(cause) if *cause == error),
                "{told:?}"
            );
        }
        for error in [
            TransportError::DirectoryRefused {
                code: 1.try_into().unwrap(),
                current: None,
            },
            TransportError::TimestampRefused { node_time_ms: 1 },
        ] {
            let told = not_looked_up(error.clone());
            assert!(
                matches!(&told, CommandError::LookupRefused(cause) if *cause == error),
                "{told:?}"
            );
        }
    }

    #[test]
    fn a_wrong_answer_and_a_proof_that_was_not_built_are_not_told_as_a_refusal() {
        for (error, text) in [
            (
                TransportError::UnexpectedResponse,
                "the node answered with an unexpected message",
            ),
            (
                TransportError::Proof(MailboxProofError::Internal),
                "cannot build the proof",
            ),
        ] {
            assert_eq!(not_looked_up(error).to_string(), text);
        }
    }
}
