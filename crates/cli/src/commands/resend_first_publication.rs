// SPDX-License-Identifier: AGPL-3.0-only
//! `resend-first-publication`: sends again the first records that `create-identity` signed and
//! kept and that no node confirmed (ADR 0014 section 2.9.1).
//!
//! The command holds no rule. The profile says whether its first records are unconfirmed
//! (`Profile::first_publication`), and the SDK checks that the kept records are the ones of this
//! profile, that the node is the one they are signed for, and sends the same bytes on one
//! connection. Nothing is signed, no seed is read and no password is asked for a signature: the
//! password only opens the profile, as for `send`.

use std::io::Write;

use pigeon_libp2p_client::Libp2pConnector;
use pigeon_platform::clock::SystemClock;
use pigeon_sdk::{FirstPublication, Profile};

use super::{CommandError, connector};
use crate::args::ResendFirstPublicationArgs;

/// `resend-first-publication`: sends the kept first records of `profile` to the node they are
/// signed for. Standard output gets the account id as one line, as `create-identity` prints it.
/// A profile whose first records a node confirmed, or that never signed them, gets a refusal of
/// its own and no request.
///
/// # Errors
/// [`CommandError::FirstPublicationConfirmed`] and [`CommandError::FirstPublicationNotSigned`],
/// before any connection; [`CommandError::Sdk`] when the kept records do not match the profile
/// (`KeptFirstRecordsDoNotMatch`), the address names another node than the one they are signed
/// for, the node cannot be reached or refuses a record (the profile keeps its state and nothing
/// is signed); [`CommandError::Profile`] when the state cannot be read;
/// [`CommandError::Output`] when the line cannot be written.
pub async fn resend_first_publication(
    args: &ResendFirstPublicationArgs,
    profile: &Profile,
) -> Result<(), CommandError> {
    let address = address_to_dial(args, profile)?;
    let connector = connector(std::slice::from_ref(&address), args.dial.third_party);
    send_again(&connector, &address, profile, &mut std::io::stdout().lock()).await
}

/// The address the kept records go to: `--node` when it is given (another address of the node
/// the records are signed for is allowed; the SDK refuses another node), else the address the
/// first publication was made at.
fn address_to_dial(
    args: &ResendFirstPublicationArgs,
    profile: &Profile,
) -> Result<String, CommandError> {
    match profile.first_publication()? {
        FirstPublication::NotSigned => Err(CommandError::FirstPublicationNotSigned),
        FirstPublication::Confirmed => Err(CommandError::FirstPublicationConfirmed),
        FirstPublication::Unconfirmed { node_address } => {
            Ok(args.node.clone().unwrap_or(node_address))
        }
    }
}

/// The send of [`resend_first_publication`] over `connector`, which tests build for the nodes
/// they started.
pub(super) async fn send_again(
    connector: &Libp2pConnector,
    address: &str,
    profile: &Profile,
    out: &mut impl Write,
) -> Result<(), CommandError> {
    let published = profile
        .resend_first_publication(connector, address, &SystemClock)
        .await?;
    let account_id = pigeon_sdk::lowercase_hex(&published.account_id);
    tracing::info!(
        account_id = %account_id,
        one_time_prekeys = published.one_time_prekeys_stored,
        "first records sent again and read back"
    );
    if published.one_time_prekeys_rejected > 0 {
        tracing::warn!(
            rejected = published.one_time_prekeys_rejected,
            "the node did not add some one-time prekeys"
        );
    }
    writeln!(out, "account-id {account_id}").map_err(CommandError::Output)
}
