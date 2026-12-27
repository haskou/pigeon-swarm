// SPDX-License-Identifier: AGPL-3.0-only
//! `list-networks` and `join-network`: the text of what the SDK says about the networks of the
//! account. No rule is here.

use std::{io::Write, path::Path};

use pigeon_sdk::{JoinedNetwork, NetworkAtNode, NetworkStanding, Profile, lowercase_hex};

use super::{CommandError, connector, network, write_public_bytes};
use crate::args::{JoinNetworkArgs, ListNetworksArgs};

/// `list-networks`: asks the node of `--node` and prints one line per network of the account.
///
/// # Errors
/// [`CommandError::Sdk`] for an address that is none, a removed device or a profile that cannot be
/// read, and [`CommandError::Output`]. A node that gives no answer is no error: its lines say so.
pub async fn list_networks(
    args: &ListNetworksArgs,
    profile: &Profile,
    out: &mut impl Write,
) -> Result<(), CommandError> {
    let connector = connector(std::slice::from_ref(&args.node), args.dial.third_party);
    let networks = profile.networks_at_node(&connector, &args.node).await?;
    for at_node in &networks {
        writeln!(out, "{}", line_of(at_node)).map_err(CommandError::Output)?;
    }
    Ok(())
}

/// The line of one network, whose tokens a script reads.
fn line_of(at_node: &NetworkAtNode) -> String {
    let status = match &at_node.standing {
        NetworkStanding::Available => "available".to_owned(),
        NetworkStanding::NotAvailableFromThisNode { reach } => {
            let addresses: Vec<_> = reach
                .iter()
                .map(|node| node.address().to_string())
                .collect();
            let reach = match addresses.as_slice() {
                [] => String::new(),
                known => format!(" reach={}", known.join(",")),
            };
            format!("not-available-from-this-node{reach}")
        }
        // A state of a later SDK is not told as one of the two above.
        _ => "not-known".to_owned(),
    };
    let network = lowercase_hex(at_node.network.as_bytes());
    format!("network={network} status={status}")
}

/// `join-network`: adds the network of `--network` to the account, writes the file for the owner
/// of the node and prints the account id, as `create-identity` prints it, with the version and the
/// active devices of the list in the file: the owner of the node compares them.
///
/// # Errors
/// [`CommandError::JoinNetwork`] when no file was made; [`CommandError::File`] when it could not
/// be written, after which the command is run again; [`CommandError::Output`].
pub async fn join_network(
    args: &JoinNetworkArgs,
    profile: &Profile,
    out: &mut impl Write,
) -> Result<(), CommandError> {
    let network = network(&args.network.0)?;
    // The node of the account is one that the person chose before.
    let own_node = profile
        .stored_node()?
        .map(|node| node.address().to_string());
    let typed: Vec<&str> = [Some(args.node.as_str()), own_node.as_deref()]
        .into_iter()
        .flatten()
        .collect();
    let connector = connector(&typed, args.dial.third_party);
    let joined = profile
        .join_network(&connector, &network, &args.node)
        .await?;
    hand_over(&joined, &args.member_file, out)
}

/// Writes the file of `joined` at `member_file` and prints the numbers that go with it. It has no
/// profile to read, so it prints no number of another list than the one in the file.
///
/// # Errors
/// [`CommandError::File`] and [`CommandError::Output`].
pub(super) fn hand_over(
    joined: &JoinedNetwork,
    member_file: &Path,
    out: &mut impl Write,
) -> Result<(), CommandError> {
    write_public_bytes(member_file, &joined.member_file)?;
    writeln!(
        out,
        "account-id {}\ndevice-list-version {}\nactive-devices {}",
        lowercase_hex(joined.account_id.as_bytes()),
        joined.device_list_version,
        joined.active_devices
    )
    .map_err(CommandError::Output)
}
