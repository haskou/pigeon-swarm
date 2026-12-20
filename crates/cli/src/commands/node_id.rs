// SPDX-License-Identifier: AGPL-3.0-only
//! `node-id`: connects to a node typed as a name and a port and prints the node ID that the
//! authenticated handshake of the connection proved, so an operator can compare it out of band
//! and paste the full address into `--peer` of `pigeon-node`.
//!
//! Everything but the printing is the SDK's: the typed address is parsed and its destination
//! checked by `pigeon_sdk::node_address`, the connection and the handshake are the connector's
//! (under its connection time limit), and the ID is read from no source but the handshake. The
//! command opens no profile, reads no password, writes no file and adds no peer.

use std::io;

use pigeon_libp2p_client::Libp2pConnector;
use pigeon_sdk::node_address::{ThirdPartyAddresses, TypedNodes, reach_node};

use super::CommandError;
use crate::args::NodeIdArgs;

/// What the command says after the address and the short ID: the ID is a claim of the network
/// until a person compares it, and a listed peer has privileges at the node.
const COMPARE_NOTE: &str = "Compare the short ID with the owner of the node over a channel you \
     trust before you paste the address into --peer of pigeon-node. Nothing was saved and no \
     peer was added.";

/// Reaches the node of `args` with no pinned ID and writes the address that connected, with the
/// ID, and the short ID to `out`.
///
/// The address is the IP address and port of the connection that the handshake authenticated,
/// not the typed name: `pigeon-node` dials only IP addresses, so a peer entry made from the typed
/// name would never connect.
///
/// # Errors
/// [`CommandError::NodeNotReached`] when the name does not resolve to a usable address or the
/// connection or handshake fails; [`CommandError::Output`] when `out` cannot be written.
pub async fn node_id(args: &NodeIdArgs, out: &mut dyn io::Write) -> Result<(), CommandError> {
    // The one address is the endpoint the person typed, which `reach_node` dials as typed: no
    // address written by someone else is judged, so no setting applies.
    let reached = reach_node(
        &Libp2pConnector::new(TypedNodes::default(), ThirdPartyAddresses::PublicOnly),
        &args.endpoint,
        None,
    )
    .await?;
    write_answer(&reached.peering_address(), &reached.known().short_id(), out)
}

/// The three lines of the answer: `address <address>`, `short-id <characters>` and the note to
/// compare.
fn write_answer(
    address: &str,
    short_id: &str,
    out: &mut dyn io::Write,
) -> Result<(), CommandError> {
    writeln!(out, "address {address}").map_err(CommandError::Output)?;
    writeln!(out, "short-id {short_id}").map_err(CommandError::Output)?;
    writeln!(out, "{COMPARE_NOTE}").map_err(CommandError::Output)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADDRESS: &str =
        "/ip4/192.0.2.7/tcp/2049/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";

    fn written() -> Vec<String> {
        let mut out = Vec::new();
        write_answer(ADDRESS, "z7EqHWmweQAJU5SA", &mut out).unwrap();
        String::from_utf8(out)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn the_answer_is_the_address_the_short_id_and_the_note_in_that_order() {
        assert_eq!(
            written(),
            [
                format!("address {ADDRESS}"),
                "short-id z7EqHWmweQAJU5SA".to_owned(),
                COMPARE_NOTE.to_owned(),
            ]
        );
    }

    #[test]
    fn the_note_says_to_compare_before_pasting_into_peer_and_that_nothing_was_kept() {
        for needle in [
            "Compare the short ID",
            "--peer of pigeon-node",
            "no peer was added",
        ] {
            assert!(COMPARE_NOTE.contains(needle), "{needle}");
        }
    }

    #[test]
    fn a_refused_output_is_an_output_error() {
        struct Closed;
        impl io::Write for Closed {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::from(io::ErrorKind::BrokenPipe))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let error = write_answer(ADDRESS, "z7EqHWmweQAJU5SA", &mut Closed).unwrap_err();
        assert!(matches!(error, CommandError::Output(_)), "{error:?}");
    }
}
