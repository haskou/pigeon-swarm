// SPDX-License-Identifier: AGPL-3.0-only
//! What `reach_node` reports for each way a node is not reached: the states that the adapter
//! tells apart, the failures that stay transport errors, and the node that answers with another
//! id.

use std::io;

use super::super::{ConnectFailure, ReachError, reach_node};
use super::{Probe, endpoint, fixed_peer_id};
use crate::error::TransportError;

/// A probe whose connection fails with `error`.
fn failing_with(error: TransportError) -> Probe {
    Probe {
        answer: Err(error),
        asked: std::sync::Mutex::default(),
    }
}

#[tokio::test]
async fn each_state_the_adapter_told_apart_is_its_own_reach_error() {
    for state in [
        ConnectFailure::DnsLookupFailed,
        ConnectFailure::DestinationRefused,
        ConnectFailure::ConnectionRefused,
        ConnectFailure::NodeIdChanged,
    ] {
        let probe = failing_with(TransportError::connect(state));
        let error = reach_node(&probe, &endpoint("node.example:1"), None)
            .await
            .unwrap_err();
        assert_eq!(error, ReachError::Connect(state));
    }
}

#[tokio::test]
async fn a_failure_with_no_state_stays_a_transport_error_whole() {
    let other = TransportError::connect(io::Error::from(io::ErrorKind::ConnectionRefused));
    for failure in [
        TransportError::TimedOut,
        TransportError::InvalidAddress,
        other.clone(),
    ] {
        let probe = failing_with(failure.clone());
        let error = reach_node(&probe, &endpoint("node.example:1"), None)
            .await
            .unwrap_err();
        assert_eq!(error, ReachError::Transport(failure));
    }
}

#[tokio::test]
async fn a_state_in_a_failure_that_is_not_a_connect_failure_is_not_read_as_one() {
    let failure = TransportError::request(ConnectFailure::ConnectionRefused);
    let error = reach_node(
        &failing_with(failure.clone()),
        &endpoint("node.example:1"),
        None,
    )
    .await
    .unwrap_err();
    assert_eq!(error, ReachError::Transport(failure));
}

#[tokio::test]
async fn no_state_names_the_endpoint_or_an_address() {
    for state in [
        ConnectFailure::DnsLookupFailed,
        ConnectFailure::DestinationRefused,
        ConnectFailure::ConnectionRefused,
    ] {
        let probe = failing_with(TransportError::connect(state));
        let error = reach_node(&probe, &endpoint("secret-name.example:2049"), None)
            .await
            .unwrap_err();
        let shown = format!("{error} {error:?}");
        assert!(
            !shown.contains("secret-name") && !shown.contains("2049"),
            "{shown}"
        );
    }
}

#[tokio::test]
async fn another_id_than_the_pinned_one_is_reported_stores_nothing_and_is_accepted_only_by_choice()
{
    let (pinned, other) = (fixed_peer_id(1), fixed_peer_id(2));
    let typed = endpoint("node.example:2049");

    let error = reach_node(&Probe::answering(other), &typed, Some(pinned))
        .await
        .unwrap_err();

    let ReachError::DifferentNodeAnswered(different) = error else {
        panic!("another id is a different node answered: {error:?}");
    };
    assert_eq!(
        different.pinned_short(),
        super::last_characters(&pinned.to_string())
    );
    assert_eq!(
        different.answered_short(),
        super::last_characters(&other.to_string())
    );
    // Nothing was returned to store; only the explicit choice makes the answered node the node.
    let accepted = different.accept_new_id();
    assert_eq!(accepted.peer_id(), &other);
    assert_eq!(accepted.endpoint(), &typed);
}
