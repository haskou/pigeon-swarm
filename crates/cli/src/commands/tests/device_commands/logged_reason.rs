// SPDX-License-Identifier: AGPL-3.0-only
//! The log line of a revocation that no node confirmed carries the whole chain
//! of the cause, and the error the user sees follows the kept fact.

use pigeon_sdk::error::{SdkError, TransportError};

use crate::{
    commands::{CommandError, revoke_device::not_confirmed},
    logging::{capture::Capture, subscriber},
};

/// What `not_confirmed` logs at `warn`, and the error it returns.
fn logged_and_returned(own: bool, kept: bool) -> (String, CommandError) {
    let cause = SdkError::Transport(TransportError::connect(std::io::Error::other(
        "no route to the node",
    )));
    let capture = Capture::default();
    let returned =
        tracing::subscriber::with_default(subscriber(capture.clone(), Some("warn")), || {
            not_confirmed(own, 3, &cause, kept)
        });
    (capture.text(), returned)
}

#[test]
fn a_sibling_revocation_that_no_node_confirmed_logs_the_whole_chain_of_its_cause() {
    let (logged, returned) = logged_and_returned(false, true);

    assert_eq!(
        logged
            .matches("reason=cannot connect to the node: no route to the node")
            .count(),
        1,
        "{logged}"
    );
    assert!(
        matches!(
            returned,
            CommandError::RevocationNotPublished {
                device: 3,
                kept: true
            }
        ),
        "{returned:?}"
    );
}

#[test]
fn an_own_revocation_that_no_node_confirmed_logs_the_whole_chain_of_its_cause() {
    let (logged, returned) = logged_and_returned(true, false);

    assert_eq!(
        logged
            .matches("reason=cannot connect to the node: no route to the node")
            .count(),
        1,
        "{logged}"
    );
    assert!(
        matches!(
            returned,
            CommandError::OwnRevocationNotPublished {
                device: 3,
                kept: false
            }
        ),
        "{returned:?}"
    );
}
