// SPDX-License-Identifier: AGPL-3.0-only
//! What an error of the inner channel says, and the error below it when it has one.

use std::error::Error;

use super::*;

/// The text of `error` and the text of the error below it.
fn told(error: &InnerError) -> [String; 2] {
    let below = error.source().map(ToString::to_string);
    [error.to_string(), below.unwrap_or_default()]
}

#[test]
fn an_error_of_the_inner_channel_names_its_cause() {
    let reset = || io::Error::other("the stream was reset");
    for (error, text, below) in [
        (
            InnerError::TimedOut,
            "the inner handshake did not end in time",
            "",
        ),
        (
            InnerError::Tls(tls::UpgradeError::ServerUpgrade(reset())),
            "the inner handshake failed",
            "Failed to upgrade server connection",
        ),
        (
            InnerError::WrongPeer,
            "the other end of the path is not the node that was named",
            "",
        ),
        (
            InnerError::Key,
            "the key of the other end proves nothing",
            "",
        ),
        (
            InnerError::Interrupted(reset()),
            "the inner channel ended before its opening frame",
            "the stream was reset",
        ),
        (
            InnerError::Opening(OpeningError::Version(0x13)),
            "the opening frame is refused",
            "the version of the path is not known: 0x13",
        ),
        (
            InnerError::NotAdmitted,
            "the other end of the path is not admitted",
            "",
        ),
    ] {
        assert_eq!(told(&error), [text, below]);
    }
}
