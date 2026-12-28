// SPDX-License-Identifier: AGPL-3.0-only
//! What an error of a hop says, and the error below it when it has one.

use std::error::Error;

use super::*;

/// The text of `error` and the text of the error below it.
fn told(error: &dyn Error) -> [String; 2] {
    let below = error.source().map(ToString::to_string);
    [error.to_string(), below.unwrap_or_default()]
}

fn reset() -> io::Error {
    io::Error::other("the stream was reset")
}

#[test]
fn an_error_of_a_frame_names_its_cause() {
    for (error, text, below) in [
        (
            HopReadError::TimedOut,
            "the frame of the hop did not come in time",
            "",
        ),
        (
            HopReadError::Interrupted(reset()),
            "the stream ended before the frame of the hop",
            "the stream was reset",
        ),
        (
            HopReadError::Refused(HopFrameError::Kind),
            "the frame of the hop is refused",
            "the kind of the frame is not known",
        ),
    ] {
        assert_eq!(told(&error), [text, below]);
    }
}

#[test]
fn an_error_of_an_answer_names_its_cause() {
    for (error, text, below) in [
        (
            HopAskError::TimedOut,
            "the hop was not answered in time",
            "",
        ),
        (
            HopAskError::Interrupted(reset()),
            "the stream ended before the answer to the hop",
            "the stream was reset",
        ),
        (
            HopAskError::UnknownCode(7),
            "the answer to the hop is no code",
            "",
        ),
    ] {
        assert_eq!(told(&error), [text, below]);
    }
}
