// SPDX-License-Identifier: AGPL-3.0-only
//! Whether `zbus` 6.2.1 completes its handshake on the SASL answers the fake bus injected at step 0
//! (holder SL-HOLD-PS958-r3, note 3/4). Only then is the rest of the bytes the start of its message
//! stream, whose first frame it takes as the answer to `Hello`; otherwise the client never reads a
//! frame, and no frame may be paired with a call (O4 must not take an `Absent` proof from it).
//!
//! The rules mirror the `zbus` 6.2.1 source exactly; the parity check pins that version, and a version
//! bump is a review of this module:
//! - `connection/handshake/common.rs`, `read_commands`: a line ends at the first line feed, the byte
//!   before it must be a carriage return (a line feed first is the F1 panic site, a refusal here), and
//!   each line is UTF-8;
//! - `connection/handshake/command.rs`, `FromStr for Command`: the words of a line split at ASCII
//!   whitespace; `OK` needs a GUID word (`Guid::from_str`, `uuid::Uuid::try_parse`) and ignores further
//!   words; `AGREE_UNIX_FD`; `ERROR` with any text;
//! - `connection/handshake/client.rs`: the first answer (`receive_auth_response`) must be `OK`; when
//!   the client sent `NEGOTIATE_UNIX_FD`, one more answer (`receive_secondary_responses`) must be `OK`
//!   with the same GUID text (`set_guid`), `AGREE_UNIX_FD`, or `ERROR` (it goes on without
//!   descriptors). The address of the harness names no GUID, so the first `OK` sets it.

use std::str::FromStr as _;

/// How `zbus` reads the injected SASL answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaslReading {
    /// The handshake completes; the message stream starts at this offset of the injected bytes.
    Completes {
        /// The offset of the first byte after the last answer `zbus` reads.
        stream_start: usize,
    },
    /// The handshake fails (or panics at F1): the client reads no frame.
    Refused,
}

/// One answer, as `zbus` takes it.
enum Answer<'a> {
    /// `OK` with this GUID text.
    Ok(&'a str),
    /// `AGREE_UNIX_FD`.
    AgreeUnixFd,
    /// `ERROR`, with any text.
    Error,
    /// Any other line, or one that does not parse.
    Other,
}

fn answer_of(line: &str) -> Answer<'_> {
    let mut words = line.split_ascii_whitespace();
    match words.next() {
        Some("OK") => match words.next() {
            Some(guid) if zbus::Guid::from_str(guid).is_ok() => Answer::Ok(guid),
            _ => Answer::Other,
        },
        Some("AGREE_UNIX_FD") => Answer::AgreeUnixFd,
        Some("ERROR") => Answer::Error,
        _ => Answer::Other,
    }
}

/// The next line of `bytes` from `start` as `zbus` cuts it, and the offset after it; `None` when
/// `zbus` refuses it or the bytes end first (the fake bus then shuts its write side: an end of stream).
fn next_line(bytes: &[u8], start: usize) -> Option<(&str, usize)> {
    let rest = bytes.get(start..)?;
    let line_feed = rest.iter().position(|byte| *byte == b'\n')?;
    // `recv_buffer[lf_index - 1]`: a line feed first panics (F1), a refusal of the handshake.
    let before = line_feed.checked_sub(1)?;
    if rest.get(before) != Some(&b'\r') {
        return None;
    }
    let line = std::str::from_utf8(rest.get(..=line_feed)?).ok()?;
    Some((line, start + line_feed + 1))
}

/// How `zbus` reads `injected` as the answers to its SASL lines; `asked_for_descriptors` is whether it
/// sent `NEGOTIATE_UNIX_FD`.
#[must_use]
pub fn zbus_reading(injected: &[u8], asked_for_descriptors: bool) -> SaslReading {
    let Some((first, after_first)) = next_line(injected, 0) else {
        return SaslReading::Refused;
    };
    let Answer::Ok(guid) = answer_of(first) else {
        return SaslReading::Refused;
    };
    if !asked_for_descriptors {
        return SaslReading::Completes {
            stream_start: after_first,
        };
    }
    let Some((second, after_second)) = next_line(injected, after_first) else {
        return SaslReading::Refused;
    };
    let accepted = match answer_of(second) {
        Answer::Ok(again) => again == guid,
        Answer::AgreeUnixFd | Answer::Error => true,
        Answer::Other => false,
    };
    if accepted {
        SaslReading::Completes {
            stream_start: after_second,
        }
    } else {
        SaslReading::Refused
    }
}
