// SPDX-License-Identifier: AGPL-3.0-only
//! The bounds of the intro queue that a node and a client both depend on (ADR 0021
//! section 2.7.1, "Expiry"): the node enforces them on the blobs it keeps and a
//! client counts on them when it sizes how long a receiver may still see a copy.

/// The longest an unread intro blob may wait at the node that stored it: 30 days, the value of
/// libsignal's `MAX_UNACKNOWLEDGED_SESSION_AGE` (ADR 0011; ADR 0021 section 2.7.1). A longer wait
/// would keep a session start that is unusable anyway. The node range-checks its
/// `--intro-expiry-days` against it, and the receive side of a client sizes the lifetime of a
/// seen message id from it (ADR 0021 section 2.6.2, "Seen message ids (receiver)").
pub const MAX_INTRO_EXPIRY_DAYS: u32 = 30;

#[cfg(test)]
mod tests {
    use super::MAX_INTRO_EXPIRY_DAYS;

    #[test]
    fn the_intro_expiry_maximum_is_thirty_days() {
        assert_eq!(MAX_INTRO_EXPIRY_DAYS, 30);
    }
}
