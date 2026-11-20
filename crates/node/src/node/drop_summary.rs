// SPDX-License-Identifier: AGPL-3.0-only
//! One summary line per protocol every [`SUMMARY_INTERVAL`] for the requests
//! the node drops or cannot answer (spec section 4.5, "Streams per
//! connection").
//!
//! Both counts below are caused by the peer: a request over the rate of its
//! connection is dropped unanswered, and a request whose requester closed the
//! stream before the answer is ready cannot be answered. At 10 requests a second
//! per connection and 512 incoming connections an attacker could make either
//! happen thousands of times a second, so neither writes a line of its own:
//! each only adds to a counter, and [`DropSummary::flush`] writes one line per
//! protocol with the counts. The line holds the protocol and two numbers, never
//! a peer id or an address.

use std::time::Duration;

use libp2p::request_response::{self, ResponseChannel};

/// How often the counters are written and reset: one line per protocol per
/// minute at most (security-lead pick, spec section 4.5).
pub(super) const SUMMARY_INTERVAL: Duration = Duration::from_secs(60);

/// The request-response protocols of the node, each with its own counters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Protocol {
    /// `/pigeon/mailbox/1`.
    MailboxV1,
    /// `/pigeon/directory/0`.
    Directory,
}

impl Protocol {
    /// The name the summary line carries.
    const fn name(self) -> &'static str {
        match self {
            Self::MailboxV1 => "mailbox/1",
            Self::Directory => "directory/0",
        }
    }
}

/// What one protocol counted since the last flush.
#[derive(Clone, Copy, Debug, Default)]
struct Counts {
    /// Requests dropped unanswered because their connection was over its rate.
    dropped_over_rate: u64,
    /// Answers that could not be sent because the requester went away.
    responses_not_sent: u64,
}

/// The counters of every protocol.
#[derive(Debug, Default)]
pub(super) struct DropSummary {
    mailbox_v1: Counts,
    directory: Counts,
}

impl DropSummary {
    /// Counters at zero.
    pub(super) fn new() -> Self {
        Self::default()
    }

    fn counts_mut(&mut self, protocol: Protocol) -> &mut Counts {
        match protocol {
            Protocol::MailboxV1 => &mut self.mailbox_v1,
            Protocol::Directory => &mut self.directory,
        }
    }

    /// Counts one request dropped for its connection's rate.
    pub(super) fn over_rate(&mut self, protocol: Protocol) {
        let counts = self.counts_mut(protocol);
        counts.dropped_over_rate = counts.dropped_over_rate.saturating_add(1);
    }

    /// Sends `response` on `channel` through `behaviour` and counts the answer
    /// when the requester went away before it could be sent.
    ///
    /// This is the only place of the node that calls
    /// `request_response::Behaviour::send_response` (every other call is a
    /// `clippy::disallowed_methods` error, `clippy.toml`): the result of a send
    /// never leaves this function, so no caller can log it, skip it or count it
    /// wrongly. A peer can make a send fail with every request it opens (it
    /// closes its stream before the answer is ready), so the failure is only
    /// ever counted (spec section 4.5, "Streams per connection").
    pub(super) fn send_answer<C>(
        &mut self,
        protocol: Protocol,
        behaviour: &mut request_response::Behaviour<C>,
        channel: ResponseChannel<C::Response>,
        response: C::Response,
    ) where
        C: request_response::Codec + Send + Clone + 'static,
    {
        #[expect(
            clippy::disallowed_methods,
            reason = "the one counting sender of the node: the result of a send is counted here and never returned (spec 4.5, Streams per connection)"
        )]
        let sent = behaviour.send_response(channel, response);
        self.response_result(protocol, &sent);
    }

    /// Counts one answer that could not be sent: `sent` is what the swarm
    /// returned for it, and an `Err` means the requester went away.
    fn response_result<T>(&mut self, protocol: Protocol, sent: &Result<(), T>) {
        if sent.is_err() {
            let counts = self.counts_mut(protocol);
            counts.responses_not_sent = counts.responses_not_sent.saturating_add(1);
        }
    }

    /// Writes one line for every protocol that counted something, then starts
    /// every count again from zero.
    pub(super) fn flush(&mut self) {
        for protocol in [Protocol::MailboxV1, Protocol::Directory] {
            let counts = std::mem::take(self.counts_mut(protocol));
            if counts.dropped_over_rate == 0 && counts.responses_not_sent == 0 {
                continue;
            }
            tracing::warn!(
                protocol = protocol.name(),
                interval_secs = SUMMARY_INTERVAL.as_secs(),
                dropped_over_rate = counts.dropped_over_rate,
                responses_not_sent = counts.responses_not_sent,
                "requests not served in the last interval: dropped over the rate, or answers not \
                 sent because the requester went away"
            );
        }
    }

    /// Sets a count (tests of the saturation).
    #[cfg(test)]
    fn set_over_rate_for_test(&mut self, protocol: Protocol, value: u64) {
        self.counts_mut(protocol).dropped_over_rate = value;
    }
}

/// What the mailbox jobs dropped before any work: a `Register` over the rate of
/// its source prefix, a request that found its job class full, and a request
/// that did not fit a byte budget (answered `INTERNAL`). All are caused by the
/// peer, so, like [`DropSummary`], none writes a line of its own:
/// [`JobDrops::flush`] writes one line a minute at most, with the counts and no
/// peer id, prefix or address.
#[derive(Debug, Default)]
pub(super) struct JobDrops {
    register_over_rate: u64,
    class_full: u64,
    over_budget: u64,
}

impl JobDrops {
    /// Counts one `Register` dropped for the rate of its source prefix.
    pub(super) fn register_over_rate(&mut self) {
        self.register_over_rate = self.register_over_rate.saturating_add(1);
    }

    /// Counts one request dropped because its job class was full.
    pub(super) fn class_full(&mut self) {
        self.class_full = self.class_full.saturating_add(1);
    }

    /// Counts one request that did not fit the read budget or the response
    /// budget (PS-596).
    pub(super) fn over_budget(&mut self) {
        self.over_budget = self.over_budget.saturating_add(1);
    }

    /// The requests over a byte budget so far (tests).
    #[cfg(test)]
    pub(super) const fn over_budget_count(&self) -> u64 {
        self.over_budget
    }

    /// The counts so far: `Register`s over the rate, requests over a class bound
    /// (tests).
    #[cfg(test)]
    pub(super) const fn counts(&self) -> (u64, u64) {
        (self.register_over_rate, self.class_full)
    }

    /// Writes one line when something was counted, then starts the counts again.
    pub(super) fn flush(&mut self) {
        let counts = std::mem::take(self);
        if counts.register_over_rate == 0 && counts.class_full == 0 && counts.over_budget == 0 {
            return;
        }
        tracing::warn!(
            protocol = Protocol::MailboxV1.name(),
            interval_secs = SUMMARY_INTERVAL.as_secs(),
            register_over_rate = counts.register_over_rate,
            job_class_full = counts.class_full,
            over_budget = counts.over_budget,
            "requests dropped before any work in the last interval: a Register over the rate of \
             its source prefix, a request that found its job class full, or a request answered \
             INTERNAL because it did not fit a byte budget"
        );
    }
}

/// What the directory jobs dropped before any work because a request did not fit
/// a byte budget (ADR 0021 section 2.14, spec row "Directory byte budgets and the
/// stream limit"): the read budget, which the codec refused after one byte, or
/// the response budget, which was full when the request reached the loop. The stream ends with no bytes in both cases (no
/// wire change). Caused by the peer, so, like [`JobDrops`], it writes no line of
/// its own: [`DirectoryDrops::flush`] writes one line a minute at most, with the
/// count and no peer id, prefix or address.
#[derive(Debug, Default)]
pub(super) struct DirectoryDrops {
    over_budget: u64,
}

impl DirectoryDrops {
    /// Counts one request that did not fit the read budget or the response
    /// budget.
    pub(super) fn over_budget(&mut self) {
        self.over_budget = self.over_budget.saturating_add(1);
    }

    /// The requests over a byte budget so far (tests).
    #[cfg(test)]
    pub(super) const fn over_budget_count(&self) -> u64 {
        self.over_budget
    }

    /// Writes one line when something was counted, then starts the count again.
    pub(super) fn flush(&mut self) {
        let counts = std::mem::take(self);
        if counts.over_budget == 0 {
            return;
        }
        tracing::warn!(
            protocol = Protocol::Directory.name(),
            interval_secs = SUMMARY_INTERVAL.as_secs(),
            over_budget = counts.over_budget,
            "requests dropped unanswered before any work in the last interval because they did \
             not fit a byte budget"
        );
    }
}

#[cfg(test)]
mod send_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logging::{subscriber, test_support::Capture};
    use pigeon_crypto::log_forms::{self, Watched};

    /// What `summary` writes when it is flushed, under `directives`.
    fn flushed(summary: &mut DropSummary, directives: &str) -> String {
        let capture = Capture::default();
        tracing::subscriber::with_default(subscriber(capture.clone(), Some(directives)), || {
            summary.flush();
        });
        capture.text()
    }

    /// Runs `work` under `directives` and returns what it wrote.
    fn logged(directives: &str, work: impl FnOnce()) -> String {
        let capture = Capture::default();
        tracing::subscriber::with_default(subscriber(capture.clone(), Some(directives)), work);
        capture.text()
    }

    fn lines(output: &str) -> Vec<&str> {
        output.lines().collect()
    }

    #[test]
    fn a_thousand_requests_over_the_rate_write_one_line_with_the_count() {
        let mut summary = DropSummary::new();
        let during = logged("trace", || {
            for _ in 0..1000 {
                summary.over_rate(Protocol::MailboxV1);
            }
        });
        assert_eq!(during, "", "a drop wrote a line of its own");
        let output = flushed(&mut summary, "trace");
        assert_eq!(lines(&output).len(), 1, "{output}");
        assert!(output.contains("dropped_over_rate=1000"), "{output}");
        // The line states the window it sums up: one a minute (spec section 4.5).
        assert!(output.contains("interval_secs=60"), "{output}");
    }

    #[test]
    fn a_thousand_responses_to_a_requester_that_went_away_write_one_line_with_the_count() {
        let mut summary = DropSummary::new();
        let during = logged("trace", || {
            for _ in 0..1000 {
                summary.response_result(Protocol::Directory, &Err::<(), ()>(()));
            }
        });
        assert_eq!(during, "", "a lost response wrote a line of its own");
        let output = flushed(&mut summary, "info");
        assert_eq!(lines(&output).len(), 1, "{output}");
        assert!(output.contains("responses_not_sent=1000"), "{output}");
        assert!(output.contains(" WARN "), "{output}");
    }

    #[test]
    fn a_response_that_was_sent_is_not_counted() {
        let mut summary = DropSummary::new();
        summary.response_result(Protocol::MailboxV1, &Ok::<(), ()>(()));
        assert_eq!(flushed(&mut summary, "trace"), "");
    }

    #[test]
    fn each_protocol_gets_its_own_line_and_both_counts_share_it() {
        let mut summary = DropSummary::new();
        for _ in 0..3 {
            summary.over_rate(Protocol::MailboxV1);
        }
        for _ in 0..5 {
            summary.response_result(Protocol::MailboxV1, &Err::<(), ()>(()));
        }
        for _ in 0..7 {
            summary.over_rate(Protocol::Directory);
        }
        let output = flushed(&mut summary, "info");
        let mailbox: Vec<&str> = output
            .lines()
            .filter(|line| line.contains("mailbox/1"))
            .collect();
        let directory: Vec<&str> = output
            .lines()
            .filter(|line| line.contains("directory/0"))
            .collect();
        assert_eq!(lines(&output).len(), 2, "{output}");
        assert_eq!(mailbox.len(), 1, "{output}");
        assert!(mailbox[0].contains("dropped_over_rate=3"), "{output}");
        assert!(mailbox[0].contains("responses_not_sent=5"), "{output}");
        assert_eq!(directory.len(), 1, "{output}");
        assert!(directory[0].contains("dropped_over_rate=7"), "{output}");
        assert!(directory[0].contains("responses_not_sent=0"), "{output}");
    }

    #[test]
    fn nothing_is_written_when_nothing_was_dropped_and_a_flush_starts_a_new_count() {
        let mut summary = DropSummary::new();
        assert_eq!(flushed(&mut summary, "trace"), "");
        summary.over_rate(Protocol::Directory);
        assert_eq!(lines(&flushed(&mut summary, "info")).len(), 1);
        assert_eq!(flushed(&mut summary, "trace"), "");
        summary.over_rate(Protocol::Directory);
        let output = flushed(&mut summary, "info");
        assert!(output.contains("dropped_over_rate=1 "), "{output}");
    }

    #[test]
    fn the_counts_stop_at_their_maximum_instead_of_wrapping() {
        let mut summary = DropSummary::new();
        summary.set_over_rate_for_test(Protocol::MailboxV1, u64::MAX);
        summary.over_rate(Protocol::MailboxV1);
        let output = flushed(&mut summary, "info");
        assert!(
            output.contains(&format!("dropped_over_rate={}", u64::MAX)),
            "{output}"
        );
    }

    #[test]
    fn a_summary_line_names_the_protocol_and_the_counts_only() {
        let mut summary = DropSummary::new();
        summary.over_rate(Protocol::MailboxV1);
        let output = flushed(&mut summary, "info");
        log_forms::assert_no_leaks(&output, &[Watched::given("a peer id", &["12D3Koo"])]);
        assert!(!output.contains("peer"), "{output}");
    }
}
