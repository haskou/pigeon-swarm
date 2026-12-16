// SPDX-License-Identifier: AGPL-3.0-only
//! The node's frame time (ADR 0036 rule 4): a heartbeat after the heartbeat
//! time with no frame written, a notice at once, one frame in flight, and the
//! end of a stream whose frame is not answered in time. The clock is an
//! argument, so no test waits.

use std::time::{Duration, Instant};

use pigeon_proto::mailbox_v1::notify::{NodeFrame, NotifyWireError, SubscribeStatus};

use super::super::{FrameLimits, FrameLimitsError, NodeFrames, NodeStep};

const HEARTBEAT: Duration = Duration::from_secs(30);
const ANSWER: Duration = Duration::from_secs(60);
const TICK: Duration = Duration::from_nanos(1);
/// The last instant before the heartbeat is due, and before the answer is late.
const JUST_BEFORE_HEARTBEAT: Duration = HEARTBEAT.saturating_sub(TICK);
const JUST_BEFORE_ANSWER: Duration = ANSWER.saturating_sub(TICK);

fn secs(seconds: u64) -> Duration {
    Duration::from_secs(seconds)
}

/// An accepted stream: subscribe read and status written at `start`, answered at
/// `start`.
fn accepted(start: Instant) -> NodeFrames {
    let mut frames = NodeFrames::new(FrameLimits::protocol(), start);
    assert_eq!(
        frames.send_status(SubscribeStatus::Accepted, start),
        Ok(0x00)
    );
    frames.read_client_byte(0x00).unwrap();
    frames
}

mod limits {
    use super::*;

    #[test]
    fn the_protocol_limits_are_30_and_60_seconds() {
        let limits = FrameLimits::protocol();
        assert_eq!(limits.heartbeat(), HEARTBEAT);
        assert_eq!(limits.answer(), ANSWER);
    }

    #[test]
    fn the_limits_are_arguments() {
        let limits = FrameLimits::new(secs(5), secs(7)).unwrap();
        assert_eq!((limits.heartbeat(), limits.answer()), (secs(5), secs(7)));
    }

    #[test]
    fn a_zero_limit_is_refused() {
        assert_eq!(
            FrameLimits::new(Duration::ZERO, ANSWER),
            Err(FrameLimitsError::ZeroHeartbeat)
        );
        assert_eq!(
            FrameLimits::new(HEARTBEAT, Duration::ZERO),
            Err(FrameLimitsError::ZeroAnswer)
        );
        assert!(
            FrameLimitsError::ZeroHeartbeat
                .to_string()
                .contains("heartbeat")
        );
        assert!(FrameLimitsError::ZeroAnswer.to_string().contains("answer"));
    }

    #[test]
    fn the_limits_the_caller_passes_drive_the_clock() {
        let start = Instant::now();
        let limits = FrameLimits::new(secs(5), secs(7)).unwrap();
        let mut frames = NodeFrames::new(limits, start);
        frames
            .send_status(SubscribeStatus::Accepted, start)
            .unwrap();
        assert_eq!(
            frames.step(start + secs(6), false),
            Ok(NodeStep::WaitUntil(start + secs(7)))
        );
        assert_eq!(
            frames.step(start + secs(7), false),
            Ok(NodeStep::AnswerExpired)
        );
        let mut frames = NodeFrames::new(limits, start);
        frames
            .send_status(SubscribeStatus::Accepted, start)
            .unwrap();
        frames.read_client_byte(0x00).unwrap();
        assert_eq!(
            frames.step(start + secs(4), false),
            Ok(NodeStep::WaitUntil(start + secs(5)))
        );
        assert!(matches!(
            frames.step(start + secs(5), false),
            Ok(NodeStep::Write {
                frame: NodeFrame::Heartbeat,
                byte: 0x00
            })
        ));
    }
}

mod heartbeat {
    use super::*;

    #[test]
    fn nothing_is_written_before_the_heartbeat_time() {
        let start = Instant::now();
        let mut frames = accepted(start);
        assert_eq!(
            frames.step(start + JUST_BEFORE_HEARTBEAT, false),
            Ok(NodeStep::WaitUntil(start + HEARTBEAT))
        );
    }

    #[test]
    fn a_heartbeat_goes_when_the_heartbeat_time_has_passed_since_the_last_write() {
        let start = Instant::now();
        let mut frames = accepted(start);
        assert_eq!(
            frames.step(start + HEARTBEAT, false),
            Ok(NodeStep::Write {
                frame: NodeFrame::Heartbeat,
                byte: 0x00
            })
        );
    }

    #[test]
    fn the_heartbeat_time_counts_from_the_status_when_no_frame_followed() {
        let start = Instant::now();
        let mut frames = NodeFrames::new(FrameLimits::protocol(), start);
        let status_at = start + secs(10);
        frames
            .send_status(SubscribeStatus::Accepted, status_at)
            .unwrap();
        frames.read_client_byte(0x00).unwrap();
        assert_eq!(
            frames.step(status_at + JUST_BEFORE_HEARTBEAT, false),
            Ok(NodeStep::WaitUntil(status_at + HEARTBEAT))
        );
    }

    #[test]
    fn the_heartbeat_time_restarts_at_every_written_frame() {
        let start = Instant::now();
        let mut frames = accepted(start);
        let first = start + HEARTBEAT;
        assert!(matches!(
            frames.step(first, false),
            Ok(NodeStep::Write { .. })
        ));
        frames.read_client_byte(0x00).unwrap();
        assert_eq!(
            frames.step(first + JUST_BEFORE_HEARTBEAT, false),
            Ok(NodeStep::WaitUntil(first + HEARTBEAT))
        );
        assert!(matches!(
            frames.step(first + HEARTBEAT, false),
            Ok(NodeStep::Write {
                frame: NodeFrame::Heartbeat,
                ..
            })
        ));
    }
}

mod notice {
    use super::*;

    #[test]
    fn a_notice_goes_at_once_and_not_after_the_heartbeat_time() {
        let start = Instant::now();
        let mut frames = accepted(start);
        assert_eq!(
            frames.step(start + secs(1), true),
            Ok(NodeStep::Write {
                frame: NodeFrame::Notice,
                byte: 0x01
            })
        );
    }

    #[test]
    fn a_notice_is_written_instead_of_a_heartbeat_that_is_due_too() {
        let start = Instant::now();
        let mut frames = accepted(start);
        assert!(matches!(
            frames.step(start + HEARTBEAT, true),
            Ok(NodeStep::Write {
                frame: NodeFrame::Notice,
                byte: 0x01
            })
        ));
    }

    #[test]
    fn a_notice_restarts_the_heartbeat_time() {
        let start = Instant::now();
        let mut frames = accepted(start);
        let notice_at = start + secs(20);
        frames.step(notice_at, true).unwrap();
        frames.read_client_byte(0x00).unwrap();
        assert_eq!(
            frames.step(notice_at + secs(29), false),
            Ok(NodeStep::WaitUntil(notice_at + HEARTBEAT))
        );
    }

    #[test]
    fn a_landing_while_a_frame_is_unanswered_writes_nothing_until_the_answer() {
        let start = Instant::now();
        let mut frames = accepted(start);
        frames.step(start + secs(1), true).unwrap();
        let waiting = frames.step(start + secs(2), true);
        assert_eq!(waiting, Ok(NodeStep::WaitUntil(start + secs(1) + ANSWER)));
        frames.read_client_byte(0x00).unwrap();
        assert!(matches!(
            frames.step(start + secs(3), true),
            Ok(NodeStep::Write {
                frame: NodeFrame::Notice,
                ..
            })
        ));
    }
}

mod answer {
    use super::*;

    #[test]
    fn the_status_waits_for_its_answer_for_the_answer_time() {
        let start = Instant::now();
        let mut frames = NodeFrames::new(FrameLimits::protocol(), start);
        frames
            .send_status(SubscribeStatus::Accepted, start)
            .unwrap();
        assert_eq!(
            frames.step(start + JUST_BEFORE_ANSWER, false),
            Ok(NodeStep::WaitUntil(start + ANSWER))
        );
    }

    #[test]
    fn a_frame_not_answered_within_the_answer_time_ends_the_stream() {
        let start = Instant::now();
        let mut frames = accepted(start);
        let written = start + HEARTBEAT;
        frames.step(written, false).unwrap();
        assert_eq!(
            frames.step(written + JUST_BEFORE_ANSWER, false),
            Ok(NodeStep::WaitUntil(written + ANSWER))
        );
        assert_eq!(
            frames.step(written + ANSWER, false),
            Ok(NodeStep::AnswerExpired)
        );
        assert_eq!(
            frames.step(written + ANSWER + secs(100), true),
            Ok(NodeStep::AnswerExpired)
        );
    }

    #[test]
    fn the_answer_time_counts_from_the_status_write_and_not_from_the_subscribe() {
        let start = Instant::now();
        let mut frames = NodeFrames::new(FrameLimits::protocol(), start);
        let status_at = start + secs(20);
        frames
            .send_status(SubscribeStatus::Accepted, status_at)
            .unwrap();
        assert_eq!(
            frames.step(start + ANSWER, false),
            Ok(NodeStep::WaitUntil(status_at + ANSWER))
        );
    }
}

/// The byte order is `NodeExchange`'s, tested in `pigeon-proto`; these two tests
/// only show that `NodeFrames` hands the refusals on and ends the stream.
mod order {
    use super::*;

    #[test]
    fn a_step_before_the_status_is_refused() {
        let start = Instant::now();
        let mut frames = NodeFrames::new(FrameLimits::protocol(), start);
        assert_eq!(
            frames.step(start + HEARTBEAT, true),
            Err(NotifyWireError::StatusOutOfOrder)
        );
    }

    #[test]
    fn a_byte_that_answers_no_frame_ends_the_stream() {
        let start = Instant::now();
        let mut frames = accepted(start);
        assert_eq!(
            frames.read_client_byte(0x00),
            Err(NotifyWireError::UnansweredClientByte)
        );
        assert_eq!(
            frames.step(start + HEARTBEAT, false),
            Err(NotifyWireError::Ended)
        );
    }
}
