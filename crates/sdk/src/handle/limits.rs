// SPDX-License-Identifier: AGPL-3.0-only
//! The validated limits of the owned handle (ADR 0028 section 2.9, "Values").

use std::time::Duration;

/// The command queue depth of a [`HandleLimits::default`]: 32 commands.
pub const DEFAULT_QUEUE_DEPTH: usize = 32;

/// The longest wait a call of [`Handle::receive`](super::Handle::receive) may ask for: 60 s. A
/// longer wait holds the one owner thread, and with it the write-key rotation and the close of the
/// profile (a bot that wants more calls `receive` again, or `poll` on its own timer).
pub const MAX_RECEIVE_WAIT: Duration = Duration::from_secs(60);

/// The smallest queue depth a [`HandleLimits`] accepts: `tokio`'s bounded channel panics at 0.
pub const MIN_QUEUE_DEPTH: usize = 1;

/// The largest queue depth a [`HandleLimits`] accepts: 256 commands of at most 258 032 bytes of
/// plaintext each hold about 66 MB.
pub const MAX_QUEUE_DEPTH: usize = 256;

/// Why a [`HandleLimits`] was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum HandleLimitsError {
    /// The queue depth is outside [`MIN_QUEUE_DEPTH`] to [`MAX_QUEUE_DEPTH`].
    #[error("the queue depth is outside 1 to 256")]
    QueueDepthOutOfRange,
}

/// The limits of one handle. Public data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandleLimits {
    queue_depth: usize,
}

impl HandleLimits {
    /// Limits with a command queue of `queue_depth`.
    ///
    /// # Errors
    /// [`HandleLimitsError::QueueDepthOutOfRange`] outside `1..=256`.
    pub const fn new(queue_depth: usize) -> Result<Self, HandleLimitsError> {
        if queue_depth < MIN_QUEUE_DEPTH || queue_depth > MAX_QUEUE_DEPTH {
            return Err(HandleLimitsError::QueueDepthOutOfRange);
        }
        Ok(Self { queue_depth })
    }

    /// How many commands may wait for the owner thread; a call that finds the queue full gets
    /// [`HandleError::Busy`](super::HandleError::Busy).
    #[must_use]
    pub const fn queue_depth(&self) -> usize {
        self.queue_depth
    }
}

impl Default for HandleLimits {
    fn default() -> Self {
        Self {
            queue_depth: DEFAULT_QUEUE_DEPTH,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_queue_depth_is_32() {
        assert_eq!(HandleLimits::default().queue_depth(), 32);
        assert_eq!(DEFAULT_QUEUE_DEPTH, 32);
    }

    #[test]
    fn the_receive_wait_is_capped_at_60_seconds() {
        assert_eq!(MAX_RECEIVE_WAIT, Duration::from_secs(60));
    }

    #[test]
    fn the_queue_of_the_largest_depth_holds_the_stated_amount_of_plaintext() {
        let largest_text = pigeon_core::padding::MAX_RATCHET_PAYLOAD_BYTES;
        assert_eq!(largest_text, 258_032);
        assert_eq!(MAX_QUEUE_DEPTH * largest_text, 66_056_192);
    }

    #[test]
    fn a_queue_depth_of_1_and_of_256_is_accepted() {
        assert_eq!(HandleLimits::new(1).unwrap().queue_depth(), 1);
        assert_eq!(HandleLimits::new(256).unwrap().queue_depth(), 256);
    }

    #[test]
    fn a_queue_depth_of_0_and_of_257_is_refused() {
        assert_eq!(
            HandleLimits::new(0),
            Err(HandleLimitsError::QueueDepthOutOfRange)
        );
        assert_eq!(
            HandleLimits::new(257),
            Err(HandleLimitsError::QueueDepthOutOfRange)
        );
    }
}
