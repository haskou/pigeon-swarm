// SPDX-License-Identifier: AGPL-3.0-only
//! The validated limits of the owned handle (ADR 0028 section 2.9, "Values").

use std::time::Duration;

use super::HandleError;
use crate::profile::username::UsernameConfig;

/// The command queue depth of a [`HandleLimits::default`]: 32 commands.
pub const DEFAULT_QUEUE_DEPTH: usize = 32;

/// The longest wait a call of [`Handle::receive`](super::Handle::receive) may ask for: 60 s. A
/// longer wait holds up the commands behind it, and with them the write-key rotation (a bot that
/// wants more calls `receive` again, or `poll` on its own timer).
pub const MAX_RECEIVE_WAIT: Duration = Duration::from_secs(60);

/// The smallest queue depth a [`HandleLimits`] accepts: `tokio`'s bounded channel panics at 0.
pub const MIN_QUEUE_DEPTH: usize = 1;

/// The largest queue depth a [`HandleLimits`] accepts: 256 commands of at most 60 000 bytes of
/// plaintext each hold about 15 MB.
pub const MAX_QUEUE_DEPTH: usize = 256;

/// The page size of a [`HistoryPageSize::default`]: 50 messages (ADR 0028 section 2.9, "Values").
pub const DEFAULT_HISTORY_PAGE_SIZE: usize = 50;

/// The smallest page size a [`HistoryPageSize`] accepts: one message.
pub const MIN_HISTORY_PAGE_SIZE: usize = 1;

/// The largest page size a [`HistoryPageSize`] accepts: the page maximum of the store, 100
/// messages, which is also the width of one delete chunk. A page then holds at most 100 times the
/// largest text, about 6 MB.
pub const MAX_HISTORY_PAGE_SIZE: usize = pigeon_store::history::MAX_PAGE_ROWS;

/// The page size of a [`ContactListPageSize::default`]: 50 contacts (ADR 0028 section 2.9,
/// "Values").
pub const DEFAULT_CONTACT_LIST_PAGE_SIZE: usize = 50;

/// The smallest page size a [`ContactListPageSize`] accepts: one contact.
pub const MIN_CONTACT_LIST_PAGE_SIZE: usize = 1;

/// The largest page size a [`ContactListPageSize`] accepts: 100 contacts, the range of a history
/// page, so a front end pages both lists the same way. A row holds an account id and a name of at
/// most 128 bytes (`MAX_DISPLAY_NAME_BYTES` of `pigeon_proto`), so the names of the largest page
/// are at most 12.8 kB.
pub const MAX_CONTACT_LIST_PAGE_SIZE: usize = 100;

/// The page size of a [`ConversationListPageSize::default`]: 16 conversations, the largest page
/// (ADR 0028 section 2.9, "Values"; section 2.10, "Cost of the conversation list").
pub const DEFAULT_CONVERSATION_LIST_PAGE_SIZE: usize = 16;

/// The smallest page size a [`ConversationListPageSize`] accepts: one conversation.
pub const MIN_CONVERSATION_LIST_PAGE_SIZE: usize = 1;

/// The largest page size a [`ConversationListPageSize`] accepts: 16 conversations. The page reads
/// the contact, the newest message and the delivery of each one, at most 16 times the largest
/// text (about 1 MB, held only while the previews are cut). It is the size that was measured: its
/// read, added to the open of a full profile and to the larger send, stays under 1 000 ms for
/// contacts with the usual key list; a contact with a long key list costs more and is outside that
/// figure (ADR 0028 section 2.10, "Cost of the conversation list").
pub const MAX_CONVERSATION_LIST_PAGE_SIZE: usize = pigeon_store::history::CONVERSATION_PAGE_ROWS;

/// The preview length of a [`PreviewLength::default`]: 256 bytes (ADR 0028 section 2.9, "Values").
pub const DEFAULT_PREVIEW_LENGTH: usize = 256;

/// The shortest preview a [`PreviewLength`] accepts: 16 bytes, so one character of four bytes
/// and a few more always fit.
pub const MIN_PREVIEW_LENGTH: usize = 16;

/// The longest preview a [`PreviewLength`] accepts: 1 024 bytes, so the previews of the largest
/// page are at most 16 KiB.
pub const MAX_PREVIEW_LENGTH: usize = 1024;

/// The smallest page size a [`MessageRequestPageSize`] accepts: one request.
pub const MIN_MESSAGE_REQUEST_PAGE_SIZE: usize = 1;

/// The largest page size a [`MessageRequestPageSize`] accepts: 16 requests, a quarter of what a
/// profile holds at most (`pigeon_core::message_requests::REQUEST_CAP`), so that the largest page fits the
/// time of the unlock (ADR 0028 section 2.10, "Cost of the request list"). A row holds an account
/// id, a time and a name of at most 128 bytes.
pub const MAX_MESSAGE_REQUEST_PAGE_SIZE: usize = pigeon_store::message_requests::REQUEST_PAGE_ROWS;

/// Why a [`HandleLimits`] was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum HandleLimitsError {
    /// The queue depth is outside [`MIN_QUEUE_DEPTH`] to [`MAX_QUEUE_DEPTH`].
    #[error("the queue depth is outside 1 to 256")]
    QueueDepthOutOfRange,
}

/// The limits and settings of one handle, validated when they are made or, for the username
/// configuration, once at spawn. Public data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandleLimits {
    queue_depth: usize,
    /// `None` is [`UsernameConfig::standard`], resolved once at spawn.
    usernames: Option<UsernameConfig>,
}

impl HandleLimits {
    /// Limits with a command queue of `queue_depth`, and a queue of the reads as deep.
    ///
    /// # Errors
    /// [`HandleLimitsError::QueueDepthOutOfRange`] outside `1..=256`.
    pub const fn new(queue_depth: usize) -> Result<Self, HandleLimitsError> {
        if queue_depth < MIN_QUEUE_DEPTH || queue_depth > MAX_QUEUE_DEPTH {
            return Err(HandleLimitsError::QueueDepthOutOfRange);
        }
        Ok(Self {
            queue_depth,
            usernames: None,
        })
    }

    /// These limits with `usernames` as the username configuration of every username command of
    /// the handle: the reserved names, the clock skew and the renewal age (spec 3.6.3 to 3.6.5);
    /// without it the standard configuration of
    /// the protocol applies.
    #[must_use]
    pub fn with_usernames(mut self, usernames: UsernameConfig) -> Self {
        self.usernames = Some(usernames);
        self
    }

    /// The username configuration the handle runs with: the one given to
    /// [`HandleLimits::with_usernames`], or [`UsernameConfig::standard`]. Built once, at spawn.
    ///
    /// # Errors
    /// [`HandleError::UsernameConfig`] only if the built-in standard configuration were
    /// invalid. A configuration given to [`HandleLimits::with_usernames`] was validated when it
    /// was made, and the built-in list is a protocol constant that a test builds, so no input
    /// reaches this error.
    pub(super) fn resolve_usernames(&self) -> Result<UsernameConfig, HandleError> {
        match &self.usernames {
            Some(usernames) => Ok(usernames.clone()),
            None => UsernameConfig::standard().map_err(HandleError::UsernameConfig),
        }
    }

    /// How many commands may wait for the owner thread, and how many reads of the profile beside
    /// them; a call that finds its queue full gets [`HandleError::Busy`](super::HandleError::Busy).
    #[must_use]
    pub const fn queue_depth(&self) -> usize {
        self.queue_depth
    }
}

/// Why a [`HistoryPageSize`] was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum HistoryPageSizeError {
    /// The page size is outside [`MIN_HISTORY_PAGE_SIZE`] to [`MAX_HISTORY_PAGE_SIZE`].
    #[error("the history page size is outside 1 to 100")]
    OutOfRange,
}

/// How many messages one page of a conversation holds, checked when it is made, so a call of
/// [`Handle::history_page`](super::Handle::history_page) can never carry a size the store
/// refuses. Public data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistoryPageSize(usize);

impl HistoryPageSize {
    /// A page of `rows` messages.
    ///
    /// # Errors
    /// [`HistoryPageSizeError::OutOfRange`] outside `1..=100`.
    pub const fn new(rows: usize) -> Result<Self, HistoryPageSizeError> {
        if rows < MIN_HISTORY_PAGE_SIZE || rows > MAX_HISTORY_PAGE_SIZE {
            return Err(HistoryPageSizeError::OutOfRange);
        }
        Ok(Self(rows))
    }

    /// The number of messages of a page, at most.
    #[must_use]
    pub const fn rows(self) -> usize {
        self.0
    }
}

impl Default for HistoryPageSize {
    fn default() -> Self {
        Self(DEFAULT_HISTORY_PAGE_SIZE)
    }
}

/// Why a [`ContactListPageSize`] was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ContactListPageSizeError {
    /// The page size is outside [`MIN_CONTACT_LIST_PAGE_SIZE`] to [`MAX_CONTACT_LIST_PAGE_SIZE`].
    #[error("the contact list page size is outside 1 to 100")]
    OutOfRange,
}

/// How many contacts one page of the contact list holds, checked when it is made, so a call of
/// [`Handle::contact_list`](super::Handle::contact_list) can never ask for an answer larger
/// than the bound. Public data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContactListPageSize(usize);

impl ContactListPageSize {
    /// A page of `rows` contacts.
    ///
    /// # Errors
    /// [`ContactListPageSizeError::OutOfRange`] outside `1..=100`.
    pub const fn new(rows: usize) -> Result<Self, ContactListPageSizeError> {
        if rows < MIN_CONTACT_LIST_PAGE_SIZE || rows > MAX_CONTACT_LIST_PAGE_SIZE {
            return Err(ContactListPageSizeError::OutOfRange);
        }
        Ok(Self(rows))
    }

    /// The number of contacts of a page, at most.
    #[must_use]
    pub const fn rows(self) -> usize {
        self.0
    }
}

/// Why a [`ConversationListPageSize`] was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ConversationListPageSizeError {
    /// The page size is outside [`MIN_CONVERSATION_LIST_PAGE_SIZE`] to
    /// [`MAX_CONVERSATION_LIST_PAGE_SIZE`].
    #[error("the conversation list page size is outside 1 to 16")]
    OutOfRange,
}

/// How many conversations one page of the conversation list holds, checked when it is made, so a
/// call of [`Handle::conversations`](super::Handle::conversations) can never carry a size the
/// store refuses. Public data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConversationListPageSize(usize);

impl ConversationListPageSize {
    /// A page of `rows` conversations.
    ///
    /// # Errors
    /// [`ConversationListPageSizeError::OutOfRange`] outside `1..=16`.
    pub const fn new(rows: usize) -> Result<Self, ConversationListPageSizeError> {
        if rows < MIN_CONVERSATION_LIST_PAGE_SIZE || rows > MAX_CONVERSATION_LIST_PAGE_SIZE {
            return Err(ConversationListPageSizeError::OutOfRange);
        }
        Ok(Self(rows))
    }

    /// The number of conversations of a page, at most.
    #[must_use]
    pub const fn rows(self) -> usize {
        self.0
    }
}

impl Default for ConversationListPageSize {
    fn default() -> Self {
        Self(DEFAULT_CONVERSATION_LIST_PAGE_SIZE)
    }
}

/// Why a [`PreviewLength`] was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PreviewLengthError {
    /// The length is outside [`MIN_PREVIEW_LENGTH`] to [`MAX_PREVIEW_LENGTH`].
    #[error("the preview length is outside 16 to 1024 bytes")]
    OutOfRange,
}

/// The most bytes of a message that the preview of a conversation keeps, checked when it is made,
/// so a call of [`Handle::conversations`](super::Handle::conversations) can never carry a length
/// outside the range. Public data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreviewLength(usize);

impl PreviewLength {
    /// A preview of at most `bytes` bytes.
    ///
    /// # Errors
    /// [`PreviewLengthError::OutOfRange`] outside `16..=1024`.
    pub const fn new(bytes: usize) -> Result<Self, PreviewLengthError> {
        if bytes < MIN_PREVIEW_LENGTH || bytes > MAX_PREVIEW_LENGTH {
            return Err(PreviewLengthError::OutOfRange);
        }
        Ok(Self(bytes))
    }

    /// The most bytes of a preview.
    #[must_use]
    pub const fn bytes(self) -> usize {
        self.0
    }
}

impl Default for PreviewLength {
    fn default() -> Self {
        Self(DEFAULT_PREVIEW_LENGTH)
    }
}

/// Why a [`MessageRequestPageSize`] was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum MessageRequestPageSizeError {
    /// The page size is outside [`MIN_MESSAGE_REQUEST_PAGE_SIZE`] to
    /// [`MAX_MESSAGE_REQUEST_PAGE_SIZE`].
    #[error("the message request page size is outside 1 to 16")]
    OutOfRange,
}

/// How many requests one page of the list of message requests holds, checked when it is made, so
/// a call of [`Handle::message_requests`](super::Handle::message_requests) can never ask for an
/// answer larger than the bound. Public data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MessageRequestPageSize(usize);

impl MessageRequestPageSize {
    /// A page of `rows` requests.
    ///
    /// # Errors
    /// [`MessageRequestPageSizeError::OutOfRange`] outside `1..=16`.
    pub const fn new(rows: usize) -> Result<Self, MessageRequestPageSizeError> {
        if rows < MIN_MESSAGE_REQUEST_PAGE_SIZE || rows > MAX_MESSAGE_REQUEST_PAGE_SIZE {
            return Err(MessageRequestPageSizeError::OutOfRange);
        }
        Ok(Self(rows))
    }

    /// The number of requests of a page, at most.
    #[must_use]
    pub const fn rows(self) -> usize {
        self.0
    }
}

impl Default for ContactListPageSize {
    fn default() -> Self {
        Self(DEFAULT_CONTACT_LIST_PAGE_SIZE)
    }
}

impl Default for HandleLimits {
    fn default() -> Self {
        Self {
            queue_depth: DEFAULT_QUEUE_DEPTH,
            usernames: None,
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
        let largest_text = pigeon_proto::payload_envelope::MAX_TEXT_BYTES;
        assert_eq!(MAX_QUEUE_DEPTH * largest_text, 15_360_000);
    }

    #[test]
    fn the_default_history_page_is_50_messages_and_the_largest_is_the_store_maximum() {
        assert_eq!(HistoryPageSize::default().rows(), 50);
        assert_eq!(DEFAULT_HISTORY_PAGE_SIZE, 50);
        assert_eq!(MAX_HISTORY_PAGE_SIZE, 100);
        assert_eq!(MIN_HISTORY_PAGE_SIZE, 1);
    }

    #[test]
    fn a_history_page_size_of_1_and_of_100_is_accepted() {
        assert_eq!(HistoryPageSize::new(1).unwrap().rows(), 1);
        assert_eq!(HistoryPageSize::new(100).unwrap().rows(), 100);
        assert_eq!(HistoryPageSize::new(50), Ok(HistoryPageSize::default()));
    }

    #[test]
    fn a_history_page_size_of_0_and_of_101_is_refused_and_its_text_names_the_range() {
        let refused = Err(HistoryPageSizeError::OutOfRange);
        assert_eq!(HistoryPageSize::new(0), refused);
        assert_eq!(HistoryPageSize::new(101), refused);
        assert_eq!(HistoryPageSize::new(usize::MAX), refused);
        let text = HistoryPageSizeError::OutOfRange.to_string();
        assert!(text.contains(&format!(
            "{MIN_HISTORY_PAGE_SIZE} to {MAX_HISTORY_PAGE_SIZE}"
        )));
    }

    #[test]
    fn the_default_contact_list_page_is_50_contacts_and_the_largest_is_100() {
        assert_eq!(ContactListPageSize::default().rows(), 50);
        assert_eq!(DEFAULT_CONTACT_LIST_PAGE_SIZE, 50);
        assert_eq!(MAX_CONTACT_LIST_PAGE_SIZE, 100);
        assert_eq!(MIN_CONTACT_LIST_PAGE_SIZE, 1);
    }

    #[test]
    fn the_names_of_the_largest_contact_list_page_hold_the_stated_number_of_bytes() {
        let largest_name = pigeon_proto::identity_records::MAX_DISPLAY_NAME_BYTES;
        assert_eq!(largest_name, 128);
        assert_eq!(MAX_CONTACT_LIST_PAGE_SIZE * largest_name, 12_800);
    }

    #[test]
    fn a_contact_list_page_size_of_1_and_of_100_is_accepted() {
        assert_eq!(ContactListPageSize::new(1).unwrap().rows(), 1);
        assert_eq!(ContactListPageSize::new(100).unwrap().rows(), 100);
        assert_eq!(
            ContactListPageSize::new(50),
            Ok(ContactListPageSize::default())
        );
    }

    #[test]
    fn a_contact_list_page_size_of_0_and_of_101_is_refused_and_its_text_names_the_range() {
        let refused = Err(ContactListPageSizeError::OutOfRange);
        assert_eq!(ContactListPageSize::new(0), refused);
        assert_eq!(ContactListPageSize::new(101), refused);
        assert_eq!(ContactListPageSize::new(usize::MAX), refused);
        let text = ContactListPageSizeError::OutOfRange.to_string();
        assert!(text.contains(&format!(
            "{MIN_CONTACT_LIST_PAGE_SIZE} to {MAX_CONTACT_LIST_PAGE_SIZE}"
        )));
    }

    #[test]
    fn the_default_conversation_list_page_is_the_largest_and_is_16() {
        assert_eq!(ConversationListPageSize::default().rows(), 16);
        assert_eq!(DEFAULT_CONVERSATION_LIST_PAGE_SIZE, 16);
        assert_eq!(MAX_CONVERSATION_LIST_PAGE_SIZE, 16);
        assert_eq!(MIN_CONVERSATION_LIST_PAGE_SIZE, 1);
    }

    #[test]
    fn a_conversation_list_page_size_of_1_and_of_16_is_accepted() {
        assert_eq!(ConversationListPageSize::new(1).unwrap().rows(), 1);
        assert_eq!(ConversationListPageSize::new(16).unwrap().rows(), 16);
        assert_eq!(
            ConversationListPageSize::new(16),
            Ok(ConversationListPageSize::default())
        );
    }

    #[test]
    fn a_conversation_list_page_size_of_0_and_of_17_is_refused_and_its_text_names_the_range() {
        let refused = Err(ConversationListPageSizeError::OutOfRange);
        assert_eq!(ConversationListPageSize::new(0), refused);
        assert_eq!(ConversationListPageSize::new(17), refused);
        assert_eq!(ConversationListPageSize::new(usize::MAX), refused);
        let text = ConversationListPageSizeError::OutOfRange.to_string();
        assert!(text.contains(&format!(
            "{MIN_CONVERSATION_LIST_PAGE_SIZE} to {MAX_CONVERSATION_LIST_PAGE_SIZE}"
        )));
    }

    #[test]
    fn the_default_preview_is_256_bytes_within_16_to_1024() {
        assert_eq!(PreviewLength::default().bytes(), 256);
        assert_eq!(DEFAULT_PREVIEW_LENGTH, 256);
        assert_eq!(MIN_PREVIEW_LENGTH, 16);
        assert_eq!(MAX_PREVIEW_LENGTH, 1024);
    }

    #[test]
    fn a_preview_length_of_16_and_of_1024_is_accepted() {
        assert_eq!(PreviewLength::new(16).unwrap().bytes(), 16);
        assert_eq!(PreviewLength::new(1024).unwrap().bytes(), 1024);
        assert_eq!(PreviewLength::new(256), Ok(PreviewLength::default()));
    }

    #[test]
    fn a_preview_length_of_15_and_of_1025_is_refused_and_its_text_names_the_range() {
        let refused = Err(PreviewLengthError::OutOfRange);
        assert_eq!(PreviewLength::new(0), refused);
        assert_eq!(PreviewLength::new(15), refused);
        assert_eq!(PreviewLength::new(1025), refused);
        assert_eq!(PreviewLength::new(usize::MAX), refused);
        let text = PreviewLengthError::OutOfRange.to_string();
        assert!(text.contains(&format!("{MIN_PREVIEW_LENGTH} to {MAX_PREVIEW_LENGTH}")));
    }

    #[test]
    fn the_usernames_are_the_standard_ones_unless_the_limits_carry_others() {
        let standard = UsernameConfig::standard().unwrap();
        let custom = UsernameConfig::new(["bobby"], 600).unwrap();

        assert_eq!(
            HandleLimits::default().resolve_usernames().unwrap(),
            standard
        );
        assert_eq!(
            HandleLimits::default()
                .with_usernames(custom.clone())
                .resolve_usernames()
                .unwrap(),
            custom
        );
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
