// SPDX-License-Identifier: AGPL-3.0-only
//! Identifier of every argument of `pigeon-node`, shared by the definition of
//! the command line and the reader of its matches. An identifier is the name
//! of the field it fills.

pub(super) const LISTEN: &str = "listen";
pub(super) const PEERS: &str = "peers";
pub(super) const DATA_DIR: &str = "data_dir";
pub(super) const MAX_TOTAL_BYTES: &str = "max_total_bytes";
pub(super) const MAX_BLOBS_PER_MAILBOX: &str = "max_blobs_per_mailbox";
pub(super) const REDIAL_SECS: &str = "redial_secs";
pub(super) const REQUEST_TIMEOUT_SECS: &str = "request_timeout_secs";
pub(super) const IDLE_TIMEOUT_SECS: &str = "idle_timeout_secs";
pub(super) const CHALLENGE_TTL_SECS: &str = "challenge_ttl_secs";
pub(super) const MAX_CHALLENGES: &str = "max_challenges";
pub(super) const MAX_CHALLENGES_PER_PEER: &str = "max_challenges_per_peer";
pub(super) const MAX_INCOMING_CONNECTIONS: &str = "max_incoming_connections";
pub(super) const MAX_PENDING_INCOMING: &str = "max_pending_incoming";
pub(super) const MAX_CONNECTIONS_PER_PEER: &str = "max_connections_per_peer";
pub(super) const MAX_INCOMING_PER_PREFIX: &str = "max_incoming_per_prefix";
pub(super) const IPV4_PREFIX_BITS: &str = "ipv4_prefix_bits";
pub(super) const IPV6_PREFIX_BITS: &str = "ipv6_prefix_bits";
pub(super) const REQUESTS_PER_SECOND: &str = "requests_per_second";
pub(super) const REQUEST_BURST: &str = "request_burst";
pub(super) const ALLOW_NEW_MAILBOXES: &str = "allow_new_mailboxes";
pub(super) const MAX_MAILBOXES: &str = "max_mailboxes";
pub(super) const ALLOW_NEW_IDENTITIES: &str = "allow_new_identities";
pub(super) const MAX_IDENTITIES: &str = "max_identities";
pub(super) const SERVED_NETWORKS: &str = "served_networks";
pub(super) const PREKEY_REQUESTER_PER_HOUR: &str = "prekey_requester_per_hour";
pub(super) const PREKEY_REQUESTER_BURST: &str = "prekey_requester_burst";
pub(super) const PREKEY_TARGET_PER_HOUR: &str = "prekey_target_per_hour";
pub(super) const MAX_ONE_TIME_PREKEYS_PER_DEVICE: &str = "max_one_time_prekeys_per_device";
pub(super) const INTRO_BUDGET_BYTES: &str = "intro_budget_bytes";
pub(super) const INTRO_LINKING_RESERVE_BYTES: &str = "intro_linking_reserve_bytes";
pub(super) const INTRO_EXPIRY_DAYS: &str = "intro_expiry_days";
pub(super) const INTRO_EXPIRY_SWEEP_SECS: &str = "intro_expiry_sweep_secs";
pub(super) const INTRO_REQUESTER_PER_HOUR: &str = "intro_requester_per_hour";
pub(super) const INTRO_REQUESTER_BURST: &str = "intro_requester_burst";
pub(super) const INTRO_TARGET_PER_HOUR: &str = "intro_target_per_hour";
pub(super) const INTRO_PREFIX_PER_HOUR: &str = "intro_prefix_per_hour";
pub(super) const INTRO_PREFIX_BURST: &str = "intro_prefix_burst";
pub(super) const INTRO_PREFIX_QUEUE_DIVISOR: &str = "intro_prefix_queue_divisor";
pub(super) const LINKING_PUBLISH_PER_HOUR: &str = "linking_publish_per_hour";
pub(super) const LINKING_PUBLISH_BURST: &str = "linking_publish_burst";
pub(super) const PUT_REPLAY_WINDOW_SECS: &str = "put_replay_window_secs";
pub(super) const STATUS_INTERVAL_SECS: &str = "status_interval_secs";
pub(super) const STATUS_MAX_AGE_SECS: &str = "status_max_age_secs";
