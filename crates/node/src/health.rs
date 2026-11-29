// SPDX-License-Identifier: AGPL-3.0-only
//! `pigeon-node health`: is the node on this data directory alive, listening
//! and able to write to its store?
//!
//! The decision is a pure function over the published [`NodeStatus`]
//! ([`judge`]); [`check`] adds the file read. The command exits 0 only when
//! [`check`] returns `Ok`.
//!
//! Healthy means all of:
//! 1. a status file exists, is small, and parses;
//! 2. it was written at most `max_age` seconds ago (a hung or dead node stops
//!    refreshing it) and not in the future;
//! 3. at least one listen address is active;
//! 4. the node's last write probe against the store succeeded.

use std::{io, path::Path};

use crate::{
    status::{NodeStatus, StatusParseError},
    status_file::{StatusRead, read_status},
};

/// Why the node is not healthy. Messages carry no secret data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Unhealthy {
    /// No status file: the node is not running on this data directory, or has
    /// not finished starting.
    #[error("no status file: the node is not running or has not started yet")]
    StatusMissing,
    /// The status file exists but cannot be read.
    #[error("the status file cannot be read ({0})")]
    StatusUnreadable(io::ErrorKind),
    /// The file is larger than `MAX_STATUS_BYTES` or not UTF-8.
    #[error("the status file is oversized or not text")]
    StatusInvalid,
    /// The file is not a valid status.
    #[error("the status file is malformed")]
    StatusMalformed(#[source] StatusParseError),
    /// The node has not refreshed the status for too long.
    #[error("the status is {age_secs}s old (limit {max_age_secs}s): the node is stuck or gone")]
    Stale {
        /// Seconds since the status was written.
        age_secs: u64,
        /// The limit that was exceeded.
        max_age_secs: u64,
    },
    /// The status claims to be written after now.
    #[error("the status is dated in the future: the clock moved or the file is forged")]
    FromTheFuture,
    /// The swarm has no active listen address.
    #[error("the node is not listening on any address")]
    NotListening,
    /// The node's write probe against the store failed.
    #[error("the store is not writable")]
    StoreNotWritable,
}

/// Decides from a parsed status. `now_unix_secs` and `max_age_secs` are
/// parameters so the rules can be tested without a clock.
///
/// # Errors
/// The first failed condition, in the order of the module documentation.
pub fn judge(status: &NodeStatus, now_unix_secs: u64, max_age_secs: u64) -> Result<(), Unhealthy> {
    let Some(age_secs) = now_unix_secs.checked_sub(status.updated_unix_secs) else {
        return Err(Unhealthy::FromTheFuture);
    };
    if age_secs > max_age_secs {
        return Err(Unhealthy::Stale {
            age_secs,
            max_age_secs,
        });
    }
    if status.listen_addresses == 0 {
        return Err(Unhealthy::NotListening);
    }
    if !status.store_writable {
        return Err(Unhealthy::StoreNotWritable);
    }
    Ok(())
}

/// Reads the status in `data_dir` and judges it.
///
/// # Errors
/// [`Unhealthy`], with the reason, for any way the node can fail the check.
pub fn check(data_dir: &Path, now_unix_secs: u64, max_age_secs: u64) -> Result<(), Unhealthy> {
    check_report(data_dir, now_unix_secs, max_age_secs).map(|_| ())
}

/// Like [`check`], and hands back the healthy status so the caller can show
/// its admission and mailbox counts.
///
/// # Errors
/// [`Unhealthy`], with the reason, for any way the node can fail the check.
pub fn check_report(
    data_dir: &Path,
    now_unix_secs: u64,
    max_age_secs: u64,
) -> Result<NodeStatus, Unhealthy> {
    let text = match read_status(data_dir) {
        Ok(StatusRead::Text(text)) => text,
        Ok(StatusRead::Invalid) => return Err(Unhealthy::StatusInvalid),
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Err(Unhealthy::StatusMissing),
        Err(err) => return Err(Unhealthy::StatusUnreadable(err.kind())),
    };
    let status = NodeStatus::parse(&text).map_err(Unhealthy::StatusMalformed)?;
    judge(&status, now_unix_secs, max_age_secs)?;
    Ok(status)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::{
        status::{MAX_STATUS_BYTES, STATUS_FILE},
        status_file::write_status,
    };

    const NOW: u64 = 1_000_000;
    const MAX_AGE: u64 = 15;

    const HEALTHY: NodeStatus = NodeStatus {
        updated_unix_secs: NOW - 3,
        listen_addresses: 2,
        store_writable: true,
        admission_open: true,
        registered_mailboxes: 3,
        max_mailboxes: 250,
    };

    #[test]
    fn a_fresh_listening_node_with_a_writable_store_is_healthy() {
        assert_eq!(judge(&HEALTHY, NOW, MAX_AGE), Ok(()));
    }

    #[test]
    fn a_node_that_is_not_listening_is_unhealthy() {
        let status = NodeStatus {
            listen_addresses: 0,
            ..HEALTHY
        };
        assert_eq!(judge(&status, NOW, MAX_AGE), Err(Unhealthy::NotListening));
    }

    #[test]
    fn a_node_whose_store_is_not_writable_is_unhealthy() {
        let status = NodeStatus {
            store_writable: false,
            ..HEALTHY
        };
        assert_eq!(
            judge(&status, NOW, MAX_AGE),
            Err(Unhealthy::StoreNotWritable)
        );
    }

    #[test]
    fn a_status_exactly_at_the_age_limit_is_healthy_one_second_more_is_stale() {
        let at_limit = NodeStatus {
            updated_unix_secs: NOW - MAX_AGE,
            ..HEALTHY
        };
        assert_eq!(judge(&at_limit, NOW, MAX_AGE), Ok(()));
        let past_limit = NodeStatus {
            updated_unix_secs: NOW - MAX_AGE - 1,
            ..HEALTHY
        };
        assert_eq!(
            judge(&past_limit, NOW, MAX_AGE),
            Err(Unhealthy::Stale {
                age_secs: MAX_AGE + 1,
                max_age_secs: MAX_AGE
            })
        );
    }

    #[test]
    fn a_status_from_the_future_is_unhealthy() {
        let status = NodeStatus {
            updated_unix_secs: NOW + 1,
            ..HEALTHY
        };
        assert_eq!(judge(&status, NOW, MAX_AGE), Err(Unhealthy::FromTheFuture));
        // The clock reading 0 (before 1970) must not make anything healthy.
        assert_eq!(judge(&HEALTHY, 0, MAX_AGE), Err(Unhealthy::FromTheFuture));
    }

    #[test]
    fn a_stale_status_is_reported_before_the_other_faults() {
        let status = NodeStatus {
            updated_unix_secs: 0,
            listen_addresses: 0,
            store_writable: false,
            admission_open: false,
            registered_mailboxes: 0,
            max_mailboxes: 0,
        };
        assert!(matches!(
            judge(&status, NOW, MAX_AGE),
            Err(Unhealthy::Stale { .. })
        ));
    }

    fn data_dir_with(status: &NodeStatus) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        write_status(dir.path(), status).unwrap();
        dir
    }

    #[test]
    fn check_passes_for_a_published_healthy_status() {
        let dir = data_dir_with(&HEALTHY);
        assert_eq!(check(dir.path(), NOW, MAX_AGE), Ok(()));
    }

    #[test]
    fn check_report_hands_back_the_admission_and_counts() {
        let dir = data_dir_with(&HEALTHY);
        let status = check_report(dir.path(), NOW, MAX_AGE).unwrap();
        assert_eq!(status, HEALTHY);
        assert_eq!(status.admission_summary(), "admission=open mailboxes=3/250");
        assert_eq!(
            check_report(dir.path(), NOW + 100, MAX_AGE),
            Err(Unhealthy::Stale {
                age_secs: 103,
                max_age_secs: MAX_AGE
            })
        );
    }

    #[test]
    fn check_fails_for_each_fault_in_a_published_status() {
        let not_listening = data_dir_with(&NodeStatus {
            listen_addresses: 0,
            ..HEALTHY
        });
        assert_eq!(
            check(not_listening.path(), NOW, MAX_AGE),
            Err(Unhealthy::NotListening)
        );
        let read_only_store = data_dir_with(&NodeStatus {
            store_writable: false,
            ..HEALTHY
        });
        assert_eq!(
            check(read_only_store.path(), NOW, MAX_AGE),
            Err(Unhealthy::StoreNotWritable)
        );
        assert!(matches!(
            check(read_only_store.path(), NOW + 60, MAX_AGE),
            Err(Unhealthy::Stale { .. })
        ));
    }

    #[test]
    fn check_without_a_status_file_is_unhealthy() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            check(dir.path(), NOW, MAX_AGE),
            Err(Unhealthy::StatusMissing)
        );
        let absent = dir.path().join("no-such-directory");
        assert_eq!(check(&absent, NOW, MAX_AGE), Err(Unhealthy::StatusMissing));
    }

    #[test]
    fn check_with_garbage_or_an_oversized_file_is_unhealthy() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join(STATUS_FILE);
        fs::write(&file, "").unwrap();
        assert_eq!(
            check(dir.path(), NOW, MAX_AGE),
            Err(Unhealthy::StatusMalformed(StatusParseError::BadHeader))
        );
        fs::write(
            &file,
            vec![b'x'; usize::try_from(MAX_STATUS_BYTES).unwrap() + 1],
        )
        .unwrap();
        assert_eq!(
            check(dir.path(), NOW, MAX_AGE),
            Err(Unhealthy::StatusInvalid)
        );
    }

    #[test]
    fn a_malformed_status_names_itself_and_leaves_the_parse_error_to_the_source() {
        use std::error::Error as _;

        let error = Unhealthy::StatusMalformed(StatusParseError::BadHeader);
        assert_eq!(error.to_string(), "the status file is malformed");
        assert_eq!(
            error.source().map(ToString::to_string),
            Some(StatusParseError::BadHeader.to_string())
        );
    }

    #[test]
    fn a_directory_in_place_of_the_status_file_is_unreadable_not_healthy() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join(STATUS_FILE)).unwrap();
        assert!(matches!(
            check(dir.path(), NOW, MAX_AGE),
            Err(Unhealthy::StatusUnreadable(_))
        ));
    }
}
