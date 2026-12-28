// SPDX-License-Identifier: AGPL-3.0-only
//! The values of a download at each end of their ranges (ADR 0009 section 2.9).

use std::time::Duration;

use super::{
    super::{AnswerTimeouts, DownloadLimits, DownloadLimitsError, DownloadSettings},
    MILLISECOND, just_before,
};

const fn seconds(count: u64) -> Duration {
    Duration::from_secs(count)
}

fn check(
    change: impl FnOnce(&mut DownloadSettings),
) -> Result<DownloadSettings, DownloadLimitsError> {
    let mut settings = DownloadSettings::default();
    change(&mut settings);
    let limits = DownloadLimits::new(settings)?;
    assert_eq!(
        *limits.settings(),
        settings,
        "other values than the given ones"
    );
    Ok(settings)
}

fn answer_in(block: Duration) -> AnswerTimeouts {
    AnswerTimeouts::new(seconds(10), block).expect("timeouts in their ranges")
}

#[test]
fn every_limit_is_refused_beyond_each_end_of_its_range() {
    use DownloadLimitsError as Refused;

    for (count, refused) in [(0, true), (1, false), (64, false), (65, true)] {
        let expected = |error| if refused { Some(error) } else { None };
        let blocks = check(|settings| settings.range_blocks = count).err();
        assert_eq!(blocks, expected(Refused::RangeBlocks), "{count} blocks");
        let streams = check(|settings| settings.streams_in_all = count.into()).err();
        assert_eq!(streams, expected(Refused::StreamsInAll), "{count} streams");
    }
    for (count, error) in [
        (0, Some(Refused::ConnectionsPerReplica)),
        (1, None),
        (2, None),
        (3, Some(Refused::ConnectionsPerReplica)),
    ] {
        let checked = check(|settings| settings.connections_per_replica = count);
        assert_eq!(checked.err(), error, "{count} connections");
    }
    for (count, error) in [
        (0, Some(Refused::RetryLimit)),
        (1, None),
        (10, None),
        (11, Some(Refused::RetryLimit)),
    ] {
        let checked = check(|settings| settings.retry_limit = count);
        assert_eq!(checked.err(), error, "{count} tries");
    }
    for (time, error) in [
        (just_before(seconds(1)), Some(Refused::RetryPause)),
        (seconds(1), None),
        (seconds(60), None),
        (seconds(60) + MILLISECOND, Some(Refused::RetryPause)),
    ] {
        let checked = check(|settings| settings.retry_pause = time);
        assert_eq!(checked.err(), error, "a pause of {time:?}");
    }
    for (time, error) in [
        (just_before(seconds(100)), Some(Refused::GiveUpAfter)),
        (seconds(100), None),
        (seconds(600), None),
        (seconds(600) + MILLISECOND, Some(Refused::GiveUpAfter)),
    ] {
        let checked = check(|settings| settings.give_up_after = time);
        assert_eq!(checked.err(), error, "giving up after {time:?}");
    }
    // The wait for a block stays below the time to give up.
    for (block, give_up, error) in [
        (seconds(100), seconds(100), Some(Refused::BlockTimeout)),
        (seconds(120), seconds(110), Some(Refused::BlockTimeout)),
        (seconds(120), seconds(120), Some(Refused::BlockTimeout)),
        (seconds(120), seconds(120) + MILLISECOND, None),
        (just_before(seconds(100)), seconds(100), None),
    ] {
        let checked = check(|settings| {
            settings.timeouts = answer_in(block);
            settings.give_up_after = give_up;
        });
        assert_eq!(
            checked.err(),
            error,
            "{block:?} for a block, {give_up:?} in all"
        );
    }

    let default = DownloadSettings {
        range_blocks: 16,
        connections_per_replica: 1,
        streams_in_all: 12,
        retry_limit: 3,
        retry_pause: seconds(10),
        give_up_after: seconds(120),
        timeouts: answer_in(seconds(30)),
    };
    assert_eq!(*DownloadLimits::default().settings(), default);
    assert_eq!(check(|_| {}), Ok(default));
}

#[test]
fn a_refused_limit_is_named_with_its_range() {
    use DownloadLimitsError as Refused;

    for (error, range) in [
        (Refused::RangeBlocks, "not 1 to 64"),
        (Refused::ConnectionsPerReplica, "not 1 or 2"),
        (Refused::StreamsInAll, "not 1 to 64"),
        (Refused::RetryLimit, "not 1 to 10"),
        (Refused::RetryPause, "not 1 to 60 seconds"),
        (Refused::GiveUpAfter, "not 100 to 600 seconds"),
        (Refused::BlockTimeout, "not below the time to give up"),
    ] {
        assert!(error.to_string().contains(range), "{error}");
    }
}
