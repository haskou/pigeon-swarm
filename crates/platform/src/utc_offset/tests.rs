// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of the local UTC offset: the bound, the fallback to UTC, the fixed
//! double and the real system reading under a controlled `TZ`.

use super::*;
use std::time::{Duration, UNIX_EPOCH};

const HOUR: i32 = 60 * 60;

fn instant() -> SystemTime {
    UNIX_EPOCH + Duration::from_hours(500_000)
}

#[test]
fn an_offset_at_the_bound_is_accepted_either_way() {
    assert_eq!(
        UtcOffset::from_seconds(18 * HOUR).map(UtcOffset::seconds),
        Ok(18 * HOUR)
    );
    assert_eq!(
        UtcOffset::from_seconds(-18 * HOUR).map(UtcOffset::seconds),
        Ok(-18 * HOUR)
    );
}

#[test]
fn an_offset_past_the_bound_is_refused_either_way() {
    assert_eq!(
        UtcOffset::from_seconds(18 * HOUR + 1),
        Err(UtcOffsetError::OutOfRange {
            seconds: 18 * HOUR + 1
        })
    );
    assert_eq!(
        UtcOffset::from_seconds(-18 * HOUR - 1),
        Err(UtcOffsetError::OutOfRange {
            seconds: -18 * HOUR - 1
        })
    );
    assert!(UtcOffset::from_seconds(i32::MIN).is_err());
    assert!(UtcOffset::from_seconds(i32::MAX).is_err());
}

#[test]
fn utc_is_zero_seconds() {
    assert_eq!(UtcOffset::UTC.seconds(), 0);
    assert_eq!(UtcOffset::default(), UtcOffset::UTC);
}

#[test]
fn a_missing_reading_falls_back_to_utc() {
    assert_eq!(offset_or_utc(None), UtcOffset::UTC);
}

#[test]
fn a_reading_beyond_the_bound_falls_back_to_utc() {
    assert_eq!(offset_or_utc(Some(18 * HOUR + 1)), UtcOffset::UTC);
    assert_eq!(offset_or_utc(Some(i32::MIN)), UtcOffset::UTC);
}

#[test]
fn a_reading_within_the_bound_is_kept() {
    assert_eq!(offset_or_utc(Some(19_800)).seconds(), 19_800);
    assert_eq!(offset_or_utc(Some(-3 * HOUR)).seconds(), -3 * HOUR);
}

#[test]
fn the_fixed_source_answers_its_offset_for_every_instant() {
    let source =
        FixedLocalOffset::new(UtcOffset::from_seconds(5 * HOUR + 1_800).expect("in range"));
    assert_eq!(source.offset_at(instant()).seconds(), 19_800);
    assert_eq!(source.offset_at(UNIX_EPOCH).seconds(), 19_800);
}

/// An instant that `SystemTime` holds but the zone reader cannot place (it is
/// beyond the range of the zone library) answers UTC, without a panic.
#[test]
fn an_instant_far_beyond_every_zone_rule_answers_without_panicking() {
    let far = UNIX_EPOCH + Duration::from_secs(1 << 62);
    assert_eq!(local_utc_offset(far), UtcOffset::UTC);
}

mod browser_conversions {
    use super::*;
    use crate::utc_offset::source::browser_date::{seconds_east, time_value};

    #[test]
    fn minutes_west_become_seconds_east() {
        assert_eq!(seconds_east(0.0), Some(0));
        assert_eq!(seconds_east(-330.0), Some(19_800));
        assert_eq!(seconds_east(300.0), Some(-5 * HOUR));
    }

    #[test]
    fn minutes_at_the_bound_are_accepted_and_one_more_is_refused() {
        assert_eq!(seconds_east(1_080.0), Some(-18 * HOUR));
        assert_eq!(seconds_east(-1_080.0), Some(18 * HOUR));
        assert_eq!(seconds_east(1_081.0), None);
        assert_eq!(seconds_east(-1_081.0), None);
    }

    #[test]
    fn an_answer_that_is_no_number_is_refused() {
        assert_eq!(seconds_east(f64::NAN), None);
        assert_eq!(seconds_east(f64::INFINITY), None);
        assert_eq!(seconds_east(f64::NEG_INFINITY), None);
    }

    #[test]
    fn an_instant_becomes_milliseconds_either_side_of_the_epoch() {
        let step = Duration::from_micros(2_500_250);
        for (instant, millis) in [
            (UNIX_EPOCH, 0.0),
            (UNIX_EPOCH + step, 2_500.25),
            (UNIX_EPOCH - step, -2_500.25),
        ] {
            assert!((time_value(instant) - millis).abs() < 1e-6, "{millis}");
        }
    }
}

#[cfg(unix)]
mod system_reading {
    use super::*;

    const CHILD_MARKER: &str = "PIGEON_UTC_OFFSET_CHILD";
    const CHILD_INSTANT: &str = "PIGEON_UTC_OFFSET_CHILD_UNIX_SECS";
    /// 2026-01-01T00:00:00Z and 2026-07-01T00:00:00Z.
    const JANUARY_UNIX_SECS: u64 = 1_767_225_600;
    const JULY_UNIX_SECS: u64 = 1_782_864_000;
    const CHILD_TEST: &str = "utc_offset::tests::system_reading::child_reports_the_real_offset";

    /// Runs only inside the child process started below; prints the offset that
    /// [`SystemLocalOffset`], the source the app uses, answers for the zone that
    /// the parent set.
    #[test]
    fn child_reports_the_real_offset() {
        if std::env::var_os(CHILD_MARKER).is_none() {
            return;
        }
        let asked = std::env::var(CHILD_INSTANT)
            .ok()
            .and_then(|text| text.parse::<u64>().ok())
            .map_or_else(instant, |secs| UNIX_EPOCH + Duration::from_secs(secs));
        let offset = SystemLocalOffset.offset_at(asked).seconds();
        println!("UTC-OFFSET={offset}");
    }

    /// Re-runs this test binary with `TZ` set, because setting a variable
    /// in-process needs `unsafe` and this crate forbids it.
    fn child_offset(zone: &str, unix_secs: Option<u64>) -> i32 {
        let mut command =
            pigeon_test_support::files::command(std::env::current_exe().expect("test binary path"));
        command
            .args(["--exact", CHILD_TEST, "--nocapture", "--test-threads=1"])
            .env(CHILD_MARKER, "1")
            .env("TZ", zone);
        if let Some(secs) = unix_secs {
            command.env(CHILD_INSTANT, secs.to_string());
        }
        let output = command.output().expect("run the child test");
        assert!(output.status.success(), "{output:?}");
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .find_map(|line| line.split_once("UTC-OFFSET=")?.1.trim().parse().ok())
            .unwrap_or_else(|| panic!("child printed no offset: {output:?}"))
    }

    #[test]
    fn the_system_reading_follows_the_time_zone_of_the_process() {
        // POSIX `TZ` strings: the sign is west-positive there.
        assert_eq!(child_offset("IST-5:30", None), 19_800);
        assert_eq!(child_offset("EST5", None), -5 * HOUR);
        assert_eq!(child_offset("UTC0", None), 0);
    }

    #[test]
    fn the_system_reading_applies_daylight_saving_for_the_instant_asked() {
        let zone = "EST5EDT,M3.2.0,M11.1.0";
        assert_eq!(child_offset(zone, Some(JANUARY_UNIX_SECS)), -5 * HOUR);
        assert_eq!(child_offset(zone, Some(JULY_UNIX_SECS)), -4 * HOUR);
    }

    #[test]
    fn a_time_zone_that_names_no_file_answers_utc_without_a_panic() {
        assert_eq!(child_offset("/nonexistent/zone", None), 0);
    }

    #[test]
    fn a_corrupt_zone_file_answers_utc_without_a_panic() {
        let dir = tempfile::tempdir().expect("temp dir");
        let junk = dir.path().join("junk-zone");
        pigeon_test_support::files::write(&junk, b"not a TZif file, only junk bytes")
            .expect("write the junk zone file");
        assert_eq!(child_offset(junk.to_str().expect("utf-8 path"), None), 0);
    }
}
