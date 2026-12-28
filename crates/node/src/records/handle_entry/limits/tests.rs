// SPDX-License-Identifier: AGPL-3.0-only
//! The ranges of the handle configuration, at, one below and one above each
//! end, and the default list of reserved names.

use pigeon_crypto::handle::name::HandleName;
use pigeon_proto::directory::handle_limits::{
    DEFAULT_MAX_CLOCK_SKEW_SECONDS, DEFAULT_RESERVED_HANDLE_NAMES,
    MAX_ACCOUNTS_PER_FULL_HANDLE_KEY, MAX_ACCOUNTS_PER_NAME_KEY,
};

use super::*;
use crate::config::DEFAULT_MAX_TOTAL_BYTES;
use pigeon_crypto::handle::index_key::IndexKind;

fn config(
    skew: u32,
    full: u32,
    name: u32,
    per_account: u32,
) -> Result<HandleConfig, HandleConfigError> {
    HandleConfig::new(
        HandleSettings {
            max_clock_skew_secs: skew,
            full_handle_key_accounts: full,
            name_key_accounts: name,
            records_per_account: per_account,
            share_percent: DEFAULT_SHARE_PERCENT,
        },
        DEFAULT_MAX_TOTAL_BYTES,
        DEFAULT_RESERVED_HANDLE_NAMES,
    )
}

fn with_share(percent: u32, quota: u64) -> Result<HandleConfig, HandleConfigError> {
    HandleConfig::new(
        HandleSettings {
            max_clock_skew_secs: 300,
            full_handle_key_accounts: 8,
            name_key_accounts: 32,
            records_per_account: 192,
            share_percent: percent,
        },
        quota,
        DEFAULT_RESERVED_HANDLE_NAMES,
    )
}

fn default_config() -> HandleConfig {
    config(300, 8, 32, DEFAULT_RECORDS_PER_ACCOUNT).expect("defaults")
}

fn out_of_range(flag: &'static str, min: u32, max: u32) -> HandleConfigError {
    HandleConfigError::OutOfRange { flag, min, max }
}

#[test]
fn the_ranges_are_the_numbers_of_the_design() {
    assert_eq!(full_handle_key_range(), 2..=8);
    assert_eq!(name_key_range(), 2..=32);
    assert_eq!(
        usize::try_from(*full_handle_key_range().end()),
        Ok(MAX_ACCOUNTS_PER_FULL_HANDLE_KEY)
    );
    assert_eq!(
        usize::try_from(*name_key_range().end()),
        Ok(MAX_ACCOUNTS_PER_NAME_KEY)
    );
    assert!(RECORDS_PER_ACCOUNT_RANGE.contains(&DEFAULT_RECORDS_PER_ACCOUNT));
}

#[test]
fn the_defaults_make_a_valid_configuration_with_the_design_numbers() {
    let limits = *default_config().limits();
    assert_eq!(limits.accounts_per_key(IndexKind::FullHandle).get(), 8);
    assert_eq!(limits.accounts_per_key(IndexKind::Name).get(), 32);
    assert_eq!(limits.records_per_account().get(), 192);
    assert_eq!(
        default_config().max_clock_skew_seconds(),
        DEFAULT_MAX_CLOCK_SKEW_SECONDS
    );
}

#[test]
fn a_clock_skew_of_60_and_3600_is_accepted_and_59_and_3601_are_refused() {
    assert!(config(60, 8, 32, 192).is_ok());
    assert!(config(3_600, 8, 32, 192).is_ok());
    for refused in [59, 3_601, 0] {
        assert_eq!(
            config(refused, 8, 32, 192),
            Err(out_of_range(SKEW_FLAG, 60, 3_600)),
            "{refused}"
        );
    }
}

#[test]
fn a_per_account_bound_of_184_and_1024_is_accepted_and_183_and_1025_are_refused() {
    assert!(config(300, 8, 32, 184).is_ok());
    assert!(config(300, 8, 32, 1_024).is_ok());
    for refused in [183, 1_025, 0] {
        assert_eq!(
            config(300, 8, 32, refused),
            Err(out_of_range(PER_ACCOUNT_FLAG, 184, 1_024)),
            "{refused}"
        );
    }
}

#[test]
fn the_slots_of_a_key_are_at_least_two_and_at_most_the_design_maximum() {
    assert!(config(300, 2, 2, 192).is_ok());
    for refused in [0, 1, 9] {
        assert_eq!(
            config(300, refused, 32, 192),
            Err(out_of_range(FULL_HANDLE_FLAG, 2, 8)),
            "{refused}"
        );
    }
    for refused in [0, 1, 33] {
        assert_eq!(
            config(300, 8, refused, 192),
            Err(out_of_range(NAME_FLAG, 2, 32)),
            "{refused}"
        );
    }
}

#[test]
fn the_default_reserved_list_holds_the_seven_names_of_the_design() {
    assert_eq!(
        DEFAULT_RESERVED_HANDLE_NAMES,
        [
            "pigeon",
            "admin",
            "administrator",
            "support",
            "system",
            "security",
            "root"
        ]
    );
}

#[test]
fn the_default_configuration_refuses_each_reserved_name_at_step_four() {
    use pigeon_crypto::handle::index_key::{HandleIndexKey, HandleSuffix, IndexKind};
    use pigeon_crypto::identity_records::handle_entry::{
        HandleEntryContext, HandleEntryDraft, HandleEntryError, PendingHandleEntry,
    };
    use pigeon_crypto::mothers::Account;
    use pigeon_proto::handle_entry::HandleKind;
    use pigeon_proto::identity_records::NetworkId;

    let config = default_config();
    let account = Account::of(pigeon_crypto::mothers::provisioning_a());
    let network = NetworkId::new(vec![1]).expect("network");
    for text in DEFAULT_RESERVED_HANDLE_NAMES {
        let name = HandleName::from_canonical(text.as_bytes()).expect("canonical");
        let bytes = account
            .signer()
            .handle_entry(&HandleEntryDraft {
                kind: HandleKind::Entry,
                index: IndexKind::FullHandle,
                name: &name,
                network_id: &network,
                version: 1,
                clock_now: 1_800_000_000,
                supersedes: None,
            })
            .expect("signed");
        let key =
            HandleIndexKey::full_handle(&name, &HandleSuffix::of(account.keys().account_id()));
        let context = HandleEntryContext {
            network_id: &network,
            received_under: &key,
            now: 1_800_000_000,
        };
        let refused =
            PendingHandleEntry::check(&bytes, config.rules(), &context).expect_err("reserved");
        assert!(
            matches!(refused, HandleEntryError::Name(_)),
            "{text}: {refused:?}"
        );
    }
}

#[test]
fn a_reserved_list_with_a_name_that_is_not_canonical_or_listed_twice_is_refused() {
    for list in [vec!["Admin"], vec!["root", "root"]] {
        assert!(matches!(
            HandleConfig::new(
                HandleSettings {
                    max_clock_skew_secs: 300,
                    full_handle_key_accounts: 8,
                    name_key_accounts: 32,
                    records_per_account: 192,
                    share_percent: DEFAULT_SHARE_PERCENT,
                },
                DEFAULT_MAX_TOTAL_BYTES,
                list
            ),
            Err(HandleConfigError::ReservedNames(_))
        ));
    }
}

#[test]
fn a_share_of_1_and_50_percent_is_accepted_and_0_and_51_are_refused() {
    for accepted in [1, 50] {
        assert!(with_share(accepted, DEFAULT_MAX_TOTAL_BYTES).is_ok());
    }
    for refused in [0, 51] {
        assert_eq!(
            with_share(refused, DEFAULT_MAX_TOTAL_BYTES),
            Err(out_of_range(SHARE_FLAG, 1, 50)),
            "{refused}"
        );
    }
}

#[test]
fn the_share_is_a_percent_of_the_quota_and_the_default_is_25() {
    assert_eq!(DEFAULT_SHARE_PERCENT, 25);
    let limits = *with_share(25, 1_000_000_000).expect("valid").limits();
    assert_eq!(limits.share_bytes(), 250_000_000);
    assert_eq!(
        default_config().limits().share_bytes(),
        DEFAULT_MAX_TOTAL_BYTES / 4
    );
}

#[test]
fn a_share_below_the_room_of_one_account_is_refused_and_one_at_it_is_accepted() {
    // 192 records of 7 646 bytes.
    let floor = 192 * 7_646;
    assert!(with_share(1, floor * 100).is_ok());
    assert_eq!(
        with_share(1, floor * 100 - 100),
        Err(HandleConfigError::ShareBelowAccountFloor)
    );
}
