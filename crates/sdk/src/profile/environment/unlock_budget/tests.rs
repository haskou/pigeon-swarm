// SPDX-License-Identifier: AGPL-3.0-only
//! The unlock budget is the lower budget: a lower value round-trips and a
//! refused duration stays refused with the cause of the lower error. The range
//! rule itself is tested in `pigeon-crypto`.

use super::*;
use crate::error::KdfCause;

#[test]
fn a_budget_of_the_lower_crate_comes_back_unchanged() {
    for millis in [250, 1000, 3000] {
        let lower = CryptoUnlockBudget::new(Duration::from_millis(millis)).unwrap();
        let budget = UnlockBudget::from_crypto(lower);
        assert_eq!(budget.to_crypto(), lower);
        assert_eq!(budget.get(), Duration::from_millis(millis));
        assert_eq!(
            UnlockBudget::new(Duration::from_millis(millis)).unwrap(),
            budget
        );
    }
}

#[test]
fn a_duration_the_lower_crate_refuses_is_refused_with_the_same_cause() {
    for millis in [0, 249, 3001] {
        let duration = Duration::from_millis(millis);
        assert_eq!(
            UnlockBudget::new(duration).unwrap_err(),
            KdfCause(CryptoUnlockBudget::new(duration).unwrap_err())
        );
    }
}

#[test]
fn the_bounds_and_the_default_are_the_lower_ones() {
    assert_eq!(UnlockBudget::MIN, CryptoUnlockBudget::MIN);
    assert_eq!(UnlockBudget::MAX, CryptoUnlockBudget::MAX);
    assert_eq!(
        UnlockBudget::DEFAULT.to_crypto(),
        CryptoUnlockBudget::DEFAULT
    );
    assert_eq!(UnlockBudget::default(), UnlockBudget::DEFAULT);
    assert_eq!(
        format!("{:?}", UnlockBudget::DEFAULT),
        format!("{:?}", CryptoUnlockBudget::DEFAULT)
    );
}
