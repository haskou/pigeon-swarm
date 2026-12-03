// SPDX-License-Identifier: AGPL-3.0-only
//! The store error an activation reports for a baseline it could not write.

use pigeon_store::error::{MailboxError, OwnDeviceError, StoreError};

use super::baseline_failure;
use crate::error::{SdkError, StoreCause};

#[test]
fn a_store_failure_keeps_its_cause_and_any_other_failure_is_a_malformed_set() {
    let store = StoreError::Mailbox(MailboxError::OwnMailboxMalformed);
    assert_eq!(baseline_failure(&SdkError::Store(StoreCause(store))), store);
    assert_eq!(
        baseline_failure(&SdkError::OwnKeyStandby),
        StoreError::OwnDevice(OwnDeviceError::ObservedSetMalformed)
    );
}
