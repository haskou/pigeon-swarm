// SPDX-License-Identifier: AGPL-3.0-only
//! `ActivationError::profile_written` (ADR 0025 R19): a profile the activation wrote is told to be
//! opened again, never to revoke the device. The rule is one match over every variant, so a variant
//! added later breaks the build there; this table states the answer of each one.

use std::io;

use pigeon_crypto::error::RecordError;
use pigeon_platform::target_gate::TargetRefused;

use crate::error::{RecordCause, StoreCause};
use crate::{new_device_draft::ActivationError, profile::ProfileError};

fn failed_step() -> pigeon_store::error::StoreError {
    io::Error::other("a step failed").into()
}

#[test]
fn only_a_profile_that_is_written_is_reported_as_written() {
    let table = [
        (
            ActivationError::NotOpened(ProfileError::DeviceIdMismatch),
            true,
        ),
        (
            ActivationError::WrittenUnsynced(StoreCause(failed_step())),
            true,
        ),
        (ActivationError::Erased, false),
        (ActivationError::NotTheLinkedDraft, false),
        (ActivationError::NotListed, false),
        (ActivationError::SeedMismatch, false),
        (ActivationError::GrantNetworkNotListed, false),
        (
            ActivationError::OwnRecordsInvalid(RecordCause(RecordError::InvalidKey)),
            false,
        ),
        (ActivationError::AlreadyExists, false),
        (ActivationError::TargetRefused(TargetRefused), false),
        (ActivationError::Step(StoreCause(failed_step())), false),
        (ActivationError::Leftover(StoreCause(failed_step())), false),
        (
            ActivationError::KeyProtection(ProfileError::DeviceIdMismatch),
            false,
        ),
    ];
    for (error, written) in table {
        assert_eq!(error.profile_written(), written, "{error:?}");
    }
}
