// SPDX-License-Identifier: AGPL-3.0-only
//! The hand-off from the answer `not-mine` of `answer-change` to
//! `revoke-device` (holder SL-HOLD-1266 3C): for each notice of the answered
//! change that names a key, the line that says what can be done about that
//! key. The answer itself stays local and never revokes. A key is found among
//! the rows of the SDK by key equality, never by the id text; the command line
//! is printed only while the key itself holds the id, and its fingerprint lets
//! the user match it on the question of `revoke-device`.
#![deny(clippy::wildcard_enum_match_arm)] // state table (spec 3.2.1): list every variant, no `_`

use pigeon_sdk::DeviceAuthPublicKey;
use pigeon_sdk::{ChangeId, DeviceId, OwnDeviceRow, OwnDeviceState, Profile, error::SdkError};

use crate::notices::{
    HAND_OFF_CANNOT_REVOKE, HAND_OFF_LIST_DEVICES, hand_off_revoke, hand_off_revoked,
    hand_off_standby,
};

/// The key a notice names, with its device id; `None` for a notice that names
/// no key.
pub(in crate::commands) type NoticeKey = Option<(DeviceId, DeviceAuthPublicKey)>;

/// The hand-off lines for the pending notices of `change`, read before the
/// answer is stored (a stored answer takes the notice out of the pending ones).
///
/// # Errors
/// [`SdkError`] when the notices or the device rows cannot be read.
pub(in crate::commands) fn hand_off_lines(
    profile: &Profile,
    change: ChangeId,
) -> Result<Vec<String>, SdkError> {
    let keys: Vec<NoticeKey> = profile
        .pending_own_device_notices()?
        .iter()
        .filter(|stored| stored.change_id() == change)
        .map(|stored| stored.notice().key())
        .collect();
    if keys.is_empty() {
        return Ok(Vec::new());
    }
    Ok(hand_off_lines_for(&keys, &profile.own_device_rows()?))
}

/// The lines for `keys` (one per notice, the same line once) over `rows`.
pub(in crate::commands) fn hand_off_lines_for(
    keys: &[NoticeKey],
    rows: &[OwnDeviceRow],
) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    for key in keys {
        if let Some(line) = line_for(key.as_ref().map(|(_, key)| key), rows)
            && !lines.contains(&line)
        {
            lines.push(line);
        }
    }
    lines
}

fn line_for(key: Option<&DeviceAuthPublicKey>, rows: &[OwnDeviceRow]) -> Option<String> {
    let Some(row) = key.and_then(|key| rows.iter().find(|row| row.key() == key)) else {
        return Some(HAND_OFF_LIST_DEVICES.to_owned());
    };
    if row.is_this_device() {
        return None;
    }
    let (id, fingerprint) = (row.device_id().get(), row.fingerprint().to_string());
    match row.state() {
        OwnDeviceState::Active if this_device_is_active(rows) => {
            Some(hand_off_revoke(id, &fingerprint))
        }
        OwnDeviceState::Active => Some(HAND_OFF_CANNOT_REVOKE.to_owned()),
        OwnDeviceState::Standby => Some(hand_off_standby(id, &fingerprint)),
        OwnDeviceState::Revoked | OwnDeviceState::Removed => {
            Some(hand_off_revoked(id, &fingerprint))
        }
    }
}

fn this_device_is_active(rows: &[OwnDeviceRow]) -> bool {
    rows.iter()
        .any(|row| row.is_this_device() && row.state() == OwnDeviceState::Active)
}
