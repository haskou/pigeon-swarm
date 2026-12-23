// SPDX-License-Identifier: AGPL-3.0-only
//! `check_own_signature` on macOS: `SecCodeCheckValidity` of the running code against one fixed
//! requirement. It takes no argument and reads no setting, so only the signature of the program
//! gives the answer.

use std::ptr;

use core_foundation::base::{CFType, TCFType as _};
use core_foundation::string::CFString;

use super::keychain::checked;
use super::security::{
    NO_CODE_SIGNING_FLAG, OpaqueCode, OpaqueRequirement, SecCodeCheckValidity, SecCodeCopySelf,
    SecRequirementCreateWithString,
};
use crate::keychain::CallError;

/// The classes of signature for which `securityd` records the team in a new Keychain item: App
/// Store, Developer ID, Mac development and Mac distribution. It records any other signature by
/// its code hash. `TestFlight` has a team too and is left out on purpose: that costs such a build
/// the key, never the profile.
const TEAM_RECORDED_BY_THE_SYSTEM: &str = "anchor apple generic and (\
    certificate leaf[field.1.2.840.113635.100.6.1.9] exists or \
    (certificate 1[field.1.2.840.113635.100.6.2.6] exists and \
    certificate leaf[field.1.2.840.113635.100.6.1.13] exists) or \
    (certificate 1[field.1.2.840.113635.100.6.2.1] exists and \
    (certificate leaf[field.1.2.840.113635.100.6.1.12] exists or \
    certificate leaf[field.1.2.840.113635.100.6.1.7] exists)))";

/// Checks that the code of this process is valid and has a signature for which the system records
/// the team.
/// It asks nothing of the user and reaches no keychain.
///
/// # Errors
///
/// The status of the first call that refused, as it came (`errSecCSReqFailed` for another
/// signature, `errSecCSUnsigned` for no signature); `Malformed` when a call that succeeded gave no
/// reference.
pub fn check_own_signature() -> Result<(), CallError> {
    let code = own_code()?;
    let requirement = requirement_of(TEAM_RECORDED_BY_THE_SYSTEM)?;
    // SAFETY: both references are live (held by `code` and `requirement`), and the call only
    // reads them.
    let status = unsafe {
        SecCodeCheckValidity(
            code.as_CFTypeRef().cast_mut().cast(),
            NO_CODE_SIGNING_FLAG,
            requirement.as_CFTypeRef().cast_mut().cast(),
        )
    };
    checked(status)
}

/// The code object of this process. Released on drop.
fn own_code() -> Result<CFType, CallError> {
    let mut raw: *mut OpaqueCode = ptr::null_mut();
    // SAFETY: `raw` is a valid place for the one reference written back.
    let status = unsafe { SecCodeCopySelf(NO_CODE_SIGNING_FLAG, &raw mut raw) };
    checked(status)?;
    if raw.is_null() {
        return Err(CallError::Malformed);
    }
    // SAFETY: on success `raw` is a reference the caller owns (the copy rule), not null.
    Ok(unsafe { CFType::wrap_under_create_rule(raw.cast_const().cast()) })
}

/// The compiled requirement of `text`. Released on drop.
fn requirement_of(text: &str) -> Result<CFType, CallError> {
    let text = CFString::new(text);
    let mut raw: *mut OpaqueRequirement = ptr::null_mut();
    // SAFETY: `text` is a live `CFString`, and `raw` is a valid place for the one reference
    // written back.
    let status = unsafe {
        SecRequirementCreateWithString(
            text.as_concrete_TypeRef(),
            NO_CODE_SIGNING_FLAG,
            &raw mut raw,
        )
    };
    checked(status)?;
    if raw.is_null() {
        return Err(CallError::Malformed);
    }
    // SAFETY: on success `raw` is a reference the caller owns (the create rule), not null.
    Ok(unsafe { CFType::wrap_under_create_rule(raw.cast_const().cast()) })
}
