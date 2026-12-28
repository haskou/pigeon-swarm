// SPDX-License-Identifier: AGPL-3.0-only
//! The keychain calls on macOS (module `keychain` for the types and the rules).
//!
//! Every search names the one keychain it was opened on as the only entry of
//! `kSecMatchSearchList`, sets `kSecAttrSynchronizable` to false and asks for attributes only;
//! every create writes into that keychain. A read wipes the framework's buffer before
//! `SecKeychainItemFreeContent` ([`take_value`]); a create passes the caller's buffer by pointer,
//! so no `CFData` of the value is ever made.

use std::ffi::{CString, c_char, c_void};
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;
use std::ptr;

use core_foundation::array::CFArray;
use core_foundation::base::{CFType, TCFType as _};
use core_foundation::boolean::CFBoolean;
use core_foundation::dictionary::CFDictionary;
use core_foundation::number::CFNumber;
use core_foundation::string::CFString;
use core_foundation_sys::base::{Boolean, CFTypeRef};

use super::access::AnyApplication;
use super::security::{
    ACCOUNT_ATTRIBUTE, Constant, GENERIC_PASSWORD_CLASS, KeychainAttribute, KeychainAttributeList,
    LABEL_ATTRIBUTE, OpaqueKeychain, OpaqueKeychainItem, SERVICE_ATTRIBUTE, SUCCESS,
    SecItemCopyMatching, SecKeychainFindGenericPassword, SecKeychainGetStatus,
    SecKeychainGetUserInteractionAllowed, SecKeychainItemCreateFromContent, SecKeychainItemDelete,
    SecKeychainItemFreeContent, SecKeychainOpen, SecKeychainSetUserInteractionAllowed, constant,
};
use crate::keychain::{
    CallError, ItemAttributes, KeychainState, OsStatus, Search, StoredValue, take_value,
};

/// `status` as a result: success, or the status as it came.
pub(super) fn checked(status: i32) -> Result<(), CallError> {
    if status == SUCCESS {
        Ok(())
    } else {
        Err(CallError::Status(OsStatus::new(status)))
    }
}

/// The length of `text` as the `u32` of an attribute.
fn length_of(text: &[u8]) -> Result<u32, CallError> {
    u32::try_from(text.len()).map_err(|_| CallError::Malformed)
}

/// Turns the keychain user interaction off for the whole process, so no call opens a dialog
/// (spec section 3.15.5, No prompt). Never turned back on.
///
/// # Errors
///
/// The status of `SecKeychainSetUserInteractionAllowed`.
pub fn turn_interaction_off() -> Result<(), CallError> {
    // SAFETY: the call takes a plain value and touches no memory of the caller.
    let status = unsafe { SecKeychainSetUserInteractionAllowed(0) };
    checked(status)
}

/// Whether keychain user interaction is allowed for the process now.
///
/// # Errors
///
/// The status of `SecKeychainGetUserInteractionAllowed`.
pub fn interaction_allowed() -> Result<bool, CallError> {
    let mut state: Boolean = 1;
    // SAFETY: `state` is a valid place for the one `Boolean` the call writes.
    let status = unsafe { SecKeychainGetUserInteractionAllowed(&raw mut state) };
    checked(status)?;
    Ok(state != 0)
}

/// One keychain file, opened by path. Released on drop. Not `Send`: an operation opens it on the
/// thread that makes its calls.
pub struct Keychain {
    keychain: CFType,
}

impl Keychain {
    /// The keychain at `path`. Opening does not read the file: a missing file shows at the first
    /// call (`errSecNoSuchKeychain`).
    ///
    /// # Errors
    ///
    /// The status of `SecKeychainOpen`; `Malformed` for a path with a NUL byte.
    pub fn open(path: &Path) -> Result<Self, CallError> {
        let path = CString::new(path.as_os_str().as_bytes()).map_err(|_| CallError::Malformed)?;
        let mut raw: *mut OpaqueKeychain = ptr::null_mut();
        // SAFETY: `path` is a NUL-terminated string that lives across the call, and `raw` is a
        // valid place for the one reference written back.
        let status = unsafe { SecKeychainOpen(path.as_ptr(), &raw mut raw) };
        checked(status)?;
        if raw.is_null() {
            return Err(CallError::Malformed);
        }
        // SAFETY: on success `raw` is a reference the caller owns (the create rule), not null.
        let keychain = unsafe { CFType::wrap_under_create_rule(raw.cast_const().cast()) };
        Ok(Self { keychain })
    }

    fn as_raw(&self) -> *mut OpaqueKeychain {
        self.keychain.as_CFTypeRef().cast_mut().cast()
    }

    /// The state bits of the keychain.
    ///
    /// # Errors
    ///
    /// The status of `SecKeychainGetStatus`.
    pub fn state(&self) -> Result<KeychainState, CallError> {
        let mut bits: u32 = 0;
        // SAFETY: the keychain is live (held by `self`) and `bits` is a valid place for the
        // status word the call writes.
        let status = unsafe { SecKeychainGetStatus(self.as_raw(), &raw mut bits) };
        checked(status)?;
        Ok(KeychainState::from_bits(bits))
    }

    /// The accounts of the generic passwords that `search` matches in this keychain, at most
    /// `search.limit` of them. Attributes only: the query cannot ask for the value.
    ///
    /// # Errors
    ///
    /// The status of `SecItemCopyMatching` as it came (`errSecItemNotFound` included);
    /// `Malformed` for an answer that is not a list of attribute dictionaries with a string
    /// account each.
    pub fn accounts(&self, search: &Search<'_>) -> Result<Vec<String>, CallError> {
        let query = self.query_of(search);
        let mut result: CFTypeRef = ptr::null();
        // SAFETY: `query` is a live dictionary and `result` a valid place for the one reference
        // written back.
        let status = unsafe { SecItemCopyMatching(query.as_concrete_TypeRef(), &raw mut result) };
        checked(status)?;
        if result.is_null() {
            return Err(CallError::Malformed);
        }
        // SAFETY: on success `result` is a reference the caller owns (the copy rule), not null.
        let answer = unsafe { CFType::wrap_under_create_rule(result) };
        let account_key = constant(Constant::AttributeAccount);
        if let Some(one) = answer.downcast::<CFDictionary>() {
            return Ok(vec![account_of(&one, &account_key)?]);
        }
        let list = answer.downcast::<CFArray>().ok_or(CallError::Malformed)?;
        let mut accounts = Vec::with_capacity(usize::try_from(list.len()).unwrap_or(0));
        for entry in &list {
            if entry.is_null() {
                return Err(CallError::Malformed);
            }
            // SAFETY: `entry` is an element of the array, which keeps it alive, not null; the get
            // rule takes a reference of its own.
            let entry = unsafe { CFType::wrap_under_get_rule(*entry) };
            let attributes = entry
                .downcast::<CFDictionary>()
                .ok_or(CallError::Malformed)?;
            accounts.push(account_of(&attributes, &account_key)?);
        }
        Ok(accounts)
    }

    /// The query of `search`: class generic password, its service and account, this keychain
    /// only, not synchronizable, attributes only, at most `search.limit` matches.
    fn query_of(&self, search: &Search<'_>) -> CFDictionary<CFString, CFType> {
        let only_this_keychain = CFArray::from_CFTypes(std::slice::from_ref(&self.keychain));
        let mut pairs = vec![
            (
                constant(Constant::Class),
                constant(Constant::ClassGenericPassword).as_CFType(),
            ),
            (
                constant(Constant::AttributeService),
                CFString::new(search.service).as_CFType(),
            ),
            (
                constant(Constant::MatchSearchList),
                only_this_keychain.as_CFType(),
            ),
            (
                constant(Constant::AttributeSynchronizable),
                CFBoolean::false_value().as_CFType(),
            ),
            (
                constant(Constant::MatchLimit),
                CFNumber::from(i32::from(search.limit.get())).as_CFType(),
            ),
            (
                constant(Constant::ReturnAttributes),
                CFBoolean::true_value().as_CFType(),
            ),
        ];
        if let Some(account) = search.account {
            pairs.push((
                constant(Constant::AttributeAccount),
                CFString::new(account).as_CFType(),
            ));
        }
        CFDictionary::from_CFType_pairs(&pairs)
    }

    /// The stored value of the generic password `service`/`account` of this keychain, taken
    /// out by [`take_value`] against `expected_length`; the framework's buffer is wiped before
    /// it is freed.
    ///
    /// # Errors
    ///
    /// The status of `SecKeychainFindGenericPassword` or of `SecKeychainItemFreeContent` (the
    /// value is then wiped on drop and not returned); `Malformed` for an argument that does not
    /// fit or an answer with no buffer.
    pub fn read_value(
        &self,
        service: &str,
        account: &str,
        expected_length: usize,
    ) -> Result<StoredValue, CallError> {
        self.read_value_inspected(service, account, expected_length, |_| {})
    }

    /// [`Self::read_value`], with `before_free` shown the framework's buffer after the wipe and
    /// before the free (the test of the wipe passes a check; the product passes nothing).
    fn read_value_inspected(
        &self,
        service: &str,
        account: &str,
        expected_length: usize,
        before_free: impl FnOnce(&[u8]),
    ) -> Result<StoredValue, CallError> {
        let (service_length, account_length) = (
            length_of(service.as_bytes())?,
            length_of(account.as_bytes())?,
        );
        let mut length: u32 = 0;
        let mut data: *mut c_void = ptr::null_mut();
        // SAFETY: the keychain is live, the two names are valid for their lengths across the
        // call, and `length` and `data` are valid places for what the call writes back.
        let status = unsafe {
            SecKeychainFindGenericPassword(
                self.keychain.as_CFTypeRef(),
                service_length,
                service.as_ptr().cast::<c_char>(),
                account_length,
                account.as_ptr().cast::<c_char>(),
                &raw mut length,
                &raw mut data,
                ptr::null_mut(),
            )
        };
        checked(status)?;
        if data.is_null() {
            return if length == 0 {
                Ok(StoredValue::WrongLength(0))
            } else {
                Err(CallError::Malformed)
            };
        }
        let taken = {
            // A `u32` always fits the `usize` of the 64-bit macOS targets.
            let length = length as usize;
            // SAFETY: on success the framework set `data` to a buffer of `length` bytes that it
            // allocated for this caller alone and that stays valid until it is freed below.
            let framework = unsafe { std::slice::from_raw_parts_mut(data.cast::<u8>(), length) };
            let taken = take_value(framework, expected_length);
            before_free(framework);
            taken
        };
        // SAFETY: `data` is the buffer of the call above, not freed yet, and the slice over it
        // ended with the block above.
        let freed = unsafe { SecKeychainItemFreeContent(ptr::null_mut(), data) };
        checked(freed)?;
        Ok(taken)
    }

    /// Creates a generic password with `attributes` and the bytes of `value` in this keychain,
    /// readable by any application with no prompt (module `access`). `value` is passed by
    /// pointer and not copied here; an item of the same service and account is never replaced.
    ///
    /// # Errors
    ///
    /// The status of the access calls or of `SecKeychainItemCreateFromContent`
    /// (`errSecDuplicateItem` included); `Malformed` for an attribute or value longer than
    /// `u32::MAX` bytes.
    pub fn create(&self, attributes: &ItemAttributes<'_>, value: &[u8]) -> Result<(), CallError> {
        let access = AnyApplication::new()?;
        let mut fields = [
            attribute(SERVICE_ATTRIBUTE, attributes.service)?,
            attribute(ACCOUNT_ATTRIBUTE, attributes.account)?,
            attribute(LABEL_ATTRIBUTE, attributes.label)?,
        ];
        let mut list = KeychainAttributeList {
            count: 3,
            attributes: fields.as_mut_ptr(),
        };
        let value_length = length_of(value)?;
        let value_pointer: *const c_void = if value.is_empty() {
            ptr::null()
        } else {
            value.as_ptr().cast()
        };
        // SAFETY: `list` and the three fields it points to live across the call, each field
        // points into a string of the caller of its length, the value is valid for its length or
        // null when empty, and the keychain and the access are live (held by `self` and
        // `access`); a null item place asks for no reference back. The framework only reads
        // the attributes and the value.
        let status = unsafe {
            SecKeychainItemCreateFromContent(
                GENERIC_PASSWORD_CLASS,
                &raw mut list,
                value_length,
                value_pointer,
                self.as_raw(),
                access.as_raw(),
                ptr::null_mut(),
            )
        };
        checked(status)
    }

    /// Deletes the generic password `service`/`account` of this keychain. The item is found
    /// without its value (no password buffer is asked for).
    ///
    /// # Errors
    ///
    /// The status of `SecKeychainFindGenericPassword` (`errSecItemNotFound` included) or of
    /// `SecKeychainItemDelete`; `Malformed` for a name that does not fit.
    pub fn delete(&self, service: &str, account: &str) -> Result<(), CallError> {
        let (service_length, account_length) = (
            length_of(service.as_bytes())?,
            length_of(account.as_bytes())?,
        );
        let mut item: *mut OpaqueKeychainItem = ptr::null_mut();
        // SAFETY: the keychain is live, the two names are valid for their lengths, null length
        // and data places ask for no value, and `item` is a valid place for the reference.
        let status = unsafe {
            SecKeychainFindGenericPassword(
                self.keychain.as_CFTypeRef(),
                service_length,
                service.as_ptr().cast::<c_char>(),
                account_length,
                account.as_ptr().cast::<c_char>(),
                ptr::null_mut(),
                ptr::null_mut(),
                &raw mut item,
            )
        };
        checked(status)?;
        if item.is_null() {
            return Err(CallError::Malformed);
        }
        // SAFETY: on success `item` is a reference the caller owns (the copy rule), not null.
        let item = unsafe { CFType::wrap_under_create_rule(item.cast_const().cast()) };
        // SAFETY: `item` is a live item reference, held until after the call.
        let status = unsafe { SecKeychainItemDelete(item.as_CFTypeRef().cast_mut().cast()) };
        checked(status)
    }
}

/// One attribute of tag `tag` over the bytes of `text`, which must outlive its use.
fn attribute(tag: u32, text: &str) -> Result<KeychainAttribute, CallError> {
    Ok(KeychainAttribute {
        tag,
        length: length_of(text.as_bytes())?,
        data: text.as_ptr().cast_mut().cast(),
    })
}

/// The account string of one attribute dictionary.
fn account_of(attributes: &CFDictionary, key: &CFString) -> Result<String, CallError> {
    let value = attributes
        .find(key.as_CFTypeRef())
        .ok_or(CallError::Malformed)?;
    if value.is_null() {
        return Err(CallError::Malformed);
    }
    // SAFETY: `value` is a value of the dictionary, which keeps it alive, not null; the get rule
    // takes a reference of its own.
    let value = unsafe { CFType::wrap_under_get_rule(*value) };
    value
        .downcast::<CFString>()
        .map(|account| account.to_string())
        .ok_or(CallError::Malformed)
}

#[cfg(test)]
mod tests;
