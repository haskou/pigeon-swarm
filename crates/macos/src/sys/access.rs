// SPDX-License-Identifier: AGPL-3.0-only
//! The access list of a new item (spec section 3.15.5, Access list): any application of the
//! user may read it, with no prompt. `SecAccessCreate` makes an access that trusts only the
//! calling binary; every entry that authorises decryption is then set to no application list
//! (any application) and no prompt flag. A list bound to the creator would refuse every rebuilt
//! binary of an ad-hoc signed build for good. The system still adds the creator's partition, which
//! does the same to such a build, so the caller makes no item there (module `signature`).

use std::ptr;

use core_foundation::array::CFArray;
use core_foundation::base::{CFType, TCFType as _};
use core_foundation::string::CFString;

use super::security::{
    Constant, NO_PROMPT, OpaqueAccess, OpaqueAcl, SUCCESS, SecACLSetContents,
    SecAccessCopyMatchingACLList, SecAccessCreate, constant,
};
use crate::keychain::{CallError, OsStatus};

/// The name the system shows for the access of an item.
const DESCRIPTOR: &str = "Pigeon Swarm";

/// An access whose decrypt entries admit any application with no prompt. Released on drop.
pub(super) struct AnyApplication {
    access: CFType,
}

impl AnyApplication {
    /// A new access, built as the module doc says.
    ///
    /// # Errors
    ///
    /// The status of `SecAccessCreate` or of a `SecACLSetContents`; `Malformed` when the access
    /// has no decrypt entry to open.
    pub(super) fn new() -> Result<Self, CallError> {
        let descriptor = CFString::new(DESCRIPTOR);
        let mut raw: *mut OpaqueAccess = ptr::null_mut();
        // SAFETY: `descriptor` is a live `CFString`, a null trusted list is allowed (the
        // calling binary only), and `raw` is a valid place for the one reference written back.
        let status =
            unsafe { SecAccessCreate(descriptor.as_concrete_TypeRef(), ptr::null(), &raw mut raw) };
        if status != SUCCESS {
            return Err(CallError::Status(OsStatus::new(status)));
        }
        if raw.is_null() {
            return Err(CallError::Malformed);
        }
        // SAFETY: on success `raw` is a reference the caller owns (the create rule), not null.
        let access = unsafe { CFType::wrap_under_create_rule(raw.cast_const().cast()) };
        let any_application = Self { access };
        any_application.open_every_decrypt_entry(&descriptor)?;
        Ok(any_application)
    }

    /// The access, for `SecKeychainItemCreateFromContent`; valid while `self` lives.
    pub(super) fn as_raw(&self) -> *mut OpaqueAccess {
        self.access.as_CFTypeRef().cast_mut().cast()
    }

    fn open_every_decrypt_entry(&self, description: &CFString) -> Result<(), CallError> {
        let tag = constant(Constant::AclAuthorizationDecrypt);
        // SAFETY: the access is live (held by `self`) and `tag` is a live constant string.
        let list = unsafe { SecAccessCopyMatchingACLList(self.as_raw(), tag.as_CFTypeRef()) };
        if list.is_null() {
            return Err(CallError::Malformed);
        }
        // SAFETY: the copy rule: the caller owns the returned array, not null.
        let entries: CFArray = unsafe { CFArray::wrap_under_create_rule(list) };
        if entries.is_empty() {
            return Err(CallError::Malformed);
        }
        for entry in &entries {
            let acl: *mut OpaqueAcl = entry.cast_mut().cast();
            // SAFETY: `acl` is an entry of the array, which keeps it alive; a null application
            // list means any application and `NO_PROMPT` sets no prompt flag.
            let status = unsafe {
                SecACLSetContents(
                    acl,
                    ptr::null(),
                    description.as_concrete_TypeRef(),
                    NO_PROMPT,
                )
            };
            if status != SUCCESS {
                return Err(CallError::Status(OsStatus::new(status)));
            }
        }
        Ok(())
    }
}
