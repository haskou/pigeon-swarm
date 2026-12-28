// SPDX-License-Identifier: AGPL-3.0-only
//! The Security framework functions and constants this crate may call, declared here and
//! nowhere else (ADR 0004 section 15; spec section 3.15.5, Foreign calls): exactly fifteen
//! functions, twelve of the keychain and three that read the signature of the running program,
//! and the nine `kSec` constants the queries and the access list name. A Security function that
//! is not declared here cannot be called, so the list is closed by construction.
//!
//! Each signature is the one of the macOS SDK headers (`SecKeychain.h`, `SecKeychainItem.h`,
//! `SecItem.h`, `SecAccess.h`, `SecACL.h`, `SecCode.h`, `SecRequirement.h`, `SecBase.h`). Not
//! declared on purpose: every call that writes a stored value other than
//! `SecKeychainItemCreateFromContent`, every key, random, trust or TLS call, `kSecReturnData`,
//! `kSecValueData` and `kSecUseDataProtectionKeychain`.

use std::ffi::{c_char, c_void};

use core_foundation::base::TCFType as _;
use core_foundation::string::CFString;
use core_foundation_sys::array::CFArrayRef;
use core_foundation_sys::base::{Boolean, CFTypeRef, OSStatus};
use core_foundation_sys::dictionary::CFDictionaryRef;
use core_foundation_sys::string::CFStringRef;

/// The object behind a `SecKeychainRef`.
#[repr(C)]
pub(super) struct OpaqueKeychain {
    _private: [u8; 0],
}

/// The object behind a `SecKeychainItemRef`.
#[repr(C)]
pub(super) struct OpaqueKeychainItem {
    _private: [u8; 0],
}

/// The object behind a `SecAccessRef`.
#[repr(C)]
pub(super) struct OpaqueAccess {
    _private: [u8; 0],
}

/// The object behind a `SecACLRef`.
#[repr(C)]
pub(super) struct OpaqueAcl {
    _private: [u8; 0],
}

/// The object behind a `SecCodeRef`.
#[repr(C)]
pub(super) struct OpaqueCode {
    _private: [u8; 0],
}

/// The object behind a `SecRequirementRef`.
#[repr(C)]
pub(super) struct OpaqueRequirement {
    _private: [u8; 0],
}

/// `SecKeychainAttribute` (`SecBase.h`): one tagged attribute of an item.
#[repr(C)]
pub(super) struct KeychainAttribute {
    pub(super) tag: u32,
    pub(super) length: u32,
    pub(super) data: *mut c_void,
}

/// `SecKeychainAttributeList` (`SecBase.h`).
#[repr(C)]
pub(super) struct KeychainAttributeList {
    pub(super) count: u32,
    pub(super) attributes: *mut KeychainAttribute,
}

/// `kSecGenericPasswordItemClass` (`'genp'`).
pub(super) const GENERIC_PASSWORD_CLASS: u32 = 0x6765_6e70;
/// `kSecServiceItemAttr` (`'svce'`).
pub(super) const SERVICE_ATTRIBUTE: u32 = 0x7376_6365;
/// `kSecAccountItemAttr` (`'acct'`).
pub(super) const ACCOUNT_ATTRIBUTE: u32 = 0x6163_6374;
/// `kSecLabelItemAttr` (`'labl'`).
pub(super) const LABEL_ATTRIBUTE: u32 = 0x6c61_626c;
/// A `SecKeychainPromptSelector` with no flag: no prompt of any kind.
pub(super) const NO_PROMPT: u16 = 0;
/// `kSecCSDefaultFlags`: the default checks of a code object, with no network call asked for.
pub(super) const NO_CODE_SIGNING_FLAG: u32 = 0;
/// `errSecSuccess`.
pub(super) const SUCCESS: OSStatus = 0;

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    pub(super) fn SecKeychainOpen(
        path_name: *const c_char,
        keychain: *mut *mut OpaqueKeychain,
    ) -> OSStatus;
    pub(super) fn SecKeychainGetStatus(
        keychain: *mut OpaqueKeychain,
        keychain_status: *mut u32,
    ) -> OSStatus;
    pub(super) fn SecKeychainGetUserInteractionAllowed(state: *mut Boolean) -> OSStatus;
    pub(super) fn SecKeychainSetUserInteractionAllowed(state: Boolean) -> OSStatus;
    pub(super) fn SecItemCopyMatching(query: CFDictionaryRef, result: *mut CFTypeRef) -> OSStatus;
    pub(super) fn SecKeychainFindGenericPassword(
        keychain_or_array: CFTypeRef,
        service_name_length: u32,
        service_name: *const c_char,
        account_name_length: u32,
        account_name: *const c_char,
        password_length: *mut u32,
        password_data: *mut *mut c_void,
        item_ref: *mut *mut OpaqueKeychainItem,
    ) -> OSStatus;
    pub(super) fn SecKeychainItemFreeContent(
        attr_list: *mut KeychainAttributeList,
        data: *mut c_void,
    ) -> OSStatus;
    pub(super) fn SecKeychainItemCreateFromContent(
        item_class: u32,
        attr_list: *mut KeychainAttributeList,
        length: u32,
        data: *const c_void,
        keychain_ref: *mut OpaqueKeychain,
        initial_access: *mut OpaqueAccess,
        item_ref: *mut *mut OpaqueKeychainItem,
    ) -> OSStatus;
    pub(super) fn SecKeychainItemDelete(item_ref: *mut OpaqueKeychainItem) -> OSStatus;
    pub(super) fn SecAccessCreate(
        descriptor: CFStringRef,
        trusted_list: CFArrayRef,
        access_ref: *mut *mut OpaqueAccess,
    ) -> OSStatus;
    pub(super) fn SecAccessCopyMatchingACLList(
        access_ref: *mut OpaqueAccess,
        authorization_tag: CFTypeRef,
    ) -> CFArrayRef;
    pub(super) fn SecACLSetContents(
        acl: *mut OpaqueAcl,
        application_list: CFArrayRef,
        description: CFStringRef,
        prompt_selector: u16,
    ) -> OSStatus;
    pub(super) fn SecCodeCopySelf(flags: u32, own_code: *mut *mut OpaqueCode) -> OSStatus;
    pub(super) fn SecRequirementCreateWithString(
        text: CFStringRef,
        flags: u32,
        requirement: *mut *mut OpaqueRequirement,
    ) -> OSStatus;
    pub(super) fn SecCodeCheckValidity(
        code: *mut OpaqueCode,
        flags: u32,
        requirement: *mut OpaqueRequirement,
    ) -> OSStatus;

    #[link_name = "kSecClass"]
    static CLASS: CFStringRef;
    #[link_name = "kSecClassGenericPassword"]
    static CLASS_GENERIC_PASSWORD: CFStringRef;
    #[link_name = "kSecAttrService"]
    static ATTRIBUTE_SERVICE: CFStringRef;
    #[link_name = "kSecAttrAccount"]
    static ATTRIBUTE_ACCOUNT: CFStringRef;
    #[link_name = "kSecAttrSynchronizable"]
    static ATTRIBUTE_SYNCHRONIZABLE: CFStringRef;
    #[link_name = "kSecMatchSearchList"]
    static MATCH_SEARCH_LIST: CFStringRef;
    #[link_name = "kSecMatchLimit"]
    static MATCH_LIMIT: CFStringRef;
    #[link_name = "kSecReturnAttributes"]
    static RETURN_ATTRIBUTES: CFStringRef;
    #[link_name = "kSecACLAuthorizationDecrypt"]
    static ACL_AUTHORIZATION_DECRYPT: CFStringRef;
}

/// The `kSec` constants of the extern block, by name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Constant {
    /// `kSecClass`.
    Class,
    /// `kSecClassGenericPassword`.
    ClassGenericPassword,
    /// `kSecAttrService`.
    AttributeService,
    /// `kSecAttrAccount`.
    AttributeAccount,
    /// `kSecAttrSynchronizable`.
    AttributeSynchronizable,
    /// `kSecMatchSearchList`.
    MatchSearchList,
    /// `kSecMatchLimit`.
    MatchLimit,
    /// `kSecReturnAttributes`.
    ReturnAttributes,
    /// `kSecACLAuthorizationDecrypt`.
    AclAuthorizationDecrypt,
}

/// The constant string `which`, retained for the life of the returned value.
pub(super) fn constant(which: Constant) -> CFString {
    let place: *const CFStringRef = match which {
        Constant::Class => &raw const CLASS,
        Constant::ClassGenericPassword => &raw const CLASS_GENERIC_PASSWORD,
        Constant::AttributeService => &raw const ATTRIBUTE_SERVICE,
        Constant::AttributeAccount => &raw const ATTRIBUTE_ACCOUNT,
        Constant::AttributeSynchronizable => &raw const ATTRIBUTE_SYNCHRONIZABLE,
        Constant::MatchSearchList => &raw const MATCH_SEARCH_LIST,
        Constant::MatchLimit => &raw const MATCH_LIMIT,
        Constant::ReturnAttributes => &raw const RETURN_ATTRIBUTES,
        Constant::AclAuthorizationDecrypt => &raw const ACL_AUTHORIZATION_DECRYPT,
    };
    // SAFETY: `place` is the address of one of the statics above, which the Security framework
    // exports, initialises before `main` and never writes again; reading it is a plain load.
    let raw = unsafe { place.read() };
    // SAFETY: `raw` is a constant `CFString` of the framework, never null once the framework is
    // linked; the get rule takes its own reference, released when the returned value drops.
    unsafe { CFString::wrap_under_get_rule(raw) }
}
