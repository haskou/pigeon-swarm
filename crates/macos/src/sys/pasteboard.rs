// SPDX-License-Identifier: AGPL-3.0-only
//! `access_behavior` on macOS: `[[NSPasteboard generalPasteboard]
//! accessBehavior]` through four functions of the Objective-C runtime, declared
//! here and nowhere else (ADR 0004 section 15).
//!
//! `objc_msgSend` has two callers here, each with a fixed selector and a fixed
//! type; no selector and no class comes from outside this module. A message
//! that an object does not know ends the program, so the class is asked first.
//! This crate does not link `AppKit`: in a program that does not load it the
//! class is not there, and the answer is [`AccessBehavior::Missing`].
//!
//! No Objective-C exception is caught here. The functions are "C-unwind", so one
//! unwinds in a defined way, and Rust then ends the program.

use std::ffi::{CStr, c_char};
use std::mem;
use std::ptr::NonNull;

use crate::pasteboard::AccessBehavior;

/// The object behind an `id`. A `Class` is one too.
#[repr(C)]
struct OpaqueObject {
    _private: [u8; 0],
}

/// The object behind a `SEL`.
#[repr(C)]
struct OpaqueSelector {
    _private: [u8; 0],
}

/// The class of the pasteboards (`NSPasteboard.h`).
const PASTEBOARD_CLASS: &CStr = c"NSPasteboard";
/// The class property with the general pasteboard, macOS 10.0 and later.
const GENERAL_PASTEBOARD: &CStr = c"generalPasteboard";
/// The property with the setting, macOS 15.4 and later.
const ACCESS_BEHAVIOR: &CStr = c"accessBehavior";

/// `objc_msgSend` for a message with no argument that answers with an object.
type ObjectMessage =
    unsafe extern "C-unwind" fn(*mut OpaqueObject, *const OpaqueSelector) -> *mut OpaqueObject;
/// `objc_msgSend` for a message with no argument that answers with an
/// `NSInteger`.
type NumberMessage = unsafe extern "C-unwind" fn(*mut OpaqueObject, *const OpaqueSelector) -> isize;

#[link(name = "objc", kind = "dylib")]
unsafe extern "C-unwind" {
    fn objc_getClass(name: *const c_char) -> *mut OpaqueObject;
    fn sel_registerName(name: *const c_char) -> *const OpaqueSelector;
    // `BOOL` is a `bool` on Apple silicon and a `signed char` on Intel; both are
    // one byte, and every byte is a valid `i8`.
    fn class_respondsToSelector(class: *mut OpaqueObject, selector: *const OpaqueSelector) -> i8;
    // Never called with this type: the runtime asks for a cast to the type of
    // the method.
    fn objc_msgSend();
}

/// What the system does now when this program reads the general pasteboard. It
/// reads no content, and it asks the system again at each call.
#[must_use]
pub fn access_behavior() -> AccessBehavior {
    let setting = selector(ACCESS_BEHAVIOR);
    let Some(class) = class_that_knows(PASTEBOARD_CLASS, setting) else {
        return AccessBehavior::Missing;
    };
    let general = selector(GENERAL_PASTEBOARD);
    // SAFETY: both types are function pointers. `+[NSPasteboard
    // generalPasteboard]` takes no argument and returns an object, which is what
    // `ObjectMessage` says.
    let object_message =
        unsafe { mem::transmute::<unsafe extern "C-unwind" fn(), ObjectMessage>(objc_msgSend) };
    // SAFETY: `class` is the registered class `NSPasteboard`, which lives as long
    // as the program. It knows `accessBehavior`, so it is the class of macOS 15.4
    // or later, and `generalPasteboard` is part of that class since macOS 10.0.
    let pasteboard = unsafe { object_message(class.as_ptr(), general) };
    let Some(pasteboard) = NonNull::new(pasteboard) else {
        return AccessBehavior::Missing;
    };
    // SAFETY: both types are function pointers. `-[NSPasteboard accessBehavior]`
    // takes no argument and returns an `NSInteger`, which is what
    // `NumberMessage` says.
    let number_message =
        unsafe { mem::transmute::<unsafe extern "C-unwind" fn(), NumberMessage>(objc_msgSend) };
    // SAFETY: `pasteboard` is not null and is the general pasteboard, which
    // `AppKit` keeps for the whole program, so no reference is taken or released.
    // Its class answered that its instances know `accessBehavior`.
    let number = unsafe { number_message(pasteboard.as_ptr(), setting) };
    AccessBehavior::from_number(number)
}

/// The selector with the name `name`.
fn selector(name: &CStr) -> *const OpaqueSelector {
    // SAFETY: `name` is NUL-terminated, and the runtime copies it.
    unsafe { sel_registerName(name.as_ptr()) }
}

/// The class with the name `name`, if this program has loaded it and its
/// instances know the message `selector`.
fn class_that_knows(name: &CStr, selector: *const OpaqueSelector) -> Option<NonNull<OpaqueObject>> {
    // SAFETY: `name` is NUL-terminated. The runtime returns null for a class that
    // is not registered, and a registered one is never taken away.
    let class = NonNull::new(unsafe { objc_getClass(name.as_ptr()) })?;
    // SAFETY: `class` is a registered class and `selector` comes from
    // `sel_registerName`. The call looks the method up and does not run it.
    let known = unsafe { class_respondsToSelector(class.as_ptr(), selector) };
    (known != 0).then_some(class)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_class_that_is_not_loaded_is_not_found() {
        let hash = selector(c"hash");

        assert!(class_that_knows(c"PigeonNoSuchClass", hash).is_none());
    }

    #[test]
    fn a_class_is_found_only_for_a_message_that_its_instances_know() {
        assert!(class_that_knows(c"NSObject", selector(c"hash")).is_some());
        assert!(class_that_knows(c"NSObject", selector(ACCESS_BEHAVIOR)).is_none());
    }

    #[test]
    fn without_appkit_the_setting_is_missing_and_the_program_goes_on() {
        // Nothing that this test program links loads `AppKit`.
        // SAFETY: the name is NUL-terminated; the answer is only compared.
        let class = unsafe { objc_getClass(PASTEBOARD_CLASS.as_ptr()) };
        assert!(class.is_null(), "AppKit is loaded, so this proves nothing");

        assert_eq!(access_behavior(), AccessBehavior::Missing);
    }
}
