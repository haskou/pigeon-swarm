// SPDX-License-Identifier: AGPL-3.0-only
//! `preferred_languages` on macOS: `CFLocaleCopyPreferredLanguages`, then each name copied into a
//! buffer of a fixed size.

use std::ptr;

use core_foundation::array::CFArray;
use core_foundation::base::{CFType, TCFType as _};
use core_foundation::string::CFString;
use core_foundation_sys::base::{CFIndex, CFRange};
use core_foundation_sys::locale::CFLocaleCopyPreferredLanguages;
use core_foundation_sys::string::{CFStringGetBytes, kCFStringEncodingUTF8};

use crate::language::{MAX_NAME_BYTES, MAX_NAMES};

/// The names of the languages the user prefers, most preferred first: of the first
/// [`MAX_NAMES`], those that are text of at most [`MAX_NAME_BYTES`] bytes. Empty when the system
/// gives no list.
#[must_use]
pub fn preferred_languages() -> Vec<String> {
    // SAFETY: the call takes no argument and touches no memory of the caller.
    let raw = unsafe { CFLocaleCopyPreferredLanguages() };
    if raw.is_null() {
        return Vec::new();
    }
    // SAFETY: `raw` is a reference the caller owns (the copy rule), not null; the wrapper
    // releases it once, on drop.
    let list: CFArray = unsafe { CFArray::wrap_under_create_rule(raw) };
    names_of(&list)
}

/// The names in `list`, within the two bounds. An entry that is no text is left out. Every caller
/// passes an array of Core Foundation objects: the list of the system, or one the tests build with
/// `from_CFTypes`.
fn names_of(list: &CFArray) -> Vec<String> {
    list.iter()
        .take(MAX_NAMES)
        .filter(|entry| !entry.is_null())
        .filter_map(|entry| {
            // SAFETY: `entry` is a Core Foundation object (every caller of this function passes an
            // array of them), not null, and the array keeps it alive; the get rule takes a
            // reference of its own.
            let entry = unsafe { CFType::wrap_under_get_rule(*entry) };
            entry.downcast::<CFString>()
        })
        .filter_map(|name| bounded_text(&name))
        .collect()
}

/// `name` as UTF-8, or nothing when it is longer than [`MAX_NAME_BYTES`] or is no valid text.
fn bounded_text(name: &CFString) -> Option<String> {
    let mut buffer = [0_u8; MAX_NAME_BYTES];
    let capacity = CFIndex::try_from(buffer.len()).ok()?;
    let length = name.char_len();
    let mut used: CFIndex = 0;
    // SAFETY: `name` is a live string and the range is all of it; `buffer` holds `capacity` bytes
    // and `used` is a valid place for the count written back. A loss byte of 0 makes the call
    // stop at a character it cannot convert.
    let converted = unsafe {
        CFStringGetBytes(
            name.as_concrete_TypeRef(),
            CFRange::init(0, length),
            kCFStringEncodingUTF8,
            0,
            0,
            buffer.as_mut_ptr(),
            capacity,
            ptr::from_mut(&mut used),
        )
    };
    if converted != length {
        return None;
    }
    let bytes = buffer.get(..usize::try_from(used).ok()?)?;
    std::str::from_utf8(bytes).ok().map(str::to_owned)
}

#[cfg(test)]
mod tests;
