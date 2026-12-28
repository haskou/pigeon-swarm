// SPDX-License-Identifier: AGPL-3.0-only
//! A DER reader and writer of the harness, for the few elements of a certificate that the oracles
//! read and the seeds change. It shares no code with the parser under test, so an oracle never
//! takes that parser's word.

use crate::breach::harness_fault;

/// The tag of a truth value.
pub const BOOLEAN: u8 = 0x01;
/// The tag of a bit string: a signature or a public key.
pub const BIT_STRING: u8 = 0x03;
/// The tag of a byte string: the value of an extension, the host key and its signature.
pub const OCTET_STRING: u8 = 0x04;
/// The tag of the empty value, the parameters of some algorithms.
pub const NULL: u8 = 0x05;
/// The tag of an object identifier.
pub const OBJECT_IDENTIFIER: u8 = 0x06;
/// The tag of a time with a four-digit year.
pub const GENERALIZED_TIME: u8 = 0x18;
/// The tag of a sequence.
pub const SEQUENCE: u8 = 0x30;
/// The tag `[0]`, explicit: the version of a certificate, the hash of RSA-PSS parameters.
pub const CONTEXT_0: u8 = 0xA0;
/// The tag `[3]`, explicit: the extensions of a certificate.
pub const CONTEXT_3: u8 = 0xA3;

/// The low five bits of a tag whose number goes on in the next bytes, which no element here uses.
const LONG_TAG_NUMBER: u8 = 0x1F;

/// One element: its tag, its content, and its whole encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Element<'a> {
    /// The tag byte.
    pub tag: u8,
    /// The bytes after the length.
    pub content: &'a [u8],
    /// The tag, the length and the content.
    pub whole: &'a [u8],
}

/// The first element of `bytes`, and what follows it. A length in more bytes than it needs is read,
/// because this reader must not refuse what the parser under test accepts.
#[must_use]
pub fn split_first(bytes: &[u8]) -> Option<(Element<'_>, &[u8])> {
    let (&tag, after_tag) = bytes.split_first()?;
    if tag & LONG_TAG_NUMBER == LONG_TAG_NUMBER {
        return None;
    }
    let (&first, after_first) = after_tag.split_first()?;
    let (length, body) = if first < 0x80 {
        (usize::from(first), after_first)
    } else {
        let (digits, body) = after_first.split_at_checked(usize::from(first & 0x7F))?;
        if digits.is_empty() {
            return None;
        }
        let length = digits.iter().try_fold(0_usize, |length, &digit| {
            length.checked_mul(256)?.checked_add(usize::from(digit))
        })?;
        (length, body)
    };
    let (content, rest) = body.split_at_checked(length)?;
    let whole = &bytes[..bytes.len() - rest.len()];
    Some((
        Element {
            tag,
            content,
            whole,
        },
        rest,
    ))
}

/// The elements that `content` is made of, to its last byte.
#[must_use]
pub fn elements(mut content: &[u8]) -> Option<Vec<Element<'_>>> {
    let mut found = Vec::new();
    while !content.is_empty() {
        let (element, rest) = split_first(content)?;
        found.push(element);
        content = rest;
    }
    Some(found)
}

/// The element of `tag` whose content is `parts`, one after the other.
#[must_use]
pub fn element(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let content = parts.concat();
    let Ok(length) = u32::try_from(content.len()) else {
        harness_fault("a seed element over 4 GiB");
    };
    let mut bytes = vec![tag];
    match u8::try_from(length) {
        Ok(short) if short < 0x80 => bytes.push(short),
        _ => {
            let digits = length.to_be_bytes();
            let zeros = digits.iter().take_while(|&&digit| digit == 0).count();
            // 1 to 4 length bytes follow, so the marker is 0x81 to 0x84.
            bytes.push([0x84, 0x83, 0x82, 0x81][zeros.min(3)]);
            bytes.extend_from_slice(&digits[zeros.min(3)..]);
        }
    }
    bytes.extend(content);
    bytes
}
