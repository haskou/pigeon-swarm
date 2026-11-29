// SPDX-License-Identifier: AGPL-3.0-only
//! The canonical bytes the identity signs for each record (ADR 0011 §2.1 and
//! §2.2). Every message starts with the record's domain (ASCII,
//! no NUL, no length prefix), then `account_id` and `version`, which bind the
//! signature to one account and one version; integers are big-endian; every
//! variable-length part has a length prefix, and every list a count, so each
//! message parses without the total length.
//!
//! ```text
//! IdentityDoc  "pigeon.identity-doc.v2" || account_id (32) || u64 version
//!              || identity_public_key (33) || identity_pq_public_key (2 592)
//!              || u8 count || count x (u8 len || network_id)       ascending
//!              || extras
//! DeviceList   "pigeon.device-list.v2"  || account_id (32) || u64 version
//!              || u64 floor || u32 compacted_count
//!              || u16 count || count x (auth_public_key (33) || u8 device_id
//!                                       || u8 state || u64 added_at)
//!                                                             ascending key
//!              || extras
//!              state: 0x01 listed, 0x02 revoked (closed list, never reused)
//! Profile      "pigeon.profile.v2"      || account_id (32) || u64 version
//!              || u16 len || display_name (UTF-8)
//!              || thumbnail(avatar) || thumbnail(banner)
//!              || reference(avatar original) || reference(banner original)
//!              || extras
//!   thumbnail  0x00 (none) | u8 format || u16 width || u16 height
//!                            || u32 len || image bytes
//!   reference  0x00 (none) | u8 format || sha256 (32) || u32 byte_length
//!                            || u16 width || u16 height
//!   format     0x01 PNG, 0x02 JPEG, 0x03 WebP (closed list; 0x00 = none)
//!   extras     u8 count || count x u32 capability               ascending
//!              || u8 count || count x (u32 type || u8 critical (0x00 | 0x01)
//!                                      || u16 len || value)  ascending type
//! ```
//!
//! The record's `format` is not in the layout: it is the version of the
//! domain (spec §3.10.3).
//!
//! The functions take validated values (`IdentityRecordFields::signed_message`
//! validates before it calls them), so every count and length fits its prefix.
#![deny(clippy::wildcard_enum_match_arm)] // state table (spec 3.2.1): list every variant, no `_`

use super::device_fields::{DeviceList, DeviceState};
use super::extensions::RecordExtras;
use super::fields::IdentityDoc;
use super::profile_fields::{ImageFormat, ImageReference, Profile, Thumbnail};
use super::{DEVICE_LIST_DOMAIN, IDENTITY_DOC_DOMAIN, PROFILE_DOMAIN};

/// Device state byte of a listed (not revoked) key.
pub(super) const STATE_LISTED: u8 = 0x01;
/// Device state byte of a revoked key.
pub(super) const STATE_REVOKED: u8 = 0x02;
/// Image slot byte for "no image".
pub(super) const IMAGE_NONE: u8 = 0x00;

pub(super) fn identity_doc(record: &IdentityDoc) -> Vec<u8> {
    let mut message = header(IDENTITY_DOC_DOMAIN, &record.account_id, record.version);
    message.extend_from_slice(&record.identity_public_key);
    message.extend_from_slice(record.identity_pq_public_key.as_slice());
    message.push(saturating_u8(record.network_ids.len()));
    for network_id in &record.network_ids {
        message.push(saturating_u8(network_id.as_bytes().len()));
        message.extend_from_slice(network_id.as_bytes());
    }
    push_extras(&mut message, &record.extras);
    message
}

pub(super) fn device_list(record: &DeviceList) -> Vec<u8> {
    let mut message = header(DEVICE_LIST_DOMAIN, &record.account_id, record.version);
    message.extend_from_slice(&record.floor.to_be_bytes());
    message.extend_from_slice(&record.compacted_count.to_be_bytes());
    let count = u16::try_from(record.devices.len()).unwrap_or(u16::MAX);
    message.extend_from_slice(&count.to_be_bytes());
    for entry in &record.devices {
        message.extend_from_slice(&entry.auth_public_key);
        message.push(entry.device_id);
        message.push(match entry.state {
            DeviceState::Listed => STATE_LISTED,
            DeviceState::Revoked => STATE_REVOKED,
        });
        message.extend_from_slice(&entry.added_at.to_be_bytes());
    }
    push_extras(&mut message, &record.extras);
    message
}

pub(super) fn profile(record: &Profile) -> Vec<u8> {
    let mut message = header(PROFILE_DOMAIN, &record.account_id, record.version);
    let name = record.display_name.as_bytes();
    message.extend_from_slice(&u16::try_from(name.len()).unwrap_or(u16::MAX).to_be_bytes());
    message.extend_from_slice(name);
    push_thumbnail(&mut message, record.avatar_thumbnail.as_ref());
    push_thumbnail(&mut message, record.banner_thumbnail.as_ref());
    push_reference(&mut message, record.avatar_original.as_ref());
    push_reference(&mut message, record.banner_original.as_ref());
    push_extras(&mut message, &record.extras);
    message
}

/// The extras tail the three layouts share (ADR 0011 §2.2).
fn push_extras(message: &mut Vec<u8>, extras: &RecordExtras) {
    message.push(saturating_u8(extras.capabilities().len()));
    for capability in extras.capabilities() {
        message.extend_from_slice(&capability.to_be_bytes());
    }
    message.push(saturating_u8(extras.extensions().len()));
    for extension in extras.extensions() {
        message.extend_from_slice(&extension.extension_type().to_be_bytes());
        message.push(u8::from(extension.is_critical()));
        let len = u16::try_from(extension.value().len()).unwrap_or(u16::MAX);
        message.extend_from_slice(&len.to_be_bytes());
        message.extend_from_slice(extension.value());
    }
}

fn push_thumbnail(message: &mut Vec<u8>, thumbnail: Option<&Thumbnail>) {
    match thumbnail {
        None => message.push(IMAGE_NONE),
        Some(thumbnail) => {
            message.push(image_format_byte(thumbnail.format));
            message.extend_from_slice(&thumbnail.width.to_be_bytes());
            message.extend_from_slice(&thumbnail.height.to_be_bytes());
            let len = u32::try_from(thumbnail.image.len()).unwrap_or(u32::MAX);
            message.extend_from_slice(&len.to_be_bytes());
            message.extend_from_slice(&thumbnail.image);
        }
    }
}

fn push_reference(message: &mut Vec<u8>, reference: Option<&ImageReference>) {
    match reference {
        None => message.push(IMAGE_NONE),
        Some(reference) => {
            message.push(image_format_byte(reference.format));
            message.extend_from_slice(&reference.sha256);
            message.extend_from_slice(&reference.byte_length.to_be_bytes());
            message.extend_from_slice(&reference.width.to_be_bytes());
            message.extend_from_slice(&reference.height.to_be_bytes());
        }
    }
}

/// The layout byte of an image format (equal to its protobuf value).
pub(super) const fn image_format_byte(format: ImageFormat) -> u8 {
    match format {
        ImageFormat::Png => 0x01,
        ImageFormat::Jpeg => 0x02,
        ImageFormat::Webp => 0x03,
    }
}

fn header(domain: &[u8], account_id: &[u8; 32], version: u64) -> Vec<u8> {
    let mut message = Vec::with_capacity(domain.len() + account_id.len() + 8);
    message.extend_from_slice(domain);
    message.extend_from_slice(account_id);
    message.extend_from_slice(&version.to_be_bytes());
    message
}

/// A count or length the validation already bounded to one byte. Saturating
/// rather than wrapping, so a missed validation could never alias two inputs
/// silently (the record would carry a wrong prefix and fail verification).
fn saturating_u8(value: usize) -> u8 {
    u8::try_from(value).unwrap_or(u8::MAX)
}
