// SPDX-License-Identifier: AGPL-3.0-only
//! A frame with its sender header replaced by any bytes, for the cases of O3 (holder SL-HOLD-PS958-r3,
//! note 1/4): the builder of `zbus` refuses a sender that is not a unique name, so a near-miss name
//! (`org.freedesktop.dbus`, `org.freedesktop.DBusX`) can only be written by hand.
//!
//! The header fields of the frame are copied one by one (D-Bus specification, "Message Format": each
//! field a struct `(yv)` aligned to 8, the array length at offset 12, the body aligned to 8 after the
//! fields), with the value of the sender field (code 7, signature `s`) replaced and every length
//! written again. Only little-endian frames whose fields have the signatures `zbus` writes (`o`, `s`,
//! `g`, `u`) are rewritten; any other frame is refused, never half rewritten.

/// The code of the sender header field.
const SENDER_FIELD: u8 = 7;

/// The code of the reply-serial header field.
const REPLY_SERIAL_FIELD: u8 = 5;

/// The fixed part of the header: endian, type, flags, version, body length, serial, field length.
const FIXED_HEADER_LENGTH: usize = 16;

fn align(bytes: &mut Vec<u8>, to: usize) {
    while !bytes.len().is_multiple_of(to) {
        bytes.push(0);
    }
}

const fn aligned(offset: usize, to: usize) -> usize {
    offset.next_multiple_of(to)
}

fn u32_at(frame: &[u8], offset: usize) -> Option<usize> {
    let bytes: [u8; 4] = frame.get(offset..offset + 4)?.try_into().ok()?;
    usize::try_from(u32::from_le_bytes(bytes)).ok()
}

fn length_bytes(length: usize) -> Option<[u8; 4]> {
    u32::try_from(length).ok().map(u32::to_le_bytes)
}

/// One header field of `frame` at `offset`: its code, its signature byte, its value bytes as they
/// stand after the signature, and the offset after it.
fn field_at(frame: &[u8], offset: usize) -> Option<(u8, u8, &[u8], usize)> {
    let code = *frame.get(offset)?;
    // A field value is a variant: a signature of one type, here one byte long.
    if frame.get(offset + 1) != Some(&1) || frame.get(offset + 3) != Some(&0) {
        return None;
    }
    let kind = *frame.get(offset + 2)?;
    let value_start = offset + 4;
    let value_end = match kind {
        b'u' => value_start + 4,
        b'o' | b's' => value_start + 4 + u32_at(frame, value_start)? + 1,
        b'g' => value_start + 1 + usize::from(*frame.get(value_start)?) + 1,
        _ => return None,
    };
    Some((code, kind, frame.get(value_start..value_end)?, value_end))
}

/// `frame` with the value of its sender field replaced by `sender` and, when `reply_serial` is given,
/// its reply serial by that one (a reply taken from one exec, made the answer of another by
/// [`crate::frame::SERIAL_MARKER`]); `None` when the frame is not a little-endian frame of the shape
/// above or has no sender field.
#[must_use]
pub fn with_sender(frame: &[u8], sender: &[u8], reply_serial: Option<u32>) -> Option<Vec<u8>> {
    if frame.first() != Some(&b'l') {
        return None;
    }
    let body_length = u32_at(frame, 4)?;
    let fields_end = FIXED_HEADER_LENGTH + u32_at(frame, 12)?;
    let body_start = aligned(fields_end, 8);
    let body = frame.get(body_start..body_start + body_length)?;
    let mut fields = Vec::new();
    let mut offset = FIXED_HEADER_LENGTH;
    let mut replaced = false;
    while offset < fields_end {
        let (code, kind, value, next) = field_at(frame, offset)?;
        // Each field starts 8-aligned in the frame; the fields start at 16, so the same alignment
        // inside `fields` keeps every value at its alignment.
        align(&mut fields, 8);
        fields.extend_from_slice(&[code, 1, kind, 0]);
        if code == SENDER_FIELD && kind == b's' {
            fields.extend_from_slice(&length_bytes(sender.len())?);
            fields.extend_from_slice(sender);
            fields.push(0);
            replaced = true;
        } else if let (REPLY_SERIAL_FIELD, b'u', Some(serial)) = (code, kind, reply_serial) {
            fields.extend_from_slice(&serial.to_le_bytes());
        } else {
            fields.extend_from_slice(value);
        }
        offset = aligned(next, 8);
    }
    if !replaced {
        return None;
    }
    let mut rewritten = frame.get(..12)?.to_vec();
    rewritten.extend_from_slice(&length_bytes(fields.len())?);
    rewritten.extend_from_slice(&fields);
    align(&mut rewritten, 8);
    rewritten.extend_from_slice(body);
    Some(rewritten)
}
