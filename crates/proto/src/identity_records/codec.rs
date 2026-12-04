// SPDX-License-Identifier: AGPL-3.0-only
//! Protobuf encoding and decoding of the signed records.
//!
//! Decoding, in the order of spec §3.10.1: size cap, then the entry counts of
//! the repeated fields, then protobuf, then the canonical check (the decoded
//! message must re-encode to exactly the input), then the format, then exact
//! field lengths, the structural rules, the extras rules and the critical rule.
//! Encoding validates first, so a sender can never produce a record its peer
//! would refuse.

use prost::Message as _;

use super::RECORD_FORMAT;
use super::device_fields::{DeviceEntry, DeviceList, DeviceState};
use super::entry_count::{EntryCounted, check_entry_counts};
use super::error::{RecordEncodingError, RecordField};
use super::extensions::{Extension, RecordExtras};
use super::field_checks::exact;
use super::fields::{IdentityDoc, IdentityRecordFields, NetworkId, RecordSignature, Signed};
use super::limits::{
    ACCOUNT_ID_BYTES, DEVICE_AUTH_PUBLIC_KEY_BYTES, IDENTITY_PQ_PUBLIC_KEY_BYTES,
    IDENTITY_PUBLIC_KEY_BYTES, IMAGE_SHA256_BYTES, MAX_DEVICE_ID, MAX_RECORD_BYTES,
};
use super::profile_fields::{ImageFormat, ImageReference, Profile, Thumbnail};
use super::wire;

impl Signed<IdentityDoc> {
    /// Encodes after validating.
    ///
    /// # Errors
    ///
    /// The first structural rule the values break.
    pub fn encode(&self) -> Result<Vec<u8>, RecordEncodingError> {
        self.fields.validate()?;
        Ok(identity_doc_to_wire(self).encode_to_vec())
    }

    /// Decodes untrusted bytes: size, protobuf, fields, canonical form.
    ///
    /// # Errors
    ///
    /// The first check that fails.
    pub fn decode(bytes: &[u8]) -> Result<Self, RecordEncodingError> {
        decode_canonical(bytes, identity_doc_from_wire, identity_doc_to_wire)
    }
}

impl Signed<DeviceList> {
    /// Encodes after validating.
    ///
    /// # Errors
    ///
    /// The first structural rule the values break.
    pub fn encode(&self) -> Result<Vec<u8>, RecordEncodingError> {
        self.fields.validate()?;
        Ok(device_list_to_wire(self).encode_to_vec())
    }

    /// Decodes untrusted bytes: size, protobuf, fields, canonical form.
    ///
    /// # Errors
    ///
    /// The first check that fails.
    pub fn decode(bytes: &[u8]) -> Result<Self, RecordEncodingError> {
        decode_canonical(bytes, device_list_from_wire, device_list_to_wire)
    }
}

impl Signed<Profile> {
    /// Encodes after validating.
    ///
    /// # Errors
    ///
    /// The first structural rule the values break.
    pub fn encode(&self) -> Result<Vec<u8>, RecordEncodingError> {
        self.fields.validate()?;
        Ok(profile_to_wire(self).encode_to_vec())
    }

    /// Decodes untrusted bytes: size, protobuf, fields, canonical form.
    ///
    /// # Errors
    ///
    /// The first check that fails.
    pub fn decode(bytes: &[u8]) -> Result<Self, RecordEncodingError> {
        decode_canonical(bytes, profile_from_wire, profile_to_wire)
    }
}

/// The generated message of a record, with the one field the decoder reads
/// before the values are converted.
trait WireRecord: prost::Message + Default {
    /// The received `format`.
    fn format(&self) -> u32;
}

impl WireRecord for wire::IdentityDoc {
    fn format(&self) -> u32 {
        self.format
    }
}

impl WireRecord for wire::DeviceList {
    fn format(&self) -> u32 {
        self.format
    }
}

impl WireRecord for wire::Profile {
    fn format(&self) -> u32 {
        self.format
    }
}

/// The decoding steps shared by the three records (spec §3.10.1 steps 1 to
/// 3): the format is refused right after the canonical check, before any
/// structural rule. Last, the decoded values must encode back to exactly
/// `bytes`, so no conversion from the message can give one value two
/// encodings.
fn decode_canonical<F: IdentityRecordFields + EntryCounted, W: WireRecord>(
    bytes: &[u8],
    from_wire: fn(W) -> Result<Signed<F>, RecordEncodingError>,
    to_wire: fn(&Signed<F>) -> W,
) -> Result<Signed<F>, RecordEncodingError> {
    if bytes.len() > MAX_RECORD_BYTES {
        return Err(RecordEncodingError::TooLarge {
            len: bytes.len(),
            max: MAX_RECORD_BYTES,
        });
    }
    check_entry_counts(F::FIELDS, bytes)?;
    let message = W::decode(bytes).map_err(|_| RecordEncodingError::Malformed)?;
    if message.encode_to_vec() != bytes {
        return Err(RecordEncodingError::NotCanonical);
    }
    if message.format() != RECORD_FORMAT {
        return Err(RecordEncodingError::UnknownFormat(message.format()));
    }
    let signed = from_wire(message)?;
    signed.fields.validate()?;
    if to_wire(&signed).encode_to_vec() != bytes {
        return Err(RecordEncodingError::NotCanonical);
    }
    Ok(signed)
}

/// The extras of a record as the generated messages carry them.
fn extras_to_wire(extras: &RecordExtras) -> (Vec<u32>, Vec<wire::Extension>) {
    let extensions = extras
        .extensions()
        .iter()
        .map(|extension| wire::Extension {
            r#type: extension.extension_type(),
            critical: extension.is_critical(),
            value: extension.value().to_vec(),
        })
        .collect();
    (extras.capabilities().to_vec(), extensions)
}

/// The extras of a received record, through the same two constructors a
/// writer uses (kind-free rules; the critical rule is `validate`'s).
fn extras_from_wire(
    capabilities: Vec<u32>,
    extensions: Vec<wire::Extension>,
) -> Result<RecordExtras, RecordEncodingError> {
    let extensions = extensions
        .into_iter()
        .map(|extension| Extension::new(extension.r#type, extension.critical, extension.value))
        .collect::<Result<Vec<_>, _>>()?;
    RecordExtras::new(capabilities, extensions)
}

fn identity_doc_to_wire(signed: &Signed<IdentityDoc>) -> wire::IdentityDoc {
    let record = &signed.fields;
    let (capabilities, extensions) = extras_to_wire(&record.extras);
    wire::IdentityDoc {
        account_id: record.account_id.to_vec(),
        version: record.version,
        identity_public_key: record.identity_public_key.to_vec(),
        identity_pq_public_key: record.identity_pq_public_key.to_vec(),
        network_ids: record
            .network_ids
            .iter()
            .map(|network_id| network_id.as_bytes().to_vec())
            .collect(),
        classical_signature: signed.signature.classical().to_vec(),
        post_quantum_signature: signed.signature.post_quantum().to_vec(),
        format: RECORD_FORMAT,
        capabilities,
        extensions,
    }
}

fn identity_doc_from_wire(
    message: wire::IdentityDoc,
) -> Result<Signed<IdentityDoc>, RecordEncodingError> {
    let network_ids = message
        .network_ids
        .into_iter()
        .map(NetworkId::new)
        .collect::<Result<Vec<_>, _>>()?;
    let fields = IdentityDoc {
        account_id: account_id(&message.account_id)?,
        version: message.version,
        identity_public_key: exact::<IDENTITY_PUBLIC_KEY_BYTES>(
            &message.identity_public_key,
            RecordField::IdentityPublicKey,
        )?,
        identity_pq_public_key: Box::new(exact::<IDENTITY_PQ_PUBLIC_KEY_BYTES>(
            &message.identity_pq_public_key,
            RecordField::IdentityPqPublicKey,
        )?),
        network_ids,
        extras: extras_from_wire(message.capabilities, message.extensions)?,
    };
    let signature = RecordSignature::from_slices(
        &message.classical_signature,
        &message.post_quantum_signature,
    )?;
    Ok(Signed { fields, signature })
}

fn device_list_to_wire(signed: &Signed<DeviceList>) -> wire::DeviceList {
    let record = &signed.fields;
    let (capabilities, extensions) = extras_to_wire(&record.extras);
    wire::DeviceList {
        account_id: record.account_id.to_vec(),
        version: record.version,
        devices: record.devices.iter().map(device_entry_to_wire).collect(),
        classical_signature: signed.signature.classical().to_vec(),
        post_quantum_signature: signed.signature.post_quantum().to_vec(),
        format: RECORD_FORMAT,
        capabilities,
        extensions,
        floor: record.floor,
        compacted_count: record.compacted_count,
    }
}

fn device_entry_to_wire(entry: &DeviceEntry) -> wire::DeviceEntry {
    wire::DeviceEntry {
        auth_public_key: entry.auth_public_key.to_vec(),
        device_id: u32::from(entry.device_id),
        revoked: entry.state == DeviceState::Revoked,
        added_at: entry.added_at,
    }
}

fn device_list_from_wire(
    message: wire::DeviceList,
) -> Result<Signed<DeviceList>, RecordEncodingError> {
    let devices = message
        .devices
        .iter()
        .map(device_entry_from_wire)
        .collect::<Result<Vec<_>, _>>()?;
    let fields = DeviceList {
        account_id: account_id(&message.account_id)?,
        version: message.version,
        floor: message.floor,
        compacted_count: message.compacted_count,
        devices,
        extras: extras_from_wire(message.capabilities, message.extensions)?,
    };
    let signature = RecordSignature::from_slices(
        &message.classical_signature,
        &message.post_quantum_signature,
    )?;
    Ok(Signed { fields, signature })
}

fn device_entry_from_wire(entry: &wire::DeviceEntry) -> Result<DeviceEntry, RecordEncodingError> {
    let device_id = u8::try_from(entry.device_id)
        .ok()
        .filter(|id| (1..=MAX_DEVICE_ID).contains(id))
        .ok_or(RecordEncodingError::InvalidDeviceId(entry.device_id))?;
    Ok(DeviceEntry {
        auth_public_key: exact::<DEVICE_AUTH_PUBLIC_KEY_BYTES>(
            &entry.auth_public_key,
            RecordField::DeviceAuthPublicKey,
        )?,
        device_id,
        state: if entry.revoked {
            DeviceState::Revoked
        } else {
            DeviceState::Listed
        },
        added_at: entry.added_at,
    })
}

fn profile_to_wire(signed: &Signed<Profile>) -> wire::Profile {
    let record = &signed.fields;
    let (capabilities, extensions) = extras_to_wire(&record.extras);
    wire::Profile {
        account_id: record.account_id.to_vec(),
        version: record.version,
        display_name: record.display_name.clone(),
        bio: record.bio.clone(),
        avatar_thumbnail: record.avatar_thumbnail.as_ref().map(thumbnail_to_wire),
        banner_thumbnail: record.banner_thumbnail.as_ref().map(thumbnail_to_wire),
        avatar_original: record.avatar_original.as_ref().map(reference_to_wire),
        banner_original: record.banner_original.as_ref().map(reference_to_wire),
        classical_signature: signed.signature.classical().to_vec(),
        post_quantum_signature: signed.signature.post_quantum().to_vec(),
        format: RECORD_FORMAT,
        capabilities,
        extensions,
    }
}

fn thumbnail_to_wire(thumbnail: &Thumbnail) -> wire::Thumbnail {
    wire::Thumbnail {
        format: i32::from(image_format_to_wire(thumbnail.format)),
        width: u32::from(thumbnail.width),
        height: u32::from(thumbnail.height),
        image: thumbnail.image.clone(),
    }
}

fn reference_to_wire(reference: &ImageReference) -> wire::ImageReference {
    wire::ImageReference {
        format: i32::from(image_format_to_wire(reference.format)),
        sha256: reference.sha256.to_vec(),
        byte_length: reference.byte_length,
        width: u32::from(reference.width),
        height: u32::from(reference.height),
    }
}

fn profile_from_wire(message: wire::Profile) -> Result<Signed<Profile>, RecordEncodingError> {
    let fields = Profile {
        account_id: account_id(&message.account_id)?,
        version: message.version,
        display_name: message.display_name,
        bio: message.bio,
        avatar_thumbnail: message
            .avatar_thumbnail
            .map(|thumbnail| thumbnail_from_wire(thumbnail, RecordField::AvatarThumbnail))
            .transpose()?,
        banner_thumbnail: message
            .banner_thumbnail
            .map(|thumbnail| thumbnail_from_wire(thumbnail, RecordField::BannerThumbnail))
            .transpose()?,
        avatar_original: message
            .avatar_original
            .map(|reference| reference_from_wire(&reference, RecordField::AvatarOriginal))
            .transpose()?,
        banner_original: message
            .banner_original
            .map(|reference| reference_from_wire(&reference, RecordField::BannerOriginal))
            .transpose()?,
        extras: extras_from_wire(message.capabilities, message.extensions)?,
    };
    let signature = RecordSignature::from_slices(
        &message.classical_signature,
        &message.post_quantum_signature,
    )?;
    Ok(Signed { fields, signature })
}

fn thumbnail_from_wire(
    thumbnail: wire::Thumbnail,
    field: RecordField,
) -> Result<Thumbnail, RecordEncodingError> {
    let (width, height) = dimensions(thumbnail.width, thumbnail.height, field)?;
    Ok(Thumbnail {
        format: image_format_from_wire(thumbnail.format, field)?,
        width,
        height,
        image: thumbnail.image,
    })
}

fn reference_from_wire(
    reference: &wire::ImageReference,
    field: RecordField,
) -> Result<ImageReference, RecordEncodingError> {
    let (width, height) = dimensions(reference.width, reference.height, field)?;
    Ok(ImageReference {
        format: image_format_from_wire(reference.format, field)?,
        sha256: exact::<IMAGE_SHA256_BYTES>(&reference.sha256, RecordField::ImageSha256)?,
        byte_length: reference.byte_length,
        width,
        height,
    })
}

/// Declared dimensions from the wire; each fits 16 bits or is refused.
fn dimensions(
    width: u32,
    height: u32,
    field: RecordField,
) -> Result<(u16, u16), RecordEncodingError> {
    let invalid = RecordEncodingError::InvalidDimensions {
        field,
        width,
        height,
    };
    Ok((
        u16::try_from(width).map_err(|_| invalid)?,
        u16::try_from(height).map_err(|_| invalid)?,
    ))
}

const fn image_format_to_wire(format: ImageFormat) -> wire::ImageFormat {
    match format {
        ImageFormat::Png => wire::ImageFormat::Png,
        ImageFormat::Jpeg => wire::ImageFormat::Jpeg,
        ImageFormat::Webp => wire::ImageFormat::Webp,
    }
}

/// A format inside a present image: one of the closed list, never
/// `UNSPECIFIED`.
fn image_format_from_wire(
    value: i32,
    field: RecordField,
) -> Result<ImageFormat, RecordEncodingError> {
    let invalid = RecordEncodingError::InvalidImageFormat {
        field,
        format: value,
    };
    match wire::ImageFormat::try_from(value).map_err(|_| invalid)? {
        wire::ImageFormat::Unspecified => Err(invalid),
        wire::ImageFormat::Png => Ok(ImageFormat::Png),
        wire::ImageFormat::Jpeg => Ok(ImageFormat::Jpeg),
        wire::ImageFormat::Webp => Ok(ImageFormat::Webp),
    }
}

fn account_id(bytes: &[u8]) -> Result<[u8; ACCOUNT_ID_BYTES], RecordEncodingError> {
    exact::<ACCOUNT_ID_BYTES>(bytes, RecordField::AccountId)
}
