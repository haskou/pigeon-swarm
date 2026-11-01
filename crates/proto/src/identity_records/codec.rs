// SPDX-License-Identifier: AGPL-3.0-only
//! Protobuf encoding and decoding of the signed records.
//!
//! Decoding: size cap, then the entry counts of the repeated fields, then
//! protobuf, then exact field lengths and the structural rules, then the
//! canonical check (the decoded values must re-encode to exactly the input).
//! Encoding validates first, so a sender can never produce a record its peer
//! would refuse.

use prost::Message as _;

use super::device_fields::{DeviceEntry, DeviceList, DeviceState};
use super::entry_count::{EntryCounted, check_entry_counts};
use super::error::{RecordEncodingError, RecordField};
use super::fields::{IdentityDoc, IdentityRecordFields, NetworkId, RecordSignature, Signed, exact};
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
        decode_canonical(bytes, identity_doc_from_wire, |signed| {
            identity_doc_to_wire(signed).encode_to_vec()
        })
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
        decode_canonical(bytes, device_list_from_wire, |signed| {
            device_list_to_wire(signed).encode_to_vec()
        })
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
        decode_canonical(bytes, profile_from_wire, |signed| {
            profile_to_wire(signed).encode_to_vec()
        })
    }
}

/// The decoding steps shared by the three records.
fn decode_canonical<F: IdentityRecordFields + EntryCounted>(
    bytes: &[u8],
    from_wire: fn(&[u8]) -> Result<Signed<F>, RecordEncodingError>,
    to_wire: fn(&Signed<F>) -> Vec<u8>,
) -> Result<Signed<F>, RecordEncodingError> {
    if bytes.len() > MAX_RECORD_BYTES {
        return Err(RecordEncodingError::TooLarge {
            len: bytes.len(),
            max: MAX_RECORD_BYTES,
        });
    }
    if let Some(list) = F::COUNTED {
        check_entry_counts(list, bytes)?;
    }
    let signed = from_wire(bytes)?;
    signed.fields.validate()?;
    if to_wire(&signed) != bytes {
        return Err(RecordEncodingError::NotCanonical);
    }
    Ok(signed)
}

fn identity_doc_to_wire(signed: &Signed<IdentityDoc>) -> wire::IdentityDoc {
    let record = &signed.fields;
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
    }
}

fn identity_doc_from_wire(bytes: &[u8]) -> Result<Signed<IdentityDoc>, RecordEncodingError> {
    let message = wire::IdentityDoc::decode(bytes).map_err(|_| RecordEncodingError::Malformed)?;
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
    };
    let signature = RecordSignature::from_slices(
        &message.classical_signature,
        &message.post_quantum_signature,
    )?;
    Ok(Signed { fields, signature })
}

fn device_list_to_wire(signed: &Signed<DeviceList>) -> wire::DeviceList {
    let record = &signed.fields;
    wire::DeviceList {
        account_id: record.account_id.to_vec(),
        version: record.version,
        devices: record.devices.iter().map(device_entry_to_wire).collect(),
        classical_signature: signed.signature.classical().to_vec(),
        post_quantum_signature: signed.signature.post_quantum().to_vec(),
    }
}

fn device_entry_to_wire(entry: &DeviceEntry) -> wire::DeviceEntry {
    wire::DeviceEntry {
        auth_public_key: entry.auth_public_key.to_vec(),
        device_id: u32::from(entry.device_id),
        revoked: entry.state == DeviceState::Revoked,
    }
}

fn device_list_from_wire(bytes: &[u8]) -> Result<Signed<DeviceList>, RecordEncodingError> {
    let message = wire::DeviceList::decode(bytes).map_err(|_| RecordEncodingError::Malformed)?;
    let devices = message
        .devices
        .iter()
        .map(device_entry_from_wire)
        .collect::<Result<Vec<_>, _>>()?;
    let fields = DeviceList {
        account_id: account_id(&message.account_id)?,
        version: message.version,
        devices,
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
    })
}

fn profile_to_wire(signed: &Signed<Profile>) -> wire::Profile {
    let record = &signed.fields;
    wire::Profile {
        account_id: record.account_id.to_vec(),
        version: record.version,
        display_name: record.display_name.clone(),
        avatar_thumbnail: record.avatar_thumbnail.as_ref().map(thumbnail_to_wire),
        banner_thumbnail: record.banner_thumbnail.as_ref().map(thumbnail_to_wire),
        avatar_original: record.avatar_original.as_ref().map(reference_to_wire),
        banner_original: record.banner_original.as_ref().map(reference_to_wire),
        classical_signature: signed.signature.classical().to_vec(),
        post_quantum_signature: signed.signature.post_quantum().to_vec(),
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

fn profile_from_wire(bytes: &[u8]) -> Result<Signed<Profile>, RecordEncodingError> {
    let message = wire::Profile::decode(bytes).map_err(|_| RecordEncodingError::Malformed)?;
    let fields = Profile {
        account_id: account_id(&message.account_id)?,
        version: message.version,
        display_name: message.display_name,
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
