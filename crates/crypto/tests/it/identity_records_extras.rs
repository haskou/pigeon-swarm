// SPDX-License-Identifier: AGPL-3.0-only
//! The capabilities and extensions of the identity records with real `XEdDSA`
//! and ML-DSA-87 signatures from the test mother seeds (spec §3.10.1 and
//! §3.10.3, ADR 0011 §2.2): both signatures cover them; an unknown critical
//! extension is refused on every verifying path before any key check, hash or
//! signature (counted with `pigeon_crypto::work_count`); a writer carries the
//! unknown extras of the record it replaces.
//!
//! A record the writer API cannot make (one that a newer device published, or
//! one with a critical extension) is signed here with `dual_sign` over the
//! record's own signed message, its extension tail written out by hand from
//! ADR 0011 §2.2; the controls show such a record verifies when nothing else
//! is wrong with it.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup is a test
// failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::{DeviceAuthKey, DeviceAuthPublicKey};
use pigeon_crypto::dual_signature::dual_sign;
use pigeon_crypto::error::RecordError;
use pigeon_crypto::identity::IdentityPrivateKey;
use pigeon_crypto::identity_pq::IdentityPqKey;
use pigeon_crypto::identity_records::device_join::{AcceptOutcome, DeviceListJoin, StaleOutcome};
use pigeon_crypto::identity_records::device_list::{
    DeviceSet, DeviceStatus, StaleListOutcome, VerifiedDeviceList,
};
use pigeon_crypto::identity_records::identity_doc::{VerifiedIdentityDoc, account_of_doc};
use pigeon_crypto::identity_records::profile::{ProfileContent, VerifiedProfile};
use pigeon_crypto::identity_records::{AccountKeys, RecordSigner};
use pigeon_crypto::mothers;
use pigeon_crypto::seed::Seed;
use pigeon_crypto::work_count::{self, NO_WORK, WorkCounts};
use pigeon_proto::identity_records::{
    DeviceList, Extension, IdentityDoc, IdentityRecordFields, NetworkId, Profile,
    RETIRED_DEVICE_LIST_DOMAIN, RETIRED_IDENTITY_DOC_DOMAIN, RETIRED_PROFILE_DOMAIN,
    RecordEncodingError, RecordExtras, RecordSignature, Signed,
};

/// An extension type that no registry knows (the registries are empty); one
/// byte as a protobuf varint.
const UNKNOWN_TYPE: u8 = 5;
/// The value of that extension.
const VALUE: &[u8] = b"newer device";

/// An account with its two identity keys, derived from a mother seed.
struct Account {
    identity: IdentityPrivateKey,
    identity_pq: IdentityPqKey,
}

impl Account {
    fn of(seed: &Seed) -> Self {
        Self {
            identity: seed.identity().expect("identity"),
            identity_pq: seed.identity_pq().expect("pq identity"),
        }
    }

    fn alice() -> Self {
        Self::of(&mothers::seed_a().expect("mother seed"))
    }

    fn bob() -> Self {
        Self::of(&mothers::seed_b().expect("mother seed"))
    }

    fn signer(&self) -> RecordSigner<'_> {
        RecordSigner::new(&self.identity, &self.identity_pq).expect("the pair of one seed")
    }

    fn keys(&self) -> AccountKeys {
        self.signer().keys().clone()
    }
}

/// The three record kinds; every rule below holds for each of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    IdentityDoc,
    DeviceList,
    Profile,
}

const KINDS: [Kind; 3] = [Kind::IdentityDoc, Kind::DeviceList, Kind::Profile];

impl Kind {
    /// Field number of `format`; `capabilities` and `extensions` follow it
    /// (`identity.proto`, after the signature fields).
    const fn format_field(self) -> u8 {
        match self {
            Self::IdentityDoc => 8,
            Self::DeviceList => 6,
            Self::Profile => 10,
        }
    }

    const fn format_tag(self) -> u8 {
        self.format_field() << 3
    }

    const fn extensions_tag(self) -> u8 {
        ((self.format_field() + 2) << 3) | 2
    }

    fn retired_domain(self) -> &'static [u8] {
        match self {
            Self::IdentityDoc => RETIRED_IDENTITY_DOC_DOMAIN,
            Self::DeviceList => RETIRED_DEVICE_LIST_DOMAIN,
            Self::Profile => RETIRED_PROFILE_DOMAIN,
        }
    }

    /// The account's record of this kind at `version` with `extras`, both
    /// signatures over its signed message under `domain` (the record's own
    /// domain unless a test says otherwise).
    fn signed_with(
        self,
        account: &Account,
        version: u64,
        extras: RecordExtras,
        domain: Option<&[u8]>,
    ) -> Vec<u8> {
        let encoded = match self {
            Self::IdentityDoc => {
                let fields = IdentityDoc {
                    extras,
                    ..identity_doc_fields(account, version)
                };
                let signature = signature_over(account, &fields, domain, None);
                Signed { fields, signature }.encode()
            }
            Self::DeviceList => {
                let fields = DeviceList {
                    extras,
                    ..device_list_fields(account, version, &devices())
                };
                let signature = signature_over(account, &fields, domain, None);
                Signed { fields, signature }.encode()
            }
            Self::Profile => {
                let fields = Profile {
                    extras,
                    ..profile_fields(account, version)
                };
                let signature = signature_over(account, &fields, domain, None);
                Signed { fields, signature }.encode()
            }
        };
        encoded.expect("encodes")
    }

    /// The account's record of this kind at `version` with one unknown
    /// extension: `critical_signed` is its flag in the signed bytes,
    /// `critical_on_wire` its flag in the protobuf field.
    fn with_extension(
        self,
        account: &Account,
        version: u64,
        critical_signed: bool,
        critical_on_wire: bool,
    ) -> Vec<u8> {
        let extension = Some((UNKNOWN_TYPE, critical_signed));
        let encoded = match self {
            Self::IdentityDoc => {
                let fields = identity_doc_fields(account, version);
                let signature = signature_over(account, &fields, None, extension);
                Signed { fields, signature }.encode()
            }
            Self::DeviceList => {
                return list_with_extension(
                    account,
                    version,
                    &devices(),
                    critical_signed,
                    critical_on_wire,
                );
            }
            Self::Profile => {
                let fields = profile_fields(account, version);
                let signature = signature_over(account, &fields, None, extension);
                Signed { fields, signature }.encode()
            }
        };
        let mut bytes = encoded.expect("encodes");
        bytes.extend(extension_field(self, critical_on_wire));
        bytes
    }

    /// Verifies `bytes` as a contact of `keys`' account with nothing held;
    /// the verified extras.
    fn verify(self, bytes: &[u8], keys: &AccountKeys) -> Result<RecordExtras, RecordError> {
        match self {
            Self::IdentityDoc => VerifiedIdentityDoc::verify(bytes, keys.account_id(), None, None)
                .map(|doc| doc.extras().clone()),
            Self::DeviceList => {
                VerifiedDeviceList::verify(bytes, keys, None).map(|list| list.extras().clone())
            }
            Self::Profile => {
                VerifiedProfile::verify(bytes, keys, None).map(|profile| profile.extras().clone())
            }
        }
    }

    /// `bytes` decoded, with its extras replaced by `extras` and its
    /// signatures kept.
    fn with_extras_changed(self, bytes: &[u8], extras: RecordExtras) -> Vec<u8> {
        let encoded = match self {
            Self::IdentityDoc => {
                let mut signed = Signed::<IdentityDoc>::decode(bytes).expect("decodes");
                signed.fields.extras = extras;
                signed.encode()
            }
            Self::DeviceList => {
                let mut signed = Signed::<DeviceList>::decode(bytes).expect("decodes");
                signed.fields.extras = extras;
                signed.encode()
            }
            Self::Profile => {
                let mut signed = Signed::<Profile>::decode(bytes).expect("decodes");
                signed.fields.extras = extras;
                signed.encode()
            }
        };
        encoded.expect("encodes")
    }

    /// `bytes` with its ML-DSA-87 signature taken from `donor`.
    fn with_post_quantum_of(self, bytes: &[u8], donor: &[u8]) -> Vec<u8> {
        fn spliced(signature: &RecordSignature, donor: &RecordSignature) -> RecordSignature {
            RecordSignature::new(*signature.classical(), Box::new(*donor.post_quantum()))
        }
        let encoded = match self {
            Self::IdentityDoc => {
                let mut signed = Signed::<IdentityDoc>::decode(bytes).expect("decodes");
                let donor = Signed::<IdentityDoc>::decode(donor).expect("decodes");
                signed.signature = spliced(&signed.signature, &donor.signature);
                signed.encode()
            }
            Self::DeviceList => {
                let mut signed = Signed::<DeviceList>::decode(bytes).expect("decodes");
                let donor = Signed::<DeviceList>::decode(donor).expect("decodes");
                signed.signature = spliced(&signed.signature, &donor.signature);
                signed.encode()
            }
            Self::Profile => {
                let mut signed = Signed::<Profile>::decode(bytes).expect("decodes");
                let donor = Signed::<Profile>::decode(donor).expect("decodes");
                signed.signature = spliced(&signed.signature, &donor.signature);
                signed.encode()
            }
        };
        encoded.expect("encodes")
    }
}

/// Both signatures of `account` over the signed message of `fields`, under
/// `domain` (default: the record's own), with one more extension of
/// `(type, critical)` written by hand after `fields`' own extras.
fn signature_over<F: IdentityRecordFields>(
    account: &Account,
    fields: &F,
    domain: Option<&[u8]>,
    extension: Option<(u8, bool)>,
) -> RecordSignature {
    let message = fields.signed_message().expect("valid values");
    let mut layout = message[F::DOMAIN.len()..].to_vec();
    if let Some((extension_type, critical)) = extension {
        // The tail ends with the extension count (ADR 0011 §2.2); the base
        // values carry none, so one extension follows a count of 1.
        assert_eq!(layout.pop(), Some(0), "the base values carry no extension");
        layout.push(1);
        layout.extend_from_slice(&u32::from(extension_type).to_be_bytes());
        layout.push(u8::from(critical));
        layout.extend_from_slice(&u16::try_from(VALUE.len()).expect("short").to_be_bytes());
        layout.extend_from_slice(VALUE);
    }
    let signature = dual_sign(
        &account.identity,
        &account.identity_pq,
        domain.unwrap_or(F::DOMAIN),
        &layout,
    )
    .expect("signs");
    RecordSignature::new(*signature.classical(), Box::new(*signature.post_quantum()))
}

/// The protobuf `extensions` field of the one hand-written extension:
/// `type`, the `critical` flag when set, and `value`.
fn extension_field(kind: Kind, critical: bool) -> Vec<u8> {
    let mut body = vec![0x08, UNKNOWN_TYPE];
    if critical {
        body.extend_from_slice(&[0x10, 0x01]);
    }
    body.push(0x1a);
    body.push(u8::try_from(VALUE.len()).expect("short"));
    body.extend_from_slice(VALUE);
    let mut field = vec![
        kind.extensions_tag(),
        u8::try_from(body.len()).expect("short"),
    ];
    field.extend(body);
    field
}

/// A `DeviceList` of `account` at `version` listing `devices`, with the one
/// hand-written extension.
fn list_with_extension(
    account: &Account,
    version: u64,
    devices: &DeviceSet,
    critical_signed: bool,
    critical_on_wire: bool,
) -> Vec<u8> {
    let fields = device_list_fields(account, version, devices);
    let signature = signature_over(
        account,
        &fields,
        None,
        Some((UNKNOWN_TYPE, critical_signed)),
    );
    let mut bytes = Signed { fields, signature }.encode().expect("encodes");
    bytes.extend(extension_field(Kind::DeviceList, critical_on_wire));
    bytes
}

/// A `DeviceList` of `account` at `version` listing `devices`, with `extras`.
fn list_with_extras(
    account: &Account,
    version: u64,
    devices: &DeviceSet,
    extras: RecordExtras,
) -> Vec<u8> {
    let fields = DeviceList {
        extras,
        ..device_list_fields(account, version, devices)
    };
    let signature = signature_over(account, &fields, None, None);
    Signed { fields, signature }.encode().expect("encodes")
}

fn identity_doc_fields(account: &Account, version: u64) -> IdentityDoc {
    let bytes = account
        .signer()
        .identity_doc(version, networks(), None)
        .expect("signs");
    Signed::<IdentityDoc>::decode(&bytes)
        .expect("decodes")
        .fields
}

fn device_list_fields(account: &Account, version: u64, devices: &DeviceSet) -> DeviceList {
    let bytes = account
        .signer()
        .device_list(version, devices, &[])
        .expect("signs");
    Signed::<DeviceList>::decode(&bytes)
        .expect("decodes")
        .fields
}

fn profile_fields(account: &Account, version: u64) -> Profile {
    let bytes = account
        .signer()
        .profile(version, named("Alice"), None)
        .expect("signs");
    Signed::<Profile>::decode(&bytes).expect("decodes").fields
}

fn networks() -> Vec<NetworkId> {
    vec![NetworkId::new(b"public".to_vec()).expect("valid")]
}

fn named(display_name: &str) -> ProfileContent {
    ProfileContent {
        display_name: display_name.to_owned(),
        ..ProfileContent::default()
    }
}

fn new_key() -> DeviceAuthPublicKey {
    DeviceAuthKey::generate_for_tests()
        .expect("key")
        .public_key()
        .expect("public")
}

fn id(number: u8) -> DeviceId {
    DeviceId::new(number).expect("valid id")
}

/// A set built by the owner's own operations: each `(id, key, revoked)` is
/// added and, if revoked, revoked at once.
fn set_of(entries: &[(u8, DeviceAuthPublicKey, bool)]) -> DeviceSet {
    let mut set = DeviceSet::new();
    for (number, key, revoked) in entries {
        set.add(id(*number), *key).expect("free id");
        if *revoked {
            set.revoke(key).expect("listed");
        }
    }
    set
}

/// One device whose key is fixed (the identity public key of mother seed C),
/// so two records of one test differ only where the test changes them.
fn devices() -> DeviceSet {
    let seed = mothers::seed_c().expect("mother seed");
    let public = seed
        .identity()
        .expect("identity")
        .public_key()
        .expect("public");
    let key = DeviceAuthPublicKey::from_serialized(&public.serialize()).expect("canonical");
    set_of(&[(1, key, false)])
}

fn extension(extension_type: u32, value: &[u8]) -> Extension {
    Extension::new(extension_type, false, value.to_vec()).expect("valid extension")
}

/// Unknown capabilities and unknown non-critical extensions, as a newer
/// device of the account publishes them.
fn sample_extras() -> RecordExtras {
    RecordExtras::new(
        vec![3, 70_000],
        vec![extension(5, b"op\x00\xff"), extension(9, b"")],
    )
    .expect("valid extras")
}

fn capabilities_only(ids: &[u32]) -> RecordExtras {
    RecordExtras::new(ids.to_vec(), Vec::new()).expect("valid extras")
}

/// Runs `step` with the work counts of this thread reset; its result and the
/// work it did.
fn counted<T>(step: impl FnOnce() -> T) -> (T, WorkCounts) {
    work_count::reset();
    let result = step();
    (result, work_count::take())
}

fn refused_critical<T>() -> Result<T, RecordError> {
    Err(RecordError::Encoding(
        RecordEncodingError::UnknownCriticalExtension(u32::from(UNKNOWN_TYPE)),
    ))
}

/// The devices of the stale and `CONFLICT` scenarios (ADR 0014 section 2.4.1).
struct Devices {
    laptop: DeviceAuthPublicKey,
    phone: DeviceAuthPublicKey,
    tablet: DeviceAuthPublicKey,
}

impl Devices {
    fn new() -> Self {
        Self {
            laptop: new_key(),
            phone: new_key(),
            tablet: new_key(),
        }
    }

    /// From an owner device that never saw the phone's revocation.
    fn phone_listed(&self) -> DeviceSet {
        set_of(&[(1, self.laptop, false), (2, self.phone, false)])
    }

    /// The phone revoked and the tablet added.
    fn phone_revoked(&self) -> DeviceSet {
        set_of(&[
            (1, self.laptop, false),
            (2, self.phone, true),
            (3, self.tablet, false),
        ])
    }

    /// The phone listed again (a revival) and the tablet revoked (new).
    fn phone_revived_tablet_revoked(&self) -> DeviceSet {
        set_of(&[
            (1, self.laptop, false),
            (2, self.phone, false),
            (3, self.tablet, true),
        ])
    }
}

fn verified_list(account: &Account, version: u64, devices: &DeviceSet) -> VerifiedDeviceList {
    let bytes = account
        .signer()
        .device_list(version, devices, &[])
        .expect("signs");
    VerifiedDeviceList::verify(&bytes, &account.keys(), None).expect("verifies")
}

fn node_join(account: &Account, version: u64, devices: &DeviceSet) -> DeviceListJoin {
    let bytes = account
        .signer()
        .device_list(version, devices, &[])
        .expect("signs");
    match DeviceListJoin::accept(&bytes, &account.keys(), None).expect("verifies") {
        AcceptOutcome::Accepted(join) => join,
        other => panic!("a first list is accepted, got {other:?}"),
    }
}

// ------------------------------------------------------------ signatures cover the extras

#[test]
fn every_record_verifies_with_unknown_extras_and_returns_them_byte_exact() {
    let alice = Account::alice();
    let keys = alice.keys();
    for kind in KINDS {
        let bytes = kind.signed_with(&alice, 1, sample_extras(), None);
        assert_eq!(kind.verify(&bytes, &keys), Ok(sample_extras()), "{kind:?}");
        assert_eq!(
            kind.with_extras_changed(&bytes, sample_extras()),
            bytes,
            "{kind:?}"
        );
    }
}

/// Each change keeps the record well formed, so only the signatures can
/// refuse it; `XEdDSA` is checked first and refuses it alone.
#[test]
fn changing_a_capability_an_extension_type_or_one_value_byte_fails_the_signatures() {
    let alice = Account::alice();
    let keys = alice.keys();
    let changed = [
        RecordExtras::new(vec![4, 70_000], sample_extras().extensions().to_vec()).expect("valid"),
        RecordExtras::new(vec![70_000], sample_extras().extensions().to_vec()).expect("valid"),
        RecordExtras::new(
            vec![3, 70_000],
            vec![extension(6, b"op\x00\xff"), extension(9, b"")],
        )
        .expect("valid"),
        RecordExtras::new(
            vec![3, 70_000],
            vec![extension(5, b"op\x00\xfe"), extension(9, b"")],
        )
        .expect("valid"),
        RecordExtras::new(
            vec![3, 70_000],
            vec![extension(5, b"op\x00\xff\x00"), extension(9, b"")],
        )
        .expect("valid"),
        RecordExtras::new(vec![3, 70_000], vec![extension(5, b"op\x00\xff")]).expect("valid"),
        RecordExtras::empty(),
    ];
    for kind in KINDS {
        let bytes = kind.signed_with(&alice, 1, sample_extras(), None);
        for extras in &changed {
            let tampered = kind.with_extras_changed(&bytes, extras.clone());
            let (result, work) = counted(|| kind.verify(&tampered, &keys));
            assert_eq!(
                result,
                Err(RecordError::InvalidSignature),
                "{kind:?} {extras:?}"
            );
            assert_eq!(work.classical_signature_checks, 1, "{kind:?}");
        }
    }
}

/// A record whose `XEdDSA` signature covers its extras, next to the ML-DSA-87
/// signature of the same record with one value byte changed: the classical
/// check passes and the post-quantum one refuses, so it covers the extras too.
#[test]
fn the_post_quantum_signature_covers_the_extras_too() {
    let alice = Account::alice();
    let keys = alice.keys();
    let other_value = RecordExtras::new(
        vec![3, 70_000],
        vec![extension(5, b"op\x00\xfe"), extension(9, b"")],
    )
    .expect("valid");
    for kind in KINDS {
        let bytes = kind.signed_with(&alice, 1, sample_extras(), None);
        let donor = kind.signed_with(&alice, 1, other_value.clone(), None);
        let spliced = kind.with_post_quantum_of(&bytes, &donor);
        let (result, work) = counted(|| kind.verify(&spliced, &keys));
        assert_eq!(result, Err(RecordError::InvalidSignature), "{kind:?}");
        assert_eq!(
            (
                work.classical_signature_checks,
                work.post_quantum_signature_checks
            ),
            (1, 1),
            "{kind:?}"
        );
    }
}

/// The format is the version of the domain (ADR 0011 §2.2): the layout
/// signed under the retired `.v1` string never verifies as a `.v2` record.
#[test]
fn a_record_signed_under_its_retired_v1_domain_never_verifies() {
    let alice = Account::alice();
    let keys = alice.keys();
    for kind in KINDS {
        let retired = kind.signed_with(
            &alice,
            1,
            RecordExtras::empty(),
            Some(kind.retired_domain()),
        );
        assert_eq!(
            kind.verify(&retired, &keys),
            Err(RecordError::InvalidSignature),
            "{kind:?}"
        );
        let current = kind.signed_with(&alice, 1, RecordExtras::empty(), None);
        assert_eq!(
            kind.verify(&current, &keys),
            Ok(RecordExtras::empty()),
            "{kind:?}"
        );
    }
}

#[test]
fn a_record_that_names_another_format_is_refused_before_any_work() {
    let alice = Account::alice();
    let keys = alice.keys();
    for kind in KINDS {
        let bytes = kind.signed_with(&alice, 1, RecordExtras::empty(), None);
        assert!(
            bytes.ends_with(&[kind.format_tag(), 0x02]),
            "{kind:?}: format is the last field"
        );
        for format in [1_u8, 3] {
            let mut other = bytes.clone();
            *other.last_mut().expect("non-empty") = format;
            let (result, work) = counted(|| kind.verify(&other, &keys));
            assert_eq!(
                result,
                Err(RecordError::Encoding(RecordEncodingError::UnknownFormat(
                    u32::from(format)
                ))),
                "{kind:?}"
            );
            assert_eq!(work, NO_WORK, "{kind:?}");
        }
    }
}

// ------------------------------------------------------------ critical extensions

#[test]
fn an_unknown_critical_extension_is_refused_before_any_key_check_hash_or_signature() {
    let alice = Account::alice();
    let keys = alice.keys();
    for kind in KINDS {
        let bytes = kind.with_extension(&alice, 1, true, true);
        let (result, work) = counted(|| kind.verify(&bytes, &keys));
        assert_eq!(result, refused_critical(), "{kind:?}");
        assert_eq!(work, NO_WORK, "{kind:?}");
    }
    let doc = Kind::IdentityDoc.with_extension(&alice, 1, true, true);
    let (result, work) = counted(|| account_of_doc(&doc));
    assert_eq!(result, refused_critical());
    assert_eq!(work, NO_WORK);
}

/// Control of the test above: the same hand-signed extension, not critical,
/// verifies and is returned.
#[test]
fn the_same_extension_signed_and_sent_as_non_critical_verifies() {
    let alice = Account::alice();
    let keys = alice.keys();
    let expected = RecordExtras::new(Vec::new(), vec![extension(u32::from(UNKNOWN_TYPE), VALUE)])
        .expect("valid");
    for kind in KINDS {
        let bytes = kind.with_extension(&alice, 1, false, false);
        assert_eq!(kind.verify(&bytes, &keys), Ok(expected.clone()), "{kind:?}");
    }
}

/// A relay that clears the critical flag, so a reader would ignore the
/// extension, breaks the signatures: the flag is in the signed bytes.
#[test]
fn clearing_the_critical_flag_of_a_signed_critical_extension_fails_the_signatures() {
    let alice = Account::alice();
    let keys = alice.keys();
    for kind in KINDS {
        let bytes = kind.with_extension(&alice, 1, true, false);
        assert_eq!(
            kind.verify(&bytes, &keys),
            Err(RecordError::InvalidSignature),
            "{kind:?}"
        );
    }
}

#[test]
fn setting_the_critical_flag_of_a_signed_extension_is_refused_before_any_work() {
    let alice = Account::alice();
    let keys = alice.keys();
    for kind in KINDS {
        let bytes = kind.with_extension(&alice, 1, false, true);
        let (result, work) = counted(|| kind.verify(&bytes, &keys));
        assert_eq!(result, refused_critical(), "{kind:?}");
        assert_eq!(work, NO_WORK, "{kind:?}");
    }
}

// ------------------------------------------------------------ stale and CONFLICT lists

/// Spec §3.10.1: a stale list the reader cannot read is not a list it may
/// learn revocations from. The control is the same list, not critical.
#[test]
fn a_stale_list_with_an_unknown_critical_extension_teaches_a_contact_nothing() {
    let alice = Account::alice();
    let keys = alice.keys();
    let devices = Devices::new();
    let held = verified_list(&alice, 6, &devices.phone_listed());

    let critical = list_with_extension(&alice, 4, &devices.phone_revoked(), true, true);
    let (result, work) = counted(|| VerifiedDeviceList::learn_from_stale(&critical, &keys, &held));
    assert_eq!(result, refused_critical());
    assert_eq!(work, NO_WORK);

    let non_critical = list_with_extension(&alice, 4, &devices.phone_revoked(), false, false);
    match VerifiedDeviceList::learn_from_stale(&non_critical, &keys, &held) {
        Ok(StaleListOutcome::Learned(learned)) => {
            assert_eq!(
                learned.devices().status(&devices.phone),
                Some(DeviceStatus::Revoked(id(2)))
            );
        }
        other => panic!("the non-critical list teaches the revocation, got {other:?}"),
    }
}

#[test]
fn a_newer_list_with_an_unknown_critical_extension_joins_nothing_for_a_contact() {
    let alice = Account::alice();
    let keys = alice.keys();
    let devices = Devices::new();
    let held = verified_list(&alice, 4, &devices.phone_listed());
    let critical = list_with_extension(&alice, 6, &devices.phone_revoked(), true, true);
    let (result, work) = counted(|| VerifiedDeviceList::verify(&critical, &keys, Some(&held)));
    assert_eq!(result.map(|list| list.version()), refused_critical());
    assert_eq!(work, NO_WORK);
}

#[test]
fn a_stale_list_with_an_unknown_critical_extension_teaches_a_node_nothing() {
    let alice = Account::alice();
    let keys = alice.keys();
    let devices = Devices::new();
    let current = node_join(&alice, 6, &devices.phone_listed());

    let critical = list_with_extension(&alice, 4, &devices.phone_revoked(), true, true);
    let (result, work) = counted(|| DeviceListJoin::learn_from_stale(&critical, &keys, &current));
    assert_eq!(result, refused_critical());
    assert_eq!(work, NO_WORK);

    let non_critical = list_with_extension(&alice, 4, &devices.phone_revoked(), false, false);
    match DeviceListJoin::learn_from_stale(&non_critical, &keys, &current) {
        Ok(StaleOutcome::Learned(learned)) => {
            assert_eq!(
                learned.devices().status(&devices.phone),
                Some(DeviceStatus::Revoked(id(2)))
            );
        }
        other => panic!("the non-critical list teaches the revocation, got {other:?}"),
    }
}

/// ADR 0014 section 2.4.1: a `CONFLICT` list teaches its new tombstones;
/// with an unknown critical extension it teaches none and costs no signature.
#[test]
fn a_conflict_list_with_an_unknown_critical_extension_teaches_a_node_nothing() {
    let alice = Account::alice();
    let keys = alice.keys();
    let devices = Devices::new();
    let current = node_join(&alice, 4, &devices.phone_revoked());

    let critical = list_with_extension(
        &alice,
        6,
        &devices.phone_revived_tablet_revoked(),
        true,
        true,
    );
    let (result, work) = counted(|| DeviceListJoin::accept(&critical, &keys, Some(&current)));
    assert_eq!(result, refused_critical());
    assert_eq!(work, NO_WORK);

    let non_critical = list_with_extension(
        &alice,
        6,
        &devices.phone_revived_tablet_revoked(),
        false,
        false,
    );
    match DeviceListJoin::accept(&non_critical, &keys, Some(&current)) {
        Ok(AcceptOutcome::ConflictLearned(learned)) => {
            assert_eq!(
                learned.devices().status(&devices.tablet),
                Some(DeviceStatus::Revoked(id(3)))
            );
        }
        other => {
            panic!("the non-critical list is a CONFLICT that teaches the tablet, got {other:?}")
        }
    }
}

// ------------------------------------------------------------ which extras a result carries

#[test]
fn a_joined_list_carries_the_received_extras_and_a_stale_lesson_keeps_the_held_ones() {
    let alice = Account::alice();
    let keys = alice.keys();
    let devices = Devices::new();

    let held_v4 = VerifiedDeviceList::verify(
        &list_with_extras(&alice, 4, &devices.phone_listed(), capabilities_only(&[3])),
        &keys,
        None,
    )
    .expect("verifies");
    let received_v6 =
        list_with_extras(&alice, 6, &devices.phone_revoked(), capabilities_only(&[7]));
    let joined = VerifiedDeviceList::verify(&received_v6, &keys, Some(&held_v4)).expect("verifies");
    assert_eq!(joined.extras(), &capabilities_only(&[7]));

    let held_v6 = VerifiedDeviceList::verify(
        &list_with_extras(&alice, 6, &devices.phone_listed(), capabilities_only(&[3])),
        &keys,
        None,
    )
    .expect("verifies");
    let stale_v4 = list_with_extras(&alice, 4, &devices.phone_revoked(), capabilities_only(&[9]));
    match VerifiedDeviceList::learn_from_stale(&stale_v4, &keys, &held_v6) {
        Ok(StaleListOutcome::Learned(learned)) => {
            assert_eq!(learned.extras(), &capabilities_only(&[3]));
        }
        other => panic!("the stale list teaches the revocation, got {other:?}"),
    }
}

#[test]
fn a_node_join_keeps_no_extras_so_its_stored_state_reads_back_to_the_same_join() {
    let alice = Account::alice();
    let keys = alice.keys();
    let list = list_with_extras(&alice, 4, &Devices::new().phone_listed(), sample_extras());

    let join = match DeviceListJoin::accept(&list, &keys, None).expect("verifies") {
        AcceptOutcome::Accepted(join) => join,
        other => panic!("a first list is accepted, got {other:?}"),
    };

    // The stored state has no room for extras: the join read back from it is
    // the accepted join only when the accepted join kept none.
    let read_back = DeviceListJoin::from_bytes(&join.to_bytes(), keys.account_id()).expect("reads");
    assert_eq!(read_back, join);
}

// ------------------------------------------------------------ writer carry-forward

#[test]
fn a_new_identity_doc_carries_the_unknown_extras_of_the_doc_it_replaces() {
    let alice = Account::alice();
    let keys = alice.keys();
    let published = Kind::IdentityDoc.signed_with(&alice, 1, sample_extras(), None);
    let base =
        VerifiedIdentityDoc::verify(&published, keys.account_id(), None, None).expect("verifies");

    let next = alice
        .signer()
        .identity_doc(2, networks(), Some(&base))
        .expect("signs");
    let verified =
        VerifiedIdentityDoc::verify(&next, keys.account_id(), None, Some(1)).expect("verifies");
    assert_eq!(verified.extras(), &sample_extras());

    let first = alice
        .signer()
        .identity_doc(1, networks(), None)
        .expect("signs");
    let verified =
        VerifiedIdentityDoc::verify(&first, keys.account_id(), None, None).expect("verifies");
    assert_eq!(verified.extras(), &RecordExtras::empty());
}

#[test]
fn a_new_profile_carries_the_unknown_extras_of_the_profile_it_replaces() {
    let alice = Account::alice();
    let keys = alice.keys();
    let published = Kind::Profile.signed_with(&alice, 1, sample_extras(), None);
    let base = VerifiedProfile::verify(&published, &keys, None).expect("verifies");

    let next = alice
        .signer()
        .profile(2, named("Alice B."), Some(&base))
        .expect("signs");
    let verified = VerifiedProfile::verify(&next, &keys, Some(1)).expect("verifies");
    assert_eq!(verified.extras(), &sample_extras());

    let first = alice
        .signer()
        .profile(1, named("Alice"), None)
        .expect("signs");
    let verified = VerifiedProfile::verify(&first, &keys, None).expect("verifies");
    assert_eq!(verified.extras(), &RecordExtras::empty());
}

/// Spec §3.10.3: the base of a `DeviceList` is the input of highest version,
/// whatever the order of the inputs and whatever their signed messages.
#[test]
fn a_new_device_list_carries_the_extras_of_its_input_of_highest_version() {
    let alice = Account::alice();
    let keys = alice.keys();
    let devices = devices();
    let lower = VerifiedDeviceList::verify(
        &list_with_extras(&alice, 3, &devices, capabilities_only(&[9])),
        &keys,
        None,
    )
    .expect("verifies");
    let higher = VerifiedDeviceList::verify(
        &list_with_extras(&alice, 5, &devices, capabilities_only(&[1])),
        &keys,
        None,
    )
    .expect("verifies");
    for inputs in [[&lower, &higher], [&higher, &lower]] {
        let next = alice
            .signer()
            .device_list(6, &devices, &inputs)
            .expect("signs");
        let verified = VerifiedDeviceList::verify(&next, &keys, None).expect("verifies");
        assert_eq!(verified.extras(), &capabilities_only(&[1]));
    }
    let first = alice.signer().device_list(1, &devices, &[]).expect("signs");
    let verified = VerifiedDeviceList::verify(&first, &keys, None).expect("verifies");
    assert_eq!(verified.extras(), &RecordExtras::empty());
}

/// Spec §3.10.3: on a version tie the input whose rebuilt signed message is
/// larger in byte order gives the extras, so two devices that merge the same
/// inputs sign the same extras.
#[test]
fn on_a_version_tie_the_input_with_the_larger_signed_message_gives_the_extras() {
    let alice = Account::alice();
    let keys = alice.keys();
    let devices = devices();
    let smaller = VerifiedDeviceList::verify(
        &list_with_extras(&alice, 5, &devices, capabilities_only(&[5])),
        &keys,
        None,
    )
    .expect("verifies");
    let larger = VerifiedDeviceList::verify(
        &list_with_extras(&alice, 5, &devices, capabilities_only(&[7])),
        &keys,
        None,
    )
    .expect("verifies");
    for inputs in [[&smaller, &larger], [&larger, &smaller]] {
        let next = alice
            .signer()
            .device_list(6, &devices, &inputs)
            .expect("signs");
        let verified = VerifiedDeviceList::verify(&next, &keys, None).expect("verifies");
        assert_eq!(verified.extras(), &capabilities_only(&[7]));
    }
}

/// One account's extras are never carried into another account's record.
#[test]
fn a_replaced_record_of_another_account_is_refused() {
    let alice = Account::alice();
    let bob = Account::bob();
    let bob_keys = bob.keys();
    let bob_doc = VerifiedIdentityDoc::verify(
        &Kind::IdentityDoc.signed_with(&bob, 1, sample_extras(), None),
        bob_keys.account_id(),
        None,
        None,
    )
    .expect("verifies");
    let bob_profile = VerifiedProfile::verify(
        &Kind::Profile.signed_with(&bob, 1, sample_extras(), None),
        &bob_keys,
        None,
    )
    .expect("verifies");
    let bob_list = VerifiedDeviceList::verify(
        &Kind::DeviceList.signed_with(&bob, 1, sample_extras(), None),
        &bob_keys,
        None,
    )
    .expect("verifies");

    assert_eq!(
        alice.signer().identity_doc(2, networks(), Some(&bob_doc)),
        Err(RecordError::WrongAccount)
    );
    assert_eq!(
        alice
            .signer()
            .profile(2, named("Alice"), Some(&bob_profile)),
        Err(RecordError::WrongAccount)
    );
    assert_eq!(
        alice.signer().device_list(2, &devices(), &[&bob_list]),
        Err(RecordError::WrongAccount)
    );
}
