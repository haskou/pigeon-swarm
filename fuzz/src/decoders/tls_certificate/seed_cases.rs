// SPDX-License-Identifier: AGPL-3.0-only
//! The seed certificates of the family: one that the product makes, and one per refusal of the
//! parser. A refused one is a product certificate with one part replaced, so nothing else can
//! refuse it; the parser checks the signatures last, so the edit is what it meets first. The
//! certificate with a wrong host signature needs a valid signature over the wrong one: it is the
//! invalid certificate of the `libp2p` TLS specification. An accepted certificate that the product
//! would not make is signed again with the keys of a product certificate ([`signed_again`]).

use libp2p::identity::Keypair;
use libp2p::tls::{certificate, make_client_config};

use super::der::{self, element};
use super::{LIBP2P_EXTENSION, SIGNING_PREFIX};
use crate::breach::harness_fault;

/// The encoded object identifiers of the algorithms the seeds name.
const EC_PUBLIC_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
const NIST_P256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
const ECDSA_WITH_SHA1: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x01];
const ECDSA_WITH_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
const RSA_ENCRYPTION: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
const RSA_PSS: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A];
const SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const ED25519: &[u8] = &[0x2B, 0x65, 0x70];
/// An extension of the `id-ce` arc that no standard assigns.
const UNKNOWN_EXTENSION: &[u8] = &[0x55, 0x1D, 0x7F];

/// The positions of the signed fields of a product certificate, which has a version.
const VALIDITY: usize = 4;
const SUBJECT_KEY_INFO: usize = 6;
const EXTENSIONS: usize = 7;

/// The most bytes a TLS handshake message holds (`MAX_HANDSHAKE_SIZE` of `rustls`, private): no
/// peer sends a longer certificate.
const LONGEST_CERTIFICATE: usize = 0xFFFF;

/// How the parser ends on a seed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ending {
    /// Accepted, as the certificate of [`host_key`].
    Accepted,
    /// Refused with an error whose text starts with this.
    Refused(&'static str),
}

/// One seed certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Case {
    /// What the certificate is.
    pub name: &'static str,
    /// How the parser ends on it.
    pub ending: Ending,
    /// Its bytes.
    pub certificate: Vec<u8>,
}

/// The fixed host key of the seeds, which belongs to nobody.
#[must_use]
pub fn host_key() -> Keypair {
    Keypair::ed25519_from_bytes([0x42; 32])
        .unwrap_or_else(|_| harness_fault("32 bytes are no Ed25519 secret key"))
}

/// A certificate of [`host_key`] from the product's own generator, with a fresh certificate key.
#[must_use]
pub fn product_certificate() -> Vec<u8> {
    match certificate::generate(&host_key()) {
        Ok((certificate, _key)) => certificate.to_vec(),
        Err(_) => harness_fault("the product made no certificate"),
    }
}

/// The parts of a product certificate, each whole, to replace one of them.
struct Parts {
    signed: Vec<Vec<u8>>,
    signature_algorithm: Vec<u8>,
    signature: Vec<u8>,
}

/// The whole encodings of the elements of `content`.
fn wholes(content: &[u8]) -> Vec<Vec<u8>> {
    der::elements(content)
        .unwrap_or_else(|| harness_fault("a product certificate that the harness cannot read"))
        .iter()
        .map(|element| element.whole.to_vec())
        .collect()
}

/// The content of the one element `bytes` holds.
fn content(bytes: &[u8]) -> &[u8] {
    der::split_first(bytes).map_or_else(
        || harness_fault("a product certificate that the harness cannot read"),
        |(element, _rest)| element.content,
    )
}

impl Parts {
    fn of(certificate: &[u8]) -> Self {
        let Ok([signed, signature_algorithm, signature]) =
            <[Vec<u8>; 3]>::try_from(wholes(content(certificate)))
        else {
            harness_fault("a product certificate that is not three elements");
        };
        Self {
            signed: wholes(content(&signed)),
            signature_algorithm,
            signature,
        }
    }

    /// The part that the certificate key signs.
    fn to_be_signed(&self) -> Vec<u8> {
        let fields: Vec<&[u8]> = self.signed.iter().map(Vec::as_slice).collect();
        element(der::SEQUENCE, &fields)
    }

    fn certificate(&self) -> Vec<u8> {
        element(
            der::SEQUENCE,
            &[
                &self.to_be_signed(),
                &self.signature_algorithm,
                &self.signature,
            ],
        )
    }

    /// The one extension of a product certificate, the `libp2p` one.
    fn libp2p_extension(&self) -> Vec<u8> {
        content(content(&self.signed[EXTENSIONS])).to_vec()
    }
}

/// A product certificate with `edit` applied to its parts.
fn edited(edit: impl FnOnce(&mut Parts)) -> Vec<u8> {
    let mut parts = Parts::of(&product_certificate());
    edit(&mut parts);
    parts.certificate()
}

/// The parameter that names the curve of a certificate key, under `tag`: an object identifier in
/// DER, and any other tag in the certificate of finding F3.
#[must_use]
pub fn curve_under(tag: u8) -> Vec<u8> {
    element(tag, &[NIST_P256])
}

/// A certificate whose key has `curve` as its curve parameter, with every signature valid: the
/// certificate key of a product certificate signs it, and [`host_key`] signs the subject key info
/// that holds `host_signs`, which is `curve` in an honest certificate.
#[must_use]
pub fn signed_again(curve: &[u8], host_signs: &[u8]) -> Vec<u8> {
    let host_key = host_key();
    let Ok(config) = make_client_config(&host_key, None) else {
        harness_fault("the product made no certificate");
    };
    let Some(own) = config.client_auth_cert_resolver.resolve(&[], &[]) else {
        harness_fault("the product configuration holds no certificate");
    };
    let mut parts = Parts::of(&own.cert[0]);
    let point = wholes(content(&parts.signed[SUBJECT_KEY_INFO])).remove(1);
    let key_info =
        |curve: &[u8]| element(der::SEQUENCE, &[&algorithm(EC_PUBLIC_KEY, curve), &point]);
    let Ok(host_signature) = host_key.sign(&[SIGNING_PREFIX, &key_info(host_signs)].concat())
    else {
        harness_fault("the host key signs nothing");
    };
    let signed_key = element(
        der::SEQUENCE,
        &[
            &element(der::OCTET_STRING, &[&host_key.public().encode_protobuf()]),
            &element(der::OCTET_STRING, &[&host_signature]),
        ],
    );
    let extension = extension(&LIBP2P_EXTENSION, true, &signed_key);
    parts.signed[SUBJECT_KEY_INFO] = key_info(curve);
    parts.signed[EXTENSIONS] = element(der::CONTEXT_3, &[&element(der::SEQUENCE, &[&extension])]);
    let schemes = config
        .crypto_provider()
        .signature_verification_algorithms
        .supported_schemes();
    let signature = own
        .key
        .choose_scheme(&schemes)
        .and_then(|signer| signer.sign(&parts.to_be_signed()).ok());
    let Some(signature) = signature else {
        harness_fault("the certificate key signs nothing");
    };
    // The first byte of a bit string counts its unused bits.
    parts.signature = element(der::BIT_STRING, &[&[0], &signature]);
    parts.certificate()
}

/// A product certificate whose extensions are what `list` makes of the `libp2p` one.
fn with_extensions(list: impl FnOnce(&[u8]) -> Vec<u8>) -> Vec<u8> {
    edited(|parts| {
        let extensions = list(&parts.libp2p_extension());
        parts.signed[EXTENSIONS] =
            element(der::CONTEXT_3, &[&element(der::SEQUENCE, &[&extensions])]);
    })
}

/// A product certificate whose certificate key and signature name other algorithms.
fn with_algorithms(key: &[u8], signature: &[u8]) -> Vec<u8> {
    edited(|parts| {
        let old = wholes(content(&parts.signed[SUBJECT_KEY_INFO]));
        parts.signed[SUBJECT_KEY_INFO] = element(der::SEQUENCE, &[key, &old[1]]);
        parts.signature_algorithm = signature.to_vec();
    })
}

/// A product certificate valid between two `GeneralizedTime` texts.
fn valid_between(start: &[u8], end: &[u8]) -> Vec<u8> {
    edited(|parts| {
        parts.signed[VALIDITY] = element(
            der::SEQUENCE,
            &[
                &element(der::GENERALIZED_TIME, &[start]),
                &element(der::GENERALIZED_TIME, &[end]),
            ],
        );
    })
}

/// An algorithm identifier: `identifier`, then its encoded parameters.
fn algorithm(identifier: &[u8], parameters: &[u8]) -> Vec<u8> {
    element(
        der::SEQUENCE,
        &[&element(der::OBJECT_IDENTIFIER, &[identifier]), parameters],
    )
}

fn extension(identifier: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let critical = if critical {
        element(der::BOOLEAN, &[&[0xFF]])
    } else {
        Vec::new()
    };
    element(
        der::SEQUENCE,
        &[
            &element(der::OBJECT_IDENTIFIER, &[identifier]),
            &critical,
            &element(der::OCTET_STRING, &[value]),
        ],
    )
}

/// As many empty extensions as [`LONGEST_CERTIFICATE`] holds beside the rest of a product
/// certificate, which is under 1 KiB.
fn full_of_extensions() -> Vec<u8> {
    let filler = extension(UNKNOWN_EXTENSION, false, &[]);
    with_extensions(|libp2p| {
        let count = (LONGEST_CERTIFICATE - 1024) / filler.len();
        [libp2p, &filler.repeat(count)].concat()
    })
}

/// The seeds that the parser refuses for the shape of the certificate or of its extensions.
fn refused_shapes() -> Vec<Case> {
    let whole = product_certificate();
    let refused = |name, error, certificate| Case {
        name,
        ending: Ending::Refused(error),
        certificate,
    };
    vec![
        refused(
            "cut in the middle",
            "BadDer",
            whole[..whole.len() / 2].to_vec(),
        ),
        refused(
            "no libp2p extension",
            "BadDer",
            with_extensions(|_| extension(UNKNOWN_EXTENSION, false, &[])),
        ),
        refused(
            "two libp2p extensions",
            "BadDer",
            with_extensions(|libp2p| libp2p.repeat(2)),
        ),
        refused(
            "a libp2p extension that is no signed key",
            "ExtensionValueInvalid",
            with_extensions(|_| extension(&LIBP2P_EXTENSION, true, &element(der::NULL, &[]))),
        ),
        refused(
            "a host key of an unknown type",
            "UnknownIssuer",
            with_extensions(|_| {
                let key = element(der::OCTET_STRING, &[&[0x08, 0x7F, 0x12, 0x00]]);
                let signature = element(der::OCTET_STRING, &[&[0; 64]]);
                let signed_key = element(der::SEQUENCE, &[&key, &signature]);
                extension(&LIBP2P_EXTENSION, true, &signed_key)
            }),
        ),
        refused(
            "an unknown critical extension",
            "UnsupportedCriticalExtension",
            with_extensions(|libp2p| [libp2p, &extension(UNKNOWN_EXTENSION, true, &[])].concat()),
        ),
    ]
}

/// The seeds that the parser reads whole and refuses in its checks.
fn refused_checks() -> Vec<Case> {
    let refused = |name, error, certificate| Case {
        name,
        ending: Ending::Refused(error),
        certificate,
    };
    let curve_missing = algorithm(EC_PUBLIC_KEY, &[]);
    let curve_null = algorithm(EC_PUBLIC_KEY, &element(der::NULL, &[]));
    let ecdsa_sha1 = algorithm(ECDSA_WITH_SHA1, &[]);
    let ecdsa_sha256 = algorithm(ECDSA_WITH_SHA256, &[]);
    let rsa = algorithm(RSA_ENCRYPTION, &element(der::NULL, &[]));
    let sha256 = algorithm(SHA256, &element(der::NULL, &[]));
    let pss_sha256 = algorithm(
        RSA_PSS,
        &element(der::SEQUENCE, &[&element(der::CONTEXT_0, &[&sha256])]),
    );
    let pss_default = algorithm(RSA_PSS, &element(der::SEQUENCE, &[]));
    let ed25519 = algorithm(ED25519, &[]);
    vec![
        refused(
            "expired",
            "InvalidCertValidity",
            valid_between(b"19750101000000Z", b"19760101000000Z"),
        ),
        refused(
            "not valid yet",
            "InvalidCertValidity",
            valid_between(b"40950101000000Z", b"40960101000000Z"),
        ),
        refused(
            "an elliptic curve key with no curve",
            "BadDer",
            with_algorithms(&curve_missing, &ecdsa_sha256),
        ),
        refused(
            "an elliptic curve key whose curve is a null value (finding F3)",
            "UnsupportedSignatureAlgorithm",
            with_algorithms(&curve_null, &ecdsa_sha256),
        ),
        refused(
            "a signature over SHA-1",
            "UnsupportedSignatureAlgorithm",
            edited(|parts| parts.signature_algorithm = ecdsa_sha1),
        ),
        refused(
            "an RSA-PSS signature over the default hash, SHA-1",
            "UnsupportedSignatureAlgorithm",
            with_algorithms(&rsa, &pss_default),
        ),
        refused(
            "an RSA-PSS signature that no RSA key made",
            "SignatureAlgorithmMismatch",
            with_algorithms(&rsa, &pss_sha256),
        ),
        refused(
            "an Ed25519 signature that no Ed25519 key made",
            "SignatureAlgorithmMismatch",
            with_algorithms(&ed25519, &ed25519),
        ),
        refused(
            "a wrong signature of the certificate key",
            "SignatureAlgorithmMismatch",
            edited(|parts| {
                parts.signature = element(der::BIT_STRING, &[&[0; 72]]);
            }),
        ),
        refused(
            "near the longest a handshake allows, full of extensions",
            "SignatureAlgorithmMismatch",
            full_of_extensions(),
        ),
        refused(
            "a wrong signature of the host key",
            "UnknownIssuer",
            WRONG_HOST_SIGNATURE.to_vec(),
        ),
    ]
}

/// Every seed certificate.
#[must_use]
pub fn cases() -> Vec<Case> {
    let wrong_tag = curve_under(der::OCTET_STRING);
    let mut cases = vec![
        Case {
            name: "a product certificate",
            ending: Ending::Accepted,
            certificate: product_certificate(),
        },
        Case {
            name: "a signed certificate whose curve is no object identifier (finding F3)",
            ending: Ending::Accepted,
            certificate: signed_again(&wrong_tag, &wrong_tag),
        },
    ];
    cases.extend(refused_shapes());
    cases.extend(refused_checks());
    cases
}

/// The invalid certificate of the `libp2p` TLS specification ("Test vectors"): the certificate key
/// signed it, it is valid until 4096, and the host key did not sign the certificate key.
#[rustfmt::skip]
pub const WRONG_HOST_SIGNATURE: [u8; 379] = [
    0x30, 0x82, 0x01, 0x77, 0x30, 0x82, 0x01, 0x1d, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x08, 0x30,
    0xa7, 0x3c, 0x5d, 0x89, 0x6a, 0x11, 0x09, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d,
    0x04, 0x03, 0x02, 0x30, 0x00, 0x30, 0x20, 0x17, 0x0d, 0x37, 0x35, 0x30, 0x31, 0x30, 0x31, 0x30,
    0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x18, 0x0f, 0x34, 0x30, 0x39, 0x36, 0x30, 0x31, 0x30, 0x31,
    0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x30, 0x00, 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
    0x03, 0x42, 0x00, 0x04, 0xbb, 0xe6, 0x2d, 0xf9, 0xa7, 0xc1, 0xc4, 0x6b, 0x7f, 0x1f, 0x21, 0xd5,
    0x56, 0xde, 0xec, 0x53, 0x82, 0xa3, 0x6d, 0xf1, 0x46, 0xfb, 0x29, 0xc7, 0xf1, 0x24, 0x0e, 0x60,
    0xd7, 0xd5, 0x32, 0x85, 0x70, 0xe3, 0xb7, 0x1d, 0x99, 0x60, 0x2b, 0x77, 0xa6, 0x5c, 0x9b, 0x36,
    0x55, 0xf6, 0x28, 0x37, 0xf8, 0xd6, 0x6b, 0x59, 0xf1, 0x76, 0x3b, 0x8c, 0x9b, 0xeb, 0xa3, 0xbe,
    0x07, 0x77, 0x80, 0x43, 0xa3, 0x7f, 0x30, 0x7d, 0x30, 0x7b, 0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04,
    0x01, 0x83, 0xa2, 0x5a, 0x01, 0x01, 0x01, 0x01, 0xff, 0x04, 0x6a, 0x30, 0x68, 0x04, 0x24, 0x08,
    0x01, 0x12, 0x20, 0xec, 0x80, 0x94, 0x57, 0x3a, 0xfb, 0x97, 0x28, 0x08, 0x88, 0x60, 0x86, 0x4f,
    0x7b, 0xce, 0xa2, 0xd4, 0xfd, 0x41, 0x2f, 0xef, 0x09, 0xa8, 0xe2, 0xd2, 0x4d, 0x48, 0x23, 0x77,
    0xc2, 0x0d, 0xb6, 0x04, 0x40, 0xec, 0xab, 0xae, 0x83, 0x54, 0xaf, 0xa2, 0xf0, 0xaf, 0x4b, 0x8d,
    0x2a, 0xd8, 0x71, 0xe8, 0x65, 0xcb, 0x5a, 0x7c, 0x0c, 0x8d, 0x3d, 0xbd, 0xbf, 0x42, 0xde, 0x57,
    0x7f, 0x92, 0x46, 0x1a, 0x0e, 0xbb, 0x0a, 0x28, 0x70, 0x3e, 0x33, 0x58, 0x1a, 0xf7, 0xd2, 0xa4,
    0xf2, 0x27, 0x0f, 0xc3, 0x7a, 0xec, 0x62, 0x61, 0xfc, 0xc9, 0x5f, 0x8a, 0xf0, 0x8f, 0x3f, 0x48,
    0x06, 0x58, 0x1c, 0x73, 0x0a, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03,
    0x02, 0x03, 0x48, 0x00, 0x30, 0x45, 0x02, 0x20, 0x2d, 0xfb, 0x17, 0xa6, 0xfa, 0x0f, 0x94, 0xee,
    0x0e, 0x2e, 0x6a, 0x3b, 0x9f, 0xb6, 0xe9, 0x86, 0xf3, 0x11, 0xde, 0xe2, 0x73, 0x92, 0x05, 0x80,
    0x16, 0x46, 0x4b, 0xd1, 0x30, 0x93, 0x0a, 0x61, 0x02, 0x21, 0x00, 0xba, 0x4b, 0x93, 0x7a, 0x11,
    0xc8, 0xd3, 0x17, 0x2b, 0x81, 0xe7, 0xcd, 0x04, 0xae, 0xdb, 0x79, 0xb9, 0x78, 0xc4, 0x37, 0x9c,
    0x2b, 0x5b, 0x24, 0xd5, 0x65, 0xdd, 0x5d, 0x67, 0xd3, 0xcb, 0x3c,
];
