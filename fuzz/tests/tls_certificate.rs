// SPDX-License-Identifier: AGPL-3.0-only
//! The seeds and the oracles of the `tls_certificate` family (`docs/security/fuzzing.md`,
//! "Decoder targets", family F14): each seed ends as its name says, and each oracle fires on a
//! certificate that breaks its property.

use std::collections::BTreeSet;

use libp2p::PeerId;
use libp2p::identity::PublicKey;
use pigeon_fuzz::decoders::tls_certificate::seed_cases::{
    Ending, WRONG_HOST_SIGNATURE, cases, curve_under, host_key, product_certificate, signed_again,
};
use pigeon_fuzz::decoders::tls_certificate::{check_accepted, der, host_claim, read};

/// The host key of the invalid certificate of the specification, as a peer id.
fn peer_id_of_the_wrong_signature() -> PeerId {
    let host_key = host_claim(&WRONG_HOST_SIGNATURE)
        .and_then(|claim| PublicKey::try_decode_protobuf(claim.host_key).ok());
    let Some(host_key) = host_key else {
        panic!("the harness reads no host key in the certificate");
    };
    host_key.to_peer_id()
}

#[test]
fn each_seed_ends_as_its_name_says() {
    let mut names = BTreeSet::new();
    for case in cases() {
        assert!(names.insert(case.name), "{} is listed twice", case.name);
        let ended = read(&case.certificate).map_err(|error| error.to_string());
        match case.ending {
            Ending::Accepted => {
                assert_eq!(ended, Ok(host_key().public().to_peer_id()), "{}", case.name);
            }
            Ending::Refused(error) => {
                let text = ended.expect_err(case.name);
                assert!(text.starts_with(error), "{}: {text}", case.name);
            }
        }
    }
}

/// Finding F3 (`docs/security/fuzzing.md`, "Findings"): this fails when the parser starts to check
/// the tag, so the finding is reviewed again.
#[test]
fn finding_f3_the_tag_of_the_curve_changes_neither_the_peer_id_nor_what_the_keys_sign() {
    let named = curve_under(der::OBJECT_IDENTIFIER);
    let host = host_key().public().to_peer_id();
    let ending = |certificate: &[u8]| read(certificate).map_err(|error| error.to_string());
    assert_eq!(ending(&signed_again(&named, &named)), Ok(host));
    for tag in [der::OCTET_STRING, der::NULL, der::SEQUENCE] {
        let curve = curve_under(tag);
        assert_eq!(ending(&signed_again(&curve, &curve)), Ok(host), "{tag:#x}");
        // The host key signs the tag too: a claim about the honest key info does not carry over.
        assert_eq!(
            ending(&signed_again(&curve, &named)),
            Err("UnknownIssuer".to_owned()),
            "{tag:#x}"
        );
    }
}

#[test]
fn a_peer_can_send_the_longest_seed_and_no_other_seed_is_near_it() {
    let mut lengths: Vec<usize> = cases().iter().map(|case| case.certificate.len()).collect();
    lengths.sort_unstable();
    let longest = lengths.pop().expect("a seed");
    assert!((60_000..=0xFFFF).contains(&longest), "{longest} bytes");
    assert!(lengths.iter().all(|&length| length < 1024), "{lengths:?}");
}

#[test]
fn the_oracles_pass_a_product_certificate_under_its_own_peer_id() {
    check_accepted(&product_certificate(), &host_key().public().to_peer_id());
}

#[test]
#[should_panic(expected = "HIGH oracle C10 breached: libp2p::tls::certificate::parse: the peer id")]
fn the_peer_id_oracle_raises_on_the_peer_id_of_another_key() {
    check_accepted(&product_certificate(), &peer_id_of_the_wrong_signature());
}

#[test]
#[should_panic(
    expected = "HIGH oracle C10 breached: libp2p::tls::certificate::parse: accepted, and"
)]
fn the_peer_id_oracle_raises_on_an_accepted_input_with_no_host_key() {
    let certificate = product_certificate();
    check_accepted(&certificate[..100], &host_key().public().to_peer_id());
}

#[test]
#[should_panic(expected = "accepted with a host key that does not decode")]
fn the_peer_id_oracle_raises_on_an_accepted_input_whose_host_key_does_not_decode() {
    let case = cases()
        .into_iter()
        .find(|case| case.name == "a host key of an unknown type")
        .expect("the seed");
    check_accepted(&case.certificate, &host_key().public().to_peer_id());
}

#[test]
#[should_panic(expected = "HIGH oracle C11 breached")]
fn the_host_signature_oracle_raises_on_a_wrong_signature() {
    check_accepted(&WRONG_HOST_SIGNATURE, &peer_id_of_the_wrong_signature());
}

#[test]
fn the_harness_reader_takes_each_form_of_a_length_and_refuses_a_cut_one() {
    for length in [0, 1, 0x7F, 0x80, 0xFF, 0x100, 0xFFFF, 0x1_0000] {
        let content = vec![0x5A; length];
        let bytes = der::element(der::OCTET_STRING, &[&content]);
        let (element, rest) = der::split_first(&bytes).expect("an element");
        assert_eq!((element.content, rest.len()), (&content[..], 0), "{length}");
        assert_eq!(
            der::split_first(&bytes[..bytes.len() - 1]),
            None,
            "{length}"
        );
    }
    assert_eq!(
        der::element(der::OCTET_STRING, &[&[7; 0x80]])[..3],
        [0x04, 0x81, 0x80]
    );
    // A length in more bytes than it needs, no length byte, and a long tag number.
    let (element, rest) = der::split_first(&[0x04, 0x82, 0x00, 0x01, 7, 8]).expect("an element");
    assert_eq!((element.content, rest), (&[7][..], &[8][..]));
    assert_eq!(der::split_first(&[0x04, 0x80, 0x00, 0x00]), None);
    assert_eq!(der::split_first(&[0x1F, 0x00]), None);
}
