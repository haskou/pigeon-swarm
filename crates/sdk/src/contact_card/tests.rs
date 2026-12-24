// SPDX-License-Identifier: AGPL-3.0-only
//! The card codec: the order of its checks, one encoding per card, and a
//! seeded property test that holds both.

use multiaddr::Multiaddr;

use super::*;
use crate::test_network::fixed_peer_id;

mod text;

fn account() -> AccountId {
    let seed =
        crate::test_support::seed::from_provisioning(pigeon_crypto::mothers::provisioning_a())
            .unwrap();
    *pigeon_core::account::seed_account_keys(&seed)
        .unwrap()
        .account_id()
}

fn address(index: u8) -> String {
    format!("/ip4/10.0.0.{index}/tcp/4001/p2p/{}", fixed_peer_id(index))
}

fn card_of(count: u8) -> ContactCard {
    card_for(&account(), count)
}

/// A card of an account derived once by the caller: a test that builds many
/// cards of one account does not derive its keys for each of them.
fn card_for(account: &AccountId, count: u8) -> ContactCard {
    let addresses: Vec<String> = (1..=count).map(address).collect();
    ContactCard::new_crypto(account, &addresses).unwrap()
}

/// A card with one raw address field, for the refusals that need bytes no
/// writer makes.
fn bytes_with(count: u8, fields: &[&[u8]]) -> Vec<u8> {
    let mut bytes = vec![CARD_VERSION];
    bytes.extend_from_slice(account().as_bytes());
    bytes.push(count);
    for field in fields {
        bytes.extend_from_slice(&u16::try_from(field.len()).unwrap().to_be_bytes());
        bytes.extend_from_slice(field);
    }
    bytes
}

fn binary(text: &str) -> Vec<u8> {
    text.parse::<Multiaddr>().unwrap().to_vec()
}

#[test]
fn a_card_round_trips_for_one_to_four_nodes() {
    for count in 1..=4 {
        let card = card_of(count);
        let encoded = card.encode();
        assert_eq!(ContactCard::decode(&encoded).unwrap(), card);
        assert_eq!(card.node_addresses().count(), usize::from(count));
        assert_eq!(card.account_bytes(), account().as_bytes());
    }
}

#[test]
fn oversize_card_is_refused_before_the_version_is_read() {
    // Version byte 1, which would be `UnknownVersion` if the size were read
    // second: the size cap comes first.
    let mut bytes = vec![1_u8; MAX_CARD_BYTES + 1];
    bytes[0] = 1;
    assert_eq!(ContactCard::decode(&bytes), Err(ContactCardError::TooLarge));
}

#[test]
fn version_1_card_is_refused() {
    let mut bytes = card_of(1).encode();
    bytes[0] = 1;
    assert_eq!(
        ContactCard::decode(&bytes),
        Err(ContactCardError::UnknownVersion)
    );
}

#[test]
fn count_0_and_count_5_are_refused() {
    let one = binary(&address(1));
    let mut zero = bytes_with(1, &[&one]);
    zero[1 + ACCOUNT_ID_LEN] = 0;
    let mut five = bytes_with(1, &[&one]);
    five[1 + ACCOUNT_ID_LEN] = 5;
    assert_eq!(
        ContactCard::decode(&zero),
        Err(ContactCardError::InvalidCount)
    );
    assert_eq!(
        ContactCard::decode(&five),
        Err(ContactCardError::InvalidCount)
    );
}

#[test]
fn the_writer_refuses_a_card_with_no_address() {
    assert_eq!(
        ContactCard::new_crypto(&account(), &[]),
        Err(ContactCardError::InvalidCount)
    );
}

#[test]
fn the_writer_refuses_a_card_with_five_valid_distinct_addresses() {
    let five: Vec<String> = (1..=5).map(address).collect();
    assert_eq!(
        ContactCard::new_crypto(&account(), &five),
        Err(ContactCardError::InvalidCount)
    );
}

#[test]
fn address_length_0_and_256_are_refused_before_slicing() {
    let empty = bytes_with(1, &[&[]]);
    assert_eq!(
        ContactCard::decode(&empty),
        Err(ContactCardError::InvalidAddressLength)
    );
    // 256 bytes declared with fewer present: the length range is refused first,
    // not `Truncated`.
    let mut long = vec![CARD_VERSION];
    long.extend_from_slice(account().as_bytes());
    long.push(1);
    long.extend_from_slice(&256_u16.to_be_bytes());
    long.extend_from_slice(&[0_u8; 10]);
    assert_eq!(
        ContactCard::decode(&long),
        Err(ContactCardError::InvalidAddressLength)
    );
}

#[test]
fn non_canonical_multiaddr_is_refused() {
    // Bytes that parse as a multiaddr but are not the encoding the parsed value
    // has: the protocol code 4770 (`x-parity-ws`, varint A2 25) with the path
    // "/" parses as `Ws("/")`, which encodes under the code 477. Only the
    // re-encode compare of the decoder refuses it; a trailing byte that parses
    // as nothing would be refused by the parser before that compare is reached.
    let peer = fixed_peer_id(1);
    let mut field = binary("/ip4/10.0.0.1/tcp/4001");
    field.extend_from_slice(&[0xA2, 0x25, 0x01, 0x2F]);
    field.extend_from_slice(&binary(&format!("/p2p/{peer}")));
    assert!(
        Multiaddr::try_from(field.clone()).is_ok(),
        "the parser accepts the bytes, so only the compare can refuse them"
    );
    assert_eq!(
        ContactCard::decode(&bytes_with(1, &[&field])),
        Err(ContactCardError::InvalidAddress)
    );
}

#[test]
fn address_without_p2p_tail_is_refused() {
    let field = binary("/ip4/10.0.0.1/tcp/4001");
    assert_eq!(
        ContactCard::decode(&bytes_with(1, &[&field])),
        Err(ContactCardError::InvalidAddress)
    );
}

#[test]
fn two_addresses_with_one_peer_id_are_refused() {
    let peer = fixed_peer_id(1);
    let one = binary(&format!("/ip4/10.0.0.1/tcp/4001/p2p/{peer}"));
    let two = binary(&format!("/ip4/10.0.0.2/tcp/4002/p2p/{peer}"));
    assert_eq!(
        ContactCard::decode(&bytes_with(2, &[&one, &two])),
        Err(ContactCardError::DuplicateNode)
    );
    let both = [
        format!("/ip4/10.0.0.1/tcp/4001/p2p/{peer}"),
        format!("/ip4/10.0.0.2/tcp/4002/p2p/{peer}"),
    ];
    assert_eq!(
        ContactCard::new_crypto(&account(), &both),
        Err(ContactCardError::DuplicateNode)
    );
}

#[test]
fn trailing_byte_is_refused() {
    let mut bytes = card_of(2).encode();
    bytes.push(0);
    assert_eq!(
        ContactCard::decode(&bytes),
        Err(ContactCardError::TrailingBytes)
    );
}

#[test]
fn every_truncation_is_refused() {
    let encoded = card_of(3).encode();
    for length in 0..encoded.len() {
        assert_eq!(
            ContactCard::decode(&encoded[..length]),
            Err(ContactCardError::Truncated),
            "a card cut at {length} bytes was not refused as truncated"
        );
    }
}

#[test]
fn refusal_text_never_holds_the_input() {
    let mut bytes = card_of(1).encode();
    bytes.push(0xAB);
    let text = ContactCard::decode(&bytes).unwrap_err().to_string();
    assert!(!text.contains("ab") && !text.contains("171"), "{text}");
    for error in [
        ContactCardError::TooLarge,
        ContactCardError::Truncated,
        ContactCardError::UnknownVersion,
        ContactCardError::InvalidCount,
        ContactCardError::InvalidAddressLength,
        ContactCardError::InvalidAddress,
        ContactCardError::DuplicateNode,
        ContactCardError::TrailingBytes,
    ] {
        assert!(
            !error.to_string().chars().any(|c| c.is_ascii_digit()),
            "{error}"
        );
    }
}

/// The largest card: four addresses of 255 bytes.
fn largest_card() -> ContactCard {
    let mut addresses = Vec::new();
    for index in 0..4_u8 {
        let tail = format!("/p2p/{}", fixed_peer_id(index));
        // The dns name is the one free length: take the one that makes the
        // binary address exactly 255 bytes (the length prefix of the name is a
        // varint, so the binary size does not grow by one per character).
        let text = (1_usize..250)
            .map(|length| format!("/dns/{}{index}/tcp/4001{tail}", "a".repeat(length)))
            .find(|text| binary(text).len() == MAX_ADDRESS_BYTES)
            .expect("a name length that makes a 255-byte address");
        addresses.push(text);
    }
    ContactCard::new_crypto(&account(), &addresses).unwrap()
}

#[test]
fn a_card_of_1062_bytes_is_read_and_1063_is_refused() {
    let card = largest_card();
    let encoded = card.encode();
    // The spec literal (ADR 0021 section 2.12.1): four addresses of 255 bytes, each
    // with its two-byte length, after the 34 fixed bytes.
    assert_eq!(encoded.len(), 1062);
    assert_eq!(ContactCard::decode(&encoded).unwrap(), card);
    let mut one_too_many = encoded;
    one_too_many.push(0);
    assert_eq!(
        ContactCard::decode(&one_too_many),
        Err(ContactCardError::TooLarge)
    );
}

/// A seeded generator for the property tests: not a source of secrets.
struct Xorshift(u64);

impl Xorshift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(bound).unwrap()).unwrap()
    }
}

const SEED: u64 = 0x5EED_0503_C0DE_CA7D;

#[test]
fn card_v2_round_trips_for_generated_cards() {
    let mut random = Xorshift(SEED);
    let account = account();
    for _ in 0..200 {
        let count = u8::try_from(1 + random.below(4)).unwrap();
        let card = card_for(&account, count);
        assert_eq!(
            ContactCard::decode(&card.encode()).unwrap(),
            card,
            "seed {SEED:#x}"
        );
    }
}

#[test]
fn encode_of_decode_is_byte_equal_for_every_accepted_mutation() {
    let mut random = Xorshift(SEED);
    let account = account();
    let (mut cases, mut accepted) = (0_u32, 0_u32);
    while cases < 20_000 {
        let mut bytes = card_for(&account, u8::try_from(1 + random.below(4)).unwrap()).encode();
        match random.below(5) {
            0 => {
                let at = random.below(bytes.len());
                bytes[at] ^= 1 << random.below(8);
            }
            1 => {
                let at = random.below(bytes.len());
                bytes.insert(at, u8::try_from(random.below(256)).unwrap());
            }
            2 => {
                let at = random.below(bytes.len());
                bytes.remove(at);
            }
            3 => bytes.truncate(random.below(bytes.len())),
            _ => bytes.push(u8::try_from(random.below(256)).unwrap()),
        }
        cases += 1;
        if let Ok(card) = ContactCard::decode(&bytes) {
            accepted += 1;
            assert_eq!(card.encode(), bytes, "seed {SEED:#x}, case {cases}");
        }
    }
    // Not vacuous: some flipped bytes land in the account id, which any 32 bytes
    // satisfy, so a floor of accepted inputs holds.
    assert!(
        accepted >= 1_000,
        "only {accepted} of {cases} were accepted"
    );
}

#[test]
fn random_bytes_never_panic_the_card_decoder() {
    let mut random = Xorshift(SEED);
    for _ in 0..20_000 {
        let length = random.below(MAX_CARD_BYTES + 64);
        let bytes: Vec<u8> = (0..length)
            .map(|_| u8::try_from(random.below(256)).unwrap())
            .collect();
        let _ = ContactCard::decode(&bytes);
    }
}

#[test]
fn an_address_that_is_not_a_node_address_names_no_custodian() {
    assert_eq!(CardNodes::peer_id_bytes("not an address"), None);
    assert_eq!(CardNodes::peer_id_bytes("/ip4/127.0.0.1/tcp/4001"), None);
}

#[test]
fn a_card_the_recipient_issued_has_its_nodes_after_the_first_as_intro_nodes_and_the_one_node_when_alone()
 {
    let one = [address(1)];
    let one: Vec<&str> = one.iter().map(String::as_str).collect();
    let roles = CardNodes::of(&one).unwrap();
    assert_eq!(roles.intro, one.as_slice());

    let two = [address(1), address(2), address(3)];
    let two: Vec<&str> = two.iter().map(String::as_str).collect();
    let roles = CardNodes::of(&two).unwrap();
    assert_eq!(roles.intro, &two[1..]);

    assert!(matches!(CardNodes::of(&[]), Err(SdkError::NoNodeAddress)));
}

#[test]
fn the_nodes_of_a_made_target_are_all_intro_nodes() {
    let addresses = [address(1), address(2)];
    let addresses: Vec<&str> = addresses.iter().map(String::as_str).collect();
    let roles = CardNodes::intro_only(&addresses).unwrap();
    assert_eq!(roles.intro, addresses.as_slice());

    assert!(matches!(
        CardNodes::intro_only(&[]),
        Err(SdkError::NoNodeAddress)
    ));
}

#[test]
fn a_waiting_copy_starts_at_its_custodian_and_goes_on_in_card_order() {
    let addresses = [address(1), address(2), address(3)];
    let addresses: Vec<&str> = addresses.iter().map(String::as_str).collect();
    let nodes = CardNodes::intro_only(&addresses).unwrap();
    let id_of = |address: &str| CardNodes::peer_id_bytes(address).unwrap();
    let elsewhere = id_of(&address(4));

    for (custodian, order) in [
        (Some(id_of(addresses[1])), [1, 0, 2]),
        (Some(id_of(addresses[0])), [0, 1, 2]),
        (Some(elsewhere), [0, 1, 2]),
        (None, [0, 1, 2]),
    ] {
        assert_eq!(
            nodes.starting_at(custodian.as_deref()),
            order.map(|index| addresses[index])
        );
    }
}
