// SPDX-License-Identifier: AGPL-3.0-only
//! Family F7, the contact card a user receives from outside (a QR, a link, a paste) and adds as a
//! contact (`pigeon-sdk`, module `contact_card`): the account and the node addresses it names.

use pigeon_sdk::contact_card::MAX_CARD_BYTES;
use pigeon_sdk::{AccountId, ContactCard, IdentityPqPublicKey, IdentityPublicKey};

use super::{Verdict, base_point, over_cap_seed, pick, same_bytes, seed};

/// The decoders, in selector order.
pub const DECODERS: [&str; 1] = ["contact_card::ContactCard::decode"];

/// Runs the decoder on the input after byte 0; `None` for an empty input.
#[must_use]
pub fn run(bytes: &[u8]) -> Option<Verdict> {
    let (&selector, input) = bytes.split_first()?;
    let (_, decoder) = pick(selector, &DECODERS);
    let accepted = ContactCard::decode(input).is_ok_and(|card| {
        same_bytes(decoder, &card.encode(), input);
        true
    });
    Some(Verdict { decoder, accepted })
}

/// Node addresses of the seeds: one per transport form a card names, each with a public example
/// peer id of `libp2p`.
const ADDRESSES: [&str; 3] = [
    "/ip4/192.0.2.1/tcp/4001/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA",
    "/ip6/2001:db8::1/udp/4001/quic-v1/p2p/12D3KooWBmwkafWE2fqfzS96VoTZhCMuTT5GSkTiRdCEG2YtXAJN",
    "/dns4/node.example.org/tcp/443/p2p/QmcgpsyWgH8Y8ajJz1Cu72KnS5uo2Aa2LpzU7kinSupNKC",
];

/// The account of the seed cards: the one of `fixed_account`, built with the keys of the SDK.
fn seed_account() -> Option<AccountId> {
    let identity = IdentityPublicKey::from_serialized(&base_point()).ok()?;
    let pq = IdentityPqPublicKey::from_bytes(&[0x71; 2592]).ok()?;
    Some(AccountId::of(&identity, &pq))
}

/// The seeds: cards of one, two and three nodes.
#[must_use]
pub fn seeds() -> Vec<Vec<u8>> {
    let Some(account) = seed_account() else {
        return Vec::new();
    };
    let mut seeds: Vec<Vec<u8>> = (1..=ADDRESSES.len())
        .filter_map(|count| {
            let addresses: Vec<String> = ADDRESSES[..count]
                .iter()
                .map(|text| (*text).to_owned())
                .collect();
            ContactCard::new(&account, &addresses).ok()
        })
        .map(|card| seed(0, &card.encode()))
        .collect();
    // The cap of a card.
    seeds.push(over_cap_seed(0, MAX_CARD_BYTES));
    seeds
}
