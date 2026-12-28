// SPDX-License-Identifier: AGPL-3.0-only
//! The short run of the decoder targets inside `just fuzz-check` (`docs/security/fuzzing.md`,
//! "Decoder targets"): every family's own `run`, the function its libFuzzer target calls, over its
//! generated seeds and a fixed set of mutations of them, with every oracle armed. No libFuzzer: the
//! inputs are the same on every run, so a red test names its input by family, seed and mutation.
//!
//! Each family must show that every decoder accepts some seed (an oracle that never sees an
//! accepted input proves nothing) and refuses some input; the session family accepts nothing, by
//! its oracle C5.

use std::collections::BTreeSet;

use pigeon_core::error::CoreError;
use pigeon_crypto::handle::name::HandleNameError;
use pigeon_crypto::identity_records::handle_entry::{HandleEntryError, PendingHandleEntry};
use pigeon_fuzz::decoders::opened_payload::{self, pair::Origin};
use pigeon_fuzz::decoders::{
    self, Verdict, blocks_wire, contact_card, directory_wire, grants_and_proofs, identity_records,
    linking, mailbox_wire, message_layers, notify_wire, session_message, tls_certificate,
    webp_image, yamux_frames,
};
use pigeon_fuzz::key_files;
use pigeon_proto::directory::handle_limits::DEFAULT_MAX_CLOCK_SKEW_SECONDS;
use pigeon_proto::handle_entry::{
    HANDLE_ENTRY_LIFETIME_SECONDS, HandleEntryEncodingError, HandleKind, HandleNameField,
    MAX_HANDLE_ENTRY_ENCODED, SignedHandleEntry,
};
use pigeon_proto::identity_records::NetworkId;
use pigeon_proto::payload_envelope::PayloadEnvelopeError;

/// One family as its target sees it.
struct Family {
    name: &'static str,
    decoders: &'static [&'static str],
    run: fn(&[u8]) -> Option<Verdict>,
    seeds: fn() -> Vec<Vec<u8>>,
}

const FAMILIES: [Family; 15] = [
    Family {
        name: "mailbox_wire",
        decoders: &mailbox_wire::DECODERS,
        run: mailbox_wire::run,
        seeds: mailbox_wire::seeds,
    },
    Family {
        name: "notify_wire",
        decoders: &notify_wire::DECODERS,
        run: notify_wire::run,
        seeds: notify_wire::seeds,
    },
    Family {
        name: "directory_wire",
        decoders: &directory_wire::DECODERS,
        run: directory_wire::run,
        seeds: directory_wire::seeds,
    },
    Family {
        name: "identity_records",
        decoders: &identity_records::DECODERS,
        run: identity_records::run,
        seeds: identity_records::seeds,
    },
    Family {
        name: "message_layers",
        decoders: &message_layers::DECODERS,
        run: message_layers::run,
        seeds: message_layers::seeds,
    },
    Family {
        name: "grants_and_proofs",
        decoders: &grants_and_proofs::DECODERS,
        run: grants_and_proofs::run,
        seeds: grants_and_proofs::seeds,
    },
    Family {
        name: "linking",
        decoders: &linking::DECODERS,
        run: linking::run,
        seeds: linking::seeds,
    },
    Family {
        name: "contact_card",
        decoders: &contact_card::DECODERS,
        run: contact_card::run,
        seeds: contact_card::seeds,
    },
    Family {
        name: "webp_image",
        decoders: &webp_image::DECODERS,
        run: webp_image::run,
        seeds: webp_image::seeds,
    },
    Family {
        name: "session_message",
        decoders: &session_message::DECODERS,
        run: session_message::run,
        seeds: session_message::seeds,
    },
    Family {
        name: "opened_payload",
        decoders: &opened_payload::DECODERS,
        run: opened_payload::run,
        seeds: opened_payload::seeds,
    },
    Family {
        name: "key_files",
        decoders: &key_files::DECODERS,
        run: key_files::run,
        seeds: key_files::seeds,
    },
    Family {
        name: "yamux_frames",
        decoders: &yamux_frames::DECODERS,
        run: yamux_frames::run,
        seeds: yamux_frames::seeds,
    },
    Family {
        name: "tls_certificate",
        decoders: &tls_certificate::DECODERS,
        run: tls_certificate::run,
        seeds: tls_certificate::seeds,
    },
    Family {
        name: "blocks_wire",
        decoders: &blocks_wire::DECODERS,
        run: blocks_wire::run,
        seeds: blocks_wire::seeds,
    },
];

/// The family named `name`.
fn family(name: &str) -> &'static Family {
    FAMILIES
        .iter()
        .find(|family| family.name == name)
        .unwrap_or_else(|| panic!("no family {name}"))
}

/// The targets of `fuzz/` that are not decoder targets: the T1 adapter's two and the run control.
const OTHER_TARGETS: [&str; 3] = ["zbus_message", "secret_service_reply", "canary"];

fn decoder_targets(names: impl IntoIterator<Item = String>) -> BTreeSet<String> {
    names
        .into_iter()
        .filter(|name| !OTHER_TARGETS.contains(&name.as_str()))
        .collect()
}

fn read(path: &std::path::Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

/// The names of the `[[bin]]` tables of a manifest: the `name` line that follows each header.
fn bin_names(manifest: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut in_bin = false;
    for line in manifest.lines().map(str::trim) {
        if line.starts_with('[') {
            in_bin = line == "[[bin]]";
        } else if in_bin && let Some(value) = line.strip_prefix("name = ") {
            names.push(value.trim_matches('"').to_owned());
            in_bin = false;
        }
    }
    names
}

/// The words of the `FUZZ_TARGETS=( ... )` array of a shell script.
fn fuzz_targets(script: &str) -> Vec<String> {
    const START: &str = "FUZZ_TARGETS=(";
    let Some(words) = script
        .split_once(START)
        .and_then(|(_, after)| after.split_once(')'))
        .map(|(words, _)| words)
    else {
        panic!("no FUZZ_TARGETS array");
    };
    words.split_whitespace().map(str::to_owned).collect()
}

#[test]
fn the_families_are_the_decoder_targets_of_the_folder_the_manifest_and_the_run() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let families: BTreeSet<String> = FAMILIES
        .iter()
        .map(|family| family.name.to_owned())
        .collect();
    assert_eq!(families.len(), FAMILIES.len(), "a family is listed twice");
    let folder = decoder_targets(
        std::fs::read_dir(root.join("fuzz_targets"))
            .expect("the fuzz_targets folder")
            .map(|entry| entry.expect("an entry").path())
            .filter(|path| path.extension().is_some_and(|extension| extension == "rs"))
            .filter_map(|path| Some(path.file_stem()?.to_str()?.to_owned())),
    );
    assert_eq!(folder, families, "fuzz/fuzz_targets/*.rs and FAMILIES");
    let bins = decoder_targets(bin_names(&read(&root.join("Cargo.toml"))));
    assert_eq!(
        bins, families,
        "the [[bin]] tables of fuzz/Cargo.toml and FAMILIES"
    );
    let run = decoder_targets(fuzz_targets(&read(
        &root.join("../tools/dev/fuzz/checks.sh"),
    )));
    assert_eq!(
        run, families,
        "FUZZ_TARGETS of tools/dev/fuzz/checks.sh and FAMILIES"
    );
}

#[test]
fn the_target_readers_take_only_the_bin_names_and_the_array_words() {
    let manifest = "[package]\nname = \"pigeon-fuzz\"\n[[bin]]\nname = \"a\"\npath = \"x\"\n\
                    [dependencies]\nname = \"b\"\n[[bin]]\nname = \"c\"\n";
    assert_eq!(bin_names(manifest), ["a", "c"]);
    let script = "# FUZZ_TARGETS\nFUZZ_TARGETS=(\n    a b\n    c\n)\nother=(d)\n";
    assert_eq!(fuzz_targets(script), ["a", "b", "c"]);
    assert_eq!(
        decoder_targets(["canary".to_owned(), "a".to_owned()]),
        BTreeSet::from(["a".to_owned()])
    );
}

/// The mutation sites of an input of `length` bytes: every position of the first 128 bytes, every
/// 61st below 16 KiB, and every position of the last 64 bytes, so a seed one byte past a cap is
/// also cut to the cap while a seed of hundreds of KiB stays a few hundred sites.
fn sites(length: usize) -> impl Iterator<Item = usize> {
    (0..length).filter(move |&position| {
        position < 128
            || (position < 16 * 1024 && position.is_multiple_of(61))
            || position + 64 >= length
    })
}

/// The fixed mutations of `seed` (byte 0, the selector, is kept): every cut at a mutation site,
/// three flips at each site, one byte inserted and one removed at each site, and the bytes doubled.
/// They are made one at a time, so a large seed never holds all its mutations in memory.
fn mutations(seed: &[u8]) -> impl Iterator<Item = Vec<u8>> + '_ {
    let doubled = std::iter::once([seed, &seed[1..]].concat());
    let at_sites = sites(seed.len().saturating_sub(1)).flat_map(move |site| {
        let at = site + 1;
        let flips = [0x01_u8, 0x80, 0xFF].into_iter().map(move |mask| {
            let mut flipped = seed.to_vec();
            flipped[at] ^= mask;
            flipped
        });
        let inserted = std::iter::once_with(move || {
            let mut inserted = seed.to_vec();
            inserted.insert(at, 0x00);
            inserted
        });
        let removed = std::iter::once_with(move || {
            let mut removed = seed.to_vec();
            removed.remove(at);
            removed
        });
        std::iter::once_with(move || seed[..at].to_vec())
            .chain(flips)
            .chain(inserted)
            .chain(removed)
    });
    doubled.chain(at_sites)
}

fn accepted_decoders<I: AsRef<[u8]>>(
    family: &Family,
    inputs: impl IntoIterator<Item = I>,
) -> BTreeSet<&'static str> {
    inputs
        .into_iter()
        .filter_map(|input| (family.run)(input.as_ref()))
        .filter(|verdict| verdict.accepted)
        .map(|verdict| verdict.decoder)
        .collect()
}

#[test]
fn every_family_has_seeds_and_every_seed_names_a_decoder_of_its_family() {
    for family in &FAMILIES {
        let seeds = (family.seeds)();
        assert!(!seeds.is_empty(), "{}: no seed", family.name);
        for seed in &seeds {
            let verdict =
                (family.run)(seed).unwrap_or_else(|| panic!("{}: an empty seed", family.name));
            assert!(
                family.decoders.contains(&verdict.decoder),
                "{}: {}",
                family.name,
                verdict.decoder
            );
        }
    }
}

#[test]
fn every_decoder_accepts_a_seed_so_its_re_encode_oracle_runs() {
    let mut missing = Vec::new();
    for family in FAMILIES
        .iter()
        .filter(|family| family.name != "session_message")
    {
        let accepted = accepted_decoders(family, (family.seeds)());
        missing.extend(
            family
                .decoders
                .iter()
                .filter(|decoder| !accepted.contains(*decoder))
                .map(|decoder| format!("{}: {decoder}", family.name)),
        );
    }
    assert!(missing.is_empty(), "no seed is accepted by {missing:#?}");
}

#[test]
fn the_session_family_opens_no_seed_and_no_mutation() {
    let family = family("session_message");
    let seeds = (family.seeds)();
    assert!(accepted_decoders(family, &seeds).is_empty());
    let mutated = seeds.iter().flat_map(|seed| mutations(seed));
    assert!(accepted_decoders(family, mutated).is_empty());
}

#[test]
fn every_decoder_refuses_an_empty_and_a_one_byte_input() {
    for family in &FAMILIES {
        for index in 0..family.decoders.len() {
            for body in [&[][..], &[0x00][..], &[0xFF][..]] {
                let verdict = (family.run)(&decoders::seed(index, body)).expect("a selector byte");
                // A status or an answer is one byte of `0x00` (ADR 0036 rule 4).
                if body == [0x00] && notify_wire::ONE_BYTE_DECODERS.contains(&verdict.decoder) {
                    assert!(verdict.accepted, "{}", verdict.decoder);
                    continue;
                }
                assert!(
                    !verdict.accepted,
                    "{}: {} accepted {} bytes",
                    family.name,
                    verdict.decoder,
                    body.len()
                );
            }
        }
    }
}

/// The verdict of `decoder` of the notify family on `body`.
fn notify_verdict(index: usize, body: &[u8]) -> bool {
    notify_wire::run(&decoders::seed(index, body)).is_some_and(|verdict| verdict.accepted)
}

#[test]
fn the_notify_exchanges_accept_whole_conversations_and_only_those() {
    // The node's side: each client byte answers one frame, and is `0x00`.
    assert!(notify_verdict(4, &[0x00, 0x00, 0x00]));
    assert!(!notify_verdict(4, &[0x00, 0x01]));
    assert!(!notify_verdict(4, &[0x02]));
    // The client's side: a status, then frames of `0x00` and `0x01`.
    assert!(notify_verdict(5, &[0x00, 0x01, 0x00]));
    assert!(!notify_verdict(5, &[0x00, 0x02]));
    assert!(!notify_verdict(5, &[0x03]));
    assert!(notify_verdict(5, &[0x01]));
    assert!(!notify_verdict(5, &[0x01, 0x00]), "a frame after a refusal");
}

#[test]
fn the_notify_time_script_ends_a_stream_at_the_answer_limit_and_not_before() {
    // 0x3b is 59 s with the status unanswered, 0x3c is 60 s (ADR 0036 rule 4).
    assert!(!notify_verdict(6, &[0x3b]));
    assert!(notify_verdict(6, &[0x3c]));
    assert!(notify_verdict(6, &[0x3b, 0x01]));
    // An answer in time keeps the stream open however long the script is.
    assert!(!notify_verdict(6, &[0x80, 0x3b, 0x80, 0x3b]));
}

#[test]
fn the_notify_readers_take_the_length_of_their_protocol_id() {
    for (index, length) in [(2_usize, 96_usize), (3, 97)] {
        assert!(notify_verdict(index, &vec![0x5a; length]));
        assert!(notify_verdict(index, &vec![0x5a; length + 40]));
        assert!(!notify_verdict(index, &vec![0x5a; length - 1]));
    }
    for (index, length) in [(0_usize, 96_usize), (1, 97)] {
        assert!(notify_verdict(index, &vec![0x5a; length]));
        assert!(!notify_verdict(index, &vec![0x5a; length - 1]));
        assert!(!notify_verdict(index, &vec![0x5a; length + 1]));
    }
}

#[test]
fn every_seed_body_runs_under_every_decoder_of_its_family() {
    for family in &FAMILIES {
        for seed in (family.seeds)() {
            for index in 0..family.decoders.len() {
                let verdict = (family.run)(&decoders::seed(index, &seed[1..]));
                assert!(verdict.is_some(), "{}", family.name);
            }
        }
    }
}

#[test]
fn the_fixed_mutations_of_every_seed_keep_every_oracle() {
    for family in &FAMILIES {
        let mut runs = 0_usize;
        for seed in (family.seeds)() {
            for input in mutations(&seed) {
                // A breached oracle or a panic of a decoder fails the test here.
                let _verdict = (family.run)(&input);
                runs += 1;
            }
        }
        assert!(runs > 100, "{}: {runs} runs", family.name);
    }
}

#[test]
#[should_panic(expected = "HIGH oracle C1 breached")]
fn the_re_encode_oracle_raises_on_a_different_encoding() {
    decoders::same_bytes("control", b"\x01\x02", b"\x01\x03");
}

#[test]
fn the_re_encode_oracle_passes_the_same_bytes() {
    decoders::same_bytes("control", b"\x01\x02", b"\x01\x02");
}

#[test]
#[should_panic(expected = "HIGH oracle C2 breached")]
fn the_read_bound_oracle_raises_on_one_byte_over_the_bound() {
    decoders::check_read_bound("control", 101, 100);
}

#[test]
fn the_read_bound_oracle_passes_a_read_up_to_the_bound() {
    decoders::check_read_bound("control", 100, 100);
}

#[test]
#[should_panic(expected = "HIGH oracle C3 breached")]
fn the_budget_oracle_raises_on_a_budget_not_handed_back() {
    decoders::check_budget_returned("control", 255, 256);
}

#[test]
fn the_budget_oracle_passes_a_budget_handed_back() {
    decoders::check_budget_returned("control", 256, 256);
}

#[test]
#[should_panic(expected = "HIGH oracle C3 breached")]
fn the_over_budget_oracle_raises_on_a_read_past_the_first_byte() {
    decoders::check_over_budget_read("control", 2);
}

#[test]
fn the_over_budget_oracle_passes_a_read_of_the_first_byte_only() {
    decoders::check_over_budget_read("control", 1);
}

#[test]
#[should_panic(expected = "HIGH oracle C4 breached")]
fn the_agreement_oracle_raises_when_two_decoders_disagree() {
    decoders::check_agreement("control", false, "they disagree");
}

#[test]
fn the_agreement_oracle_passes_when_two_decoders_agree() {
    decoders::check_agreement("control", true, "they disagree");
}

#[test]
#[should_panic(expected = "HIGH oracle C5 breached")]
fn the_forgery_oracle_raises_on_an_opened_message() {
    decoders::check_not_opened("control", true);
}

#[test]
fn the_forgery_oracle_passes_a_refused_message() {
    decoders::check_not_opened("control", false);
}

#[test]
fn the_received_block_oracle_passes_the_block_of_its_place() {
    let block = blocks_wire::first_of_two_blocks().expect("the first block of a whole answer");
    let (_, blocks) = blocks_wire::two_blocks();
    blocks_wire::check_block("control", &block, 0, &blocks);
}

#[test]
#[should_panic(expected = "HIGH oracle C12 breached")]
fn the_received_block_oracle_raises_on_another_place() {
    let block = blocks_wire::first_of_two_blocks().expect("the first block of a whole answer");
    let (_, blocks) = blocks_wire::two_blocks();
    blocks_wire::check_block(
        "control",
        &block,
        1,
        &[blocks[0].clone(), blocks[0].clone()],
    );
}

#[test]
#[should_panic(expected = "HIGH oracle C12 breached")]
fn the_received_block_oracle_raises_on_other_bytes() {
    let block = blocks_wire::first_of_two_blocks().expect("the first block of a whole answer");
    let (_, mut blocks) = blocks_wire::two_blocks();
    blocks[0][65_535] ^= 0x01;
    blocks_wire::check_block("control", &block, 0, &blocks);
}

#[test]
#[should_panic(expected = "HIGH oracle C12 breached")]
fn the_received_block_oracle_raises_on_a_wrong_last_flag() {
    let block = blocks_wire::first_of_two_blocks().expect("the first block of a whole answer");
    let (_, blocks) = blocks_wire::two_blocks();
    blocks_wire::check_block("control", &block, 0, &blocks[..1]);
}

/// Finding D1 (`docs/security/fuzzing.md`, "Findings"), the first crash of `directory_wire`: an
/// error response with an unknown code (`0x40`) was read as `UNSPECIFIED`, which encodes to other
/// bytes, so one response value had many encodings. The artifact is kept here byte for byte. The
/// decoder now refuses an unknown code, as the `/pigeon/mailbox/1` decoder does.
#[test]
fn finding_d1_an_unknown_directory_error_code_has_a_second_encoding() {
    let verdict = directory_wire::run(&[0x07, 0x32, 0x02, 0x08, 0x40]).expect("a selector byte");
    assert!(!verdict.accepted);
}

/// The twin of finding D1: a known error code in the same layout re-encodes to its bytes.
#[test]
fn a_known_directory_error_code_re_encodes_to_its_bytes() {
    let verdict = directory_wire::run(&[0x07, 0x32, 0x02, 0x08, 0x01]).expect("a selector byte");
    assert!(verdict.accepted);
}

/// Seeds 3 and 4 of `identity_records` are a handle entry and its withdrawal for the full-handle
/// key, seed 6 a handle record one byte over its cap, seeds 7 and 8 an entry and its withdrawal
/// for the name key; selector 3 is the handle decoder.
const HANDLE_ENTRY_SEED: usize = 3;
const HANDLE_WITHDRAWAL_SEED: usize = 4;
const HANDLE_OVER_CAP_SEED: usize = 6;
const HANDLE_NAME_ENTRY_SEED: usize = 7;
const HANDLE_NAME_WITHDRAWAL_SEED: usize = 8;
const HANDLE_DECODER: usize = 3;

/// The handle record of seed `index`, decoded by the product decoder.
fn handle_seed(index: usize) -> SignedHandleEntry {
    SignedHandleEntry::decode(&seed_body("identity_records", index))
        .unwrap_or_else(|refusal| panic!("seed {index} is not a handle record: {refusal}"))
}

/// Where the family's check of `entry` stopped, under the full-handle and under the name key: the
/// kind it passed, or the first refusal. The family run takes the same bytes with every oracle
/// armed, and its decoder accepts them.
fn handle_steps(entry: &SignedHandleEntry) -> [Result<HandleKind, HandleEntryError>; 2] {
    let bytes = entry.encode();
    let verdict = identity_records::run(&decoders::seed(HANDLE_DECODER, &bytes));
    assert!(
        verdict.is_some_and(|verdict| verdict.accepted),
        "the decoder refused a product encoding"
    );
    identity_records::check_handle_entry(&bytes).map(|checked| checked.map(|entry| entry.kind()))
}

/// The entry seeds of both keys, the full-handle one first, with `change` applied to their fields.
fn changed_handle(change: impl Fn(&mut SignedHandleEntry)) -> [SignedHandleEntry; 2] {
    [HANDLE_ENTRY_SEED, HANDLE_NAME_ENTRY_SEED].map(|seed| {
        let mut entry = handle_seed(seed);
        change(&mut entry);
        entry
    })
}

fn handle_named(name: &str) -> [SignedHandleEntry; 2] {
    changed_handle(|entry| {
        entry.fields.name = HandleNameField::new(name.as_bytes().to_vec())
            .unwrap_or_else(|refusal| panic!("{name}: {refusal}"));
    })
}

fn handle_published_at(published_at: u64) -> [SignedHandleEntry; 2] {
    changed_handle(|entry| entry.fields.published_at = published_at)
}

/// What the check says of a record of `kind` for the full-handle key and of one for the name key:
/// each passes under its own key and stops at the key step under the other.
const fn passes_under_its_own_key(
    kind: HandleKind,
) -> [[Result<HandleKind, HandleEntryError>; 2]; 2] {
    [
        [Ok(kind), Err(HandleEntryError::WrongIndexKey)],
        [Err(HandleEntryError::WrongIndexKey), Ok(kind)],
    ]
}

#[test]
fn a_handle_seed_passes_every_check_step_before_the_signatures_under_its_own_key_only() {
    for (kind, seeds) in [
        (
            HandleKind::Entry,
            [HANDLE_ENTRY_SEED, HANDLE_NAME_ENTRY_SEED],
        ),
        (
            HandleKind::Withdrawal,
            [HANDLE_WITHDRAWAL_SEED, HANDLE_NAME_WITHDRAWAL_SEED],
        ),
    ] {
        assert_eq!(
            seeds.map(|seed| handle_steps(&handle_seed(seed))),
            passes_under_its_own_key(kind),
            "{kind:?}"
        );
    }
    // The two edges of `published_at` the check still takes.
    let latest = identity_records::HANDLE_NOW + DEFAULT_MAX_CLOCK_SKEW_SECONDS;
    let oldest = identity_records::HANDLE_NOW - HANDLE_ENTRY_LIFETIME_SECONDS;
    for published_at in [latest, oldest] {
        assert_eq!(
            handle_published_at(published_at).map(|entry| handle_steps(&entry)),
            passes_under_its_own_key(HandleKind::Entry),
            "published at {published_at}"
        );
    }
}

/// The first byte of each handle seed is its kind, so the corpus starts from all four.
#[test]
fn the_handle_seeds_hold_the_four_kind_bytes() {
    let kinds = [
        HANDLE_ENTRY_SEED,
        HANDLE_WITHDRAWAL_SEED,
        HANDLE_NAME_ENTRY_SEED,
        HANDLE_NAME_WITHDRAWAL_SEED,
    ]
    .map(|seed| seed_body("identity_records", seed)[0]);
    assert_eq!(kinds, [0x03, 0x04, 0x05, 0x06]);
}

#[test]
fn the_handle_check_of_the_family_refuses_each_changed_field_at_its_own_step() {
    let other_network = NetworkId::new(b"pigeon-private-1".to_vec()).expect("a network id");
    let cases = [
        (
            "a name that is not canonical",
            handle_named("al!ce"),
            HandleEntryError::Name(HandleNameError::InvalidCharacter),
        ),
        (
            "a reserved name",
            handle_named("admin"),
            HandleEntryError::Name(HandleNameError::Reserved),
        ),
        (
            "another network",
            changed_handle(|entry| entry.fields.network_id = other_network.clone()),
            HandleEntryError::WrongNetwork,
        ),
        (
            "one second past the skew",
            handle_published_at(identity_records::HANDLE_NOW + DEFAULT_MAX_CLOCK_SKEW_SECONDS + 1),
            HandleEntryError::PublishedInFuture,
        ),
        (
            "one second past the lifetime",
            handle_published_at(identity_records::HANDLE_NOW - HANDLE_ENTRY_LIFETIME_SECONDS - 1),
            HandleEntryError::Expired,
        ),
        (
            "an identity key of another type",
            changed_handle(|entry| entry.fields.identity_public_key[0] = 0x06),
            HandleEntryError::InvalidKey,
        ),
        (
            "an account the keys do not hash to",
            changed_handle(|entry| entry.fields.account_id[0] ^= 0x01),
            HandleEntryError::WrongAccount,
        ),
        (
            "a name the index keys are not for",
            handle_named("bob"),
            HandleEntryError::WrongIndexKey,
        ),
    ];
    for (what, entries, refusal) in cases {
        for entry in entries {
            assert_eq!(handle_steps(&entry), [Err(refusal); 2], "{what}");
        }
    }
}

#[test]
fn the_handle_check_refuses_by_the_encoding_what_the_decoder_refuses() {
    let over_cap = seed_body("identity_records", HANDLE_OVER_CAP_SEED);
    let too_large = HandleEntryError::Encoding(HandleEntryEncodingError::TooLarge(
        MAX_HANDLE_ENTRY_ENCODED + 1,
    ));
    assert_eq!(over_cap.len(), MAX_HANDLE_ENTRY_ENCODED + 1);
    assert_eq!(
        identity_records::check_handle_entry(&over_cap).map(Result::err),
        [Some(too_large); 2]
    );
    let verdict =
        identity_records::run(&decoders::seed(HANDLE_DECODER, &over_cap)).expect("a selector byte");
    assert!(!verdict.accepted);
}

/// The pending entry the family's check makes of seed `index` under the full-handle key.
fn checked_handle_seed(index: usize) -> Result<PendingHandleEntry, HandleEntryError> {
    let [full_handle, _] =
        identity_records::check_handle_entry(&seed_body("identity_records", index));
    full_handle
}

#[test]
#[should_panic(expected = "HIGH oracle C4 breached")]
fn the_handle_agreement_raises_on_another_encoding_refusal() {
    identity_records::check_handle_agreement(
        "control",
        &[],
        &Err(HandleEntryEncodingError::Truncated),
        &Err(HandleEntryError::Encoding(
            HandleEntryEncodingError::NotCanonical,
        )),
    );
}

#[test]
#[should_panic(expected = "HIGH oracle C4 breached")]
fn the_handle_agreement_raises_when_the_check_passes_a_refused_encoding() {
    identity_records::check_handle_agreement(
        "control",
        &seed_body("identity_records", HANDLE_ENTRY_SEED),
        &Err(HandleEntryEncodingError::NotCanonical),
        &checked_handle_seed(HANDLE_ENTRY_SEED),
    );
}

#[test]
#[should_panic(expected = "HIGH oracle C4 breached")]
fn the_handle_agreement_raises_when_the_check_refuses_an_accepted_encoding() {
    identity_records::check_handle_agreement(
        "control",
        &seed_body("identity_records", HANDLE_ENTRY_SEED),
        &Ok(handle_seed(HANDLE_ENTRY_SEED)),
        &Err(HandleEntryError::Encoding(
            HandleEntryEncodingError::NotCanonical,
        )),
    );
}

#[test]
#[should_panic(expected = "HIGH oracle C4 breached")]
fn the_handle_agreement_raises_when_the_check_passes_another_entry() {
    identity_records::check_handle_agreement(
        "control",
        &seed_body("identity_records", HANDLE_ENTRY_SEED),
        &Ok(handle_seed(HANDLE_ENTRY_SEED)),
        &checked_handle_seed(HANDLE_WITHDRAWAL_SEED),
    );
}

#[test]
fn the_handle_agreement_passes_the_check_of_the_decoded_bytes_and_a_later_refusal() {
    let body = seed_body("identity_records", HANDLE_ENTRY_SEED);
    let decoded = Ok(handle_seed(HANDLE_ENTRY_SEED));
    identity_records::check_handle_agreement(
        "control",
        &body,
        &decoded,
        &checked_handle_seed(HANDLE_ENTRY_SEED),
    );
    identity_records::check_handle_agreement(
        "control",
        &body,
        &decoded,
        &Err(HandleEntryError::WrongIndexKey),
    );
    identity_records::check_handle_agreement(
        "control",
        &[],
        &Err(HandleEntryEncodingError::Truncated),
        &Err(HandleEntryError::Encoding(
            HandleEntryEncodingError::Truncated,
        )),
    );
}

/// The body of the seed of `family` at `index`, without its selector byte.
fn seed_body(family: &str, index: usize) -> Vec<u8> {
    let seeds = (self::family(family).seeds)();
    seeds[index][1..].to_vec()
}

/// What the open of the seed `index` of `opened_payload` from `origin` handed out.
fn opened_seed(origin: Origin, index: usize) -> opened_payload::Opened {
    opened_payload::open(origin, &seed_body("opened_payload", index))
        .unwrap_or_else(|| panic!("the padding refused seed {index}"))
        .unwrap_or_else(|_| panic!("seed {index} was refused"))
}

/// Seed 0 of `opened_payload` is a text with its id and sender time from another account, seed 1 a
/// write grant from another account, seed 3 a one-entry batch from an own device, seed 5 an
/// acknowledgement alone and seed 6 a text with its id, an acknowledgement and its time, both from
/// another account. Seeds 8 to 13 are the refusals of the sender time (`TIME_REFUSALS`).
const TEXT_SEED: usize = 0;
const GRANT_SEED: usize = 1;
const BATCH_SEED: usize = 3;
const ACK_SEED: usize = 5;
const TEXT_AND_ACK_SEED: usize = 6;

/// The seeds of `opened_payload` that the sender time rule or its length rule refuses, with the
/// reason: a text with no time, a time with no text, a time body of 7 and of 9 bytes, a second time
/// entry, and a time beside an acknowledgement only.
const TIME_REFUSALS: [(usize, PayloadEnvelopeError); 6] = [
    (8, PayloadEnvelopeError::TextWithoutSenderTime),
    (9, PayloadEnvelopeError::SenderTimeWithoutText),
    (10, PayloadEnvelopeError::BodyLengthNotFixed),
    (11, PayloadEnvelopeError::BodyLengthNotFixed),
    (12, PayloadEnvelopeError::KindOutOfOrder),
    (13, PayloadEnvelopeError::SenderTimeWithoutText),
];

#[test]
fn the_payload_readers_refuse_each_sender_time_seed_with_its_reason() {
    for (index, reason) in TIME_REFUSALS {
        let refused =
            opened_payload::open(Origin::OtherAccount, &seed_body("opened_payload", index))
                .expect("the padding takes a seed");
        assert_eq!(
            refused.err(),
            Some(CoreError::PayloadEnvelope(reason)),
            "seed {index}"
        );
    }
}

#[test]
fn every_text_seed_that_opens_ends_with_its_sender_time_entry() {
    for index in [TEXT_SEED, TEXT_AND_ACK_SEED] {
        let payload = seed_body("opened_payload", index);
        assert_eq!(
            payload[payload.len() - 13..payload.len() - 8],
            [0x10, 0, 0, 0, 8],
            "seed {index}"
        );
        // The seed opens, so the reader took the time entry beside the text.
        let _opened = opened_seed(Origin::OtherAccount, index);
    }
}

#[test]
fn the_payload_readers_refuse_a_batch_from_another_account_by_the_kind_rule() {
    let refused = opened_payload::open(
        Origin::OtherAccount,
        &seed_body("opened_payload", BATCH_SEED),
    )
    .expect("the padding takes a seed");
    assert_eq!(
        refused.err(),
        Some(CoreError::PayloadEnvelope(
            PayloadEnvelopeError::GrantBatchFromAnotherAccount
        ))
    );
}

#[test]
fn the_payload_readers_refuse_a_text_from_an_own_device_by_the_kind_rule() {
    let refused = opened_payload::open(Origin::OwnDevice, &seed_body("opened_payload", TEXT_SEED))
        .expect("the padding takes a seed");
    assert_eq!(
        refused.err(),
        Some(CoreError::PayloadEnvelope(
            PayloadEnvelopeError::OwnPayloadNotGrantBatch
        ))
    );
}

#[test]
fn the_payload_readers_open_a_batch_from_an_own_device_and_a_text_from_another_account() {
    // The twins of the two refusals: the same bodies open from the origin the kind rule allows,
    // so the refusals come from the rule, not from the seal or the session.
    let batch = opened_seed(Origin::OwnDevice, BATCH_SEED);
    opened_payload::check_kind_rule("control", Origin::OwnDevice, &batch);
    let text = opened_seed(Origin::OtherAccount, TEXT_SEED);
    opened_payload::check_kind_rule("control", Origin::OtherAccount, &text);
}

#[test]
fn the_payload_readers_refuse_a_payload_padded_past_the_largest_size_before_any_seal() {
    let largest = pigeon_core::padding::MAX_RATCHET_PAYLOAD_BYTES;
    assert!(opened_payload::open(Origin::OtherAccount, &vec![0; largest + 1]).is_none());
    assert!(opened_payload::open(Origin::OtherAccount, &vec![0; largest]).is_some());
}

#[test]
#[should_panic(expected = "HIGH oracle C1 breached")]
fn the_opened_payload_re_encode_raises_on_a_text_byte_the_open_did_not_hand_out() {
    let opened = opened_seed(Origin::OtherAccount, TEXT_SEED);
    let mut payload = seed_body("opened_payload", TEXT_SEED);
    // The first text byte: version, entry header, text body version.
    payload[1 + 5 + 1] ^= 0x01;
    opened_payload::check_re_encode("control", &opened, &payload);
}

#[test]
#[should_panic(expected = "HIGH oracle C1 breached")]
fn the_opened_payload_re_encode_raises_on_a_message_id_byte_the_open_did_not_hand_out() {
    let opened = opened_seed(Origin::OtherAccount, TEXT_SEED);
    let mut payload = seed_body("opened_payload", TEXT_SEED);
    // The last id byte: the sender time entry (a header and 8 bytes) follows it.
    let last_id_byte = payload.len() - 1 - (5 + 8);
    payload[last_id_byte] ^= 0x01;
    opened_payload::check_re_encode("control", &opened, &payload);
}

#[test]
#[should_panic(expected = "HIGH oracle C1 breached")]
fn the_opened_payload_re_encode_raises_on_a_sender_time_byte_the_open_did_not_hand_out() {
    let opened = opened_seed(Origin::OtherAccount, TEXT_SEED);
    let mut payload = seed_body("opened_payload", TEXT_SEED);
    let last = payload.len() - 1;
    payload[last] ^= 0x01;
    opened_payload::check_re_encode("control", &opened, &payload);
}

#[test]
#[should_panic(expected = "HIGH oracle C1 breached")]
fn the_opened_payload_re_encode_raises_on_an_acknowledgement_byte_the_open_did_not_hand_out() {
    let opened = opened_seed(Origin::OtherAccount, ACK_SEED);
    let mut payload = seed_body("opened_payload", ACK_SEED);
    let last = payload.len() - 1;
    payload[last] ^= 0x01;
    opened_payload::check_re_encode("control", &opened, &payload);
}

#[test]
#[should_panic(expected = "HIGH oracle C1 breached")]
fn the_opened_payload_re_encode_raises_on_a_grant_field_the_open_did_not_hand_out() {
    let opened = opened_seed(Origin::OtherAccount, GRANT_SEED);
    let mut payload = seed_body("opened_payload", GRANT_SEED);
    let last = payload.len() - 1;
    payload[last] ^= 0x01;
    opened_payload::check_re_encode("control", &opened, &payload);
}

#[test]
#[should_panic(expected = "HIGH oracle C1 breached")]
fn the_opened_payload_re_encode_raises_on_a_batch_sender_the_open_did_not_hand_out() {
    let opened = opened_seed(Origin::OwnDevice, BATCH_SEED);
    let mut payload = seed_body("opened_payload", BATCH_SEED);
    // The first byte of the account id of the one entry: version, entry header, batch header.
    payload[1 + 5 + 3] ^= 0x01;
    opened_payload::check_re_encode("control", &opened, &payload);
}

#[test]
fn the_opened_payload_re_encode_passes_the_payload_it_opened() {
    for (origin, index) in [
        (Origin::OtherAccount, TEXT_SEED),
        (Origin::OtherAccount, GRANT_SEED),
        (Origin::OwnDevice, BATCH_SEED),
        (Origin::OtherAccount, ACK_SEED),
        (Origin::OtherAccount, TEXT_AND_ACK_SEED),
    ] {
        let opened = opened_seed(origin, index);
        opened_payload::check_re_encode("control", &opened, &seed_body("opened_payload", index));
    }
}

#[test]
#[should_panic(expected = "HIGH oracle C4 breached")]
fn the_kind_rule_oracle_raises_on_a_text_read_as_from_an_own_device() {
    let opened = opened_seed(Origin::OtherAccount, TEXT_SEED);
    opened_payload::check_kind_rule("control", Origin::OwnDevice, &opened);
}

#[test]
#[should_panic(expected = "HIGH oracle C4 breached")]
fn the_kind_rule_oracle_raises_on_a_batch_read_as_from_another_account() {
    let opened = opened_seed(Origin::OwnDevice, BATCH_SEED);
    opened_payload::check_kind_rule("control", Origin::OtherAccount, &opened);
}
