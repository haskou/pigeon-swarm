// SPDX-License-Identifier: AGPL-3.0-only
//! The seeds of both targets, generated in code by the `zbus` builder (holder H7): no binary corpus in
//! the repository. Each reply shape of the adapter and each error name of its table, in both byte
//! orders, carries [`SERIAL_MARKER`] as its reply serial, so the fake bus can make it answer any call.
//!
//! `just fuzz-run` names an empty corpus folder in [`SEED_FOLDER_VARIABLE`]; the `init` of a target
//! writes the seeds there before libFuzzer reads the folder (`LLVMFuzzerInitialize` runs first).

use std::collections::HashMap;
use std::fs;
use std::num::NonZeroU32;
use std::path::Path;

use zbus::wire::Endian;
use zbus::{Message, ObjectPath, Variant};

use crate::frame::SERIAL_MARKER;
use crate::message_target::selector_of;
use crate::reply_target::STEPS;
use crate::script::{
    CLIENT_NAME, FIXED_TAG, MARK_PATHS, MARK_SERVICE, MARKER_VALUE, SERVICE_OWNER, WITNESS,
};

/// The variable `just fuzz-run` names the corpus folder in.
pub const SEED_FOLDER_VARIABLE: &str = "PIGEON_FUZZ_SEED_DIR";

/// The error names of the adapter's table (module `classify`), and one it does not know.
pub const ERROR_NAMES: [&str; 6] = [
    "org.freedesktop.DBus.Error.ServiceUnknown",
    "org.freedesktop.DBus.Error.NameHasNoOwner",
    "org.freedesktop.DBus.Error.UnknownMethod",
    "org.freedesktop.Secret.Error.IsLocked",
    "org.freedesktop.Secret.Error.NoSession",
    "org.freedesktop.DBus.Error.Failed",
];

/// Answers to the SASL lines: honest, refused, an error, a short GUID, and the line feed of row F1.
pub const SASL_ANSWERS: [&[u8]; 5] = [
    b"OK 0123456789abcdef0123456789abcdef\r\nAGREE_UNIX_FD\r\n",
    b"REJECTED EXTERNAL\r\n",
    b"ERROR\r\n",
    b"OK 0123\r\n",
    b"\n",
];

/// The input of harness fault H1 (`docs/security/fuzzing.md`, "Harness faults"; artifact
/// `crash-9c86efaae9de08c33e859b23a25418c2f03719ad` of the 2026-11-22 run): a create, step 7, an error
/// frame whose header claims about 9 MiB. A signal had interrupted a read of the fake bus during the
/// honest prepare of its create chain; the bytes themselves never reach that prepare. Kept as a seed so
/// every run starts from it again.
pub const HARNESS_FAULT_H1_INPUT: &[u8] = &[
    0x02, 0x07, 0x00, 0x6c, 0x03, 0x00, 0x01, 0x09, 0x00, 0x00, 0x00, 0x29, 0x00, 0x00, 0x00, 0x05,
    0x01, 0x8f, 0x00, 0xa1, 0x5e, 0xa1, 0x5e, 0x07, 0x2e, 0x72, 0x6f, 0x72, 0x2e, 0x4e, 0x6f, 0x53,
    0x65, 0x73, 0x73, 0x69, 0x6f, 0x6e, 0xfe, 0x00, 0x00, 0x05, 0x01, 0x75, 0x00, 0xa1, 0x5e, 0xa1,
    0x5e, 0x07, 0x01, 0x73, 0x00, 0x04, 0x2b, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0xbe, 0x65, 0x65,
    0x64, 0x00,
];

/// The knobs every operation is seeded with, honestly, at a step that reaches nothing.
pub const KNOB_SEEDS: [u8; 11] = [
    0, 1, 2, 3, 0b100, 0b1000, 0b1_0000, 0b10_0000, 0b11_1000, 0b100_0000, 0b101_1000,
];

fn path(text: &'static str) -> ObjectPath<'static> {
    ObjectPath::from_static_str_unchecked(text)
}

const ITEM: &str = "/org/freedesktop/secrets/collection/login/1";
const COLLECTION: &str = "/org/freedesktop/secrets/collection/login";
const SESSION: &str = "/org/freedesktop/secrets/session/s1";

/// One frame of each reply shape and error name, in `endian`, answering [`SERIAL_MARKER`].
///
/// # Errors
///
/// The error of `zbus` when a seed cannot be built (a harness fault).
pub fn reply_frames(endian: Endian) -> zbus::Result<Vec<Message>> {
    let call = Message::method_call("/", "Seed").build(&())?;
    let header = call.header();
    let serial = NonZeroU32::new(SERIAL_MARKER);
    let reply = || {
        Message::method_return(&header)
            .reply_serial(serial)
            .sender(SERVICE_OWNER)
            .endian(endian)
    };
    let attributes = HashMap::from([("service", MARK_SERVICE), ("store", FIXED_TAG)]);
    let mut frames = vec![
        reply().build(&CLIENT_NAME)?,
        reply().build(&(Variant::new(""), path(SESSION)))?,
        reply().build(&path(COLLECTION))?,
        reply().build(&path("/"))?,
        reply().build(&Variant::new(false))?,
        reply().build(&Variant::new(true))?,
        reply().build(&Variant::new(vec![path(COLLECTION)]))?,
        reply().build(&(vec![path(ITEM)], Vec::<ObjectPath<'_>>::new()))?,
        reply().build(&(Vec::<ObjectPath<'_>>::new(), Vec::<ObjectPath<'_>>::new()))?,
        reply().build(&Variant::from(attributes))?,
        reply().build(&(path(ITEM), path("/")))?,
        reply().build(&((
            path(SESSION),
            Vec::<u8>::new(),
            MARKER_VALUE.to_vec(),
            "application/octet-stream",
        ),))?,
    ];
    for name in ERROR_NAMES {
        frames.push(
            Message::error(&header, name)
                .reply_serial(serial)
                .sender(SERVICE_OWNER)
                .endian(endian)
                .build(&"seed")?,
        );
    }
    // The two readings of a mark search at either end of the mark window (spec section 3.15.5, The
    // bus), after the error names so the indices above stay: the mark only in the locked list, and
    // the mark unlocked.
    frames.push(reply().build(&(Vec::<ObjectPath<'_>>::new(), vec![path(MARK_PATHS[0])]))?);
    frames.push(reply().build(&(vec![path(MARK_PATHS[0])], Vec::<ObjectPath<'_>>::new()))?);
    // The witness search (spec section 3.15.5, The witness of a name), last so the indices above stay:
    // one unlocked witness, and a witness only in the locked list.
    frames.push(reply().build(&(vec![path(WITNESS)], Vec::<ObjectPath<'_>>::new()))?);
    frames.push(reply().build(&(Vec::<ObjectPath<'_>>::new(), vec![path(WITNESS)]))?);
    Ok(frames)
}

fn frames_in_both_orders() -> zbus::Result<Vec<(Endian, Vec<u8>)>> {
    let mut frames = Vec::new();
    for endian in [Endian::Little, Endian::Big] {
        for message in reply_frames(endian)? {
            frames.push((endian, message.data().to_vec()));
        }
    }
    Ok(frames)
}

/// The seeds of `zbus_message`: the selector of the byte order, then a frame.
///
/// # Errors
///
/// As [`reply_frames`].
pub fn parser_seeds() -> zbus::Result<Vec<Vec<u8>>> {
    Ok(frames_in_both_orders()?
        .into_iter()
        .map(|(endian, bytes)| [vec![selector_of(endian)], bytes].concat())
        .collect())
}

/// The seeds of `secret_service_reply`: every operation at every step with every frame, the SASL
/// answers at step 0, every operation honest with each knob at a step that reaches nothing, and the
/// input of harness fault H1.
///
/// # Errors
///
/// As [`reply_frames`].
pub fn reply_seeds() -> zbus::Result<Vec<Vec<u8>>> {
    let frames = frames_in_both_orders()?;
    let mut seeds = Vec::new();
    for operation in 0..5_u8 {
        for answer in SASL_ANSWERS {
            seeds.push([&[operation, 0, 0][..], answer].concat());
        }
        for step in 1..STEPS - 1 {
            for (_, frame) in &frames {
                seeds.push([&[operation, step, 0][..], frame].concat());
            }
        }
        for knobs in KNOB_SEEDS {
            seeds.push(vec![operation, STEPS - 1, knobs]);
        }
    }
    seeds.push(HARNESS_FAULT_H1_INPUT.to_vec());
    Ok(seeds)
}

/// Writes `seeds` into `folder` as `seed-NNNNN`, keeping files already there; returns how many it wrote.
///
/// # Errors
///
/// Any error of creating the folder or writing a file.
pub fn write_seeds(folder: &Path, seeds: &[Vec<u8>]) -> std::io::Result<usize> {
    fs::create_dir_all(folder)?;
    let mut written = 0;
    for (index, seed) in seeds.iter().enumerate() {
        let file = folder.join(format!("seed-{index:05}"));
        if !file.exists() {
            fs::write(file, seed)?;
            written += 1;
        }
    }
    Ok(written)
}

/// Writes `seeds` into the folder [`SEED_FOLDER_VARIABLE`] names, when it is set: the `init` of a
/// target, so `just fuzz-run` starts from them.
pub fn write_seeds_from_the_environment(seeds: impl FnOnce() -> zbus::Result<Vec<Vec<u8>>>) {
    let Some(folder) = std::env::var_os(SEED_FOLDER_VARIABLE) else {
        return;
    };
    let Ok(seeds) = seeds() else {
        crate::breach::harness_fault("the seeds cannot be built");
    };
    if write_seeds(Path::new(&folder), &seeds).is_err() {
        crate::breach::harness_fault("the seeds cannot be written");
    }
}
