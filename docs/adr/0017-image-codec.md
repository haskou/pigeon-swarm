<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0017 — Image codec: decoders, encoder, the webview rule and where the code lives

- Status: **Accepted** (2026-10-24, security-lead approval SL-R2-PS302 on card PS-302, after the changes review
  SL-R-PS302; the approval's fix-before-QA list applied by TD-PS302-f1; QA-PS302 verified) for the decoders and
  their order (sections 2.2, 2.4 and 2.5), rules IC1 to IC11, the webview rule IC7 with the webview policy of section
  2.6, the source formats (section 2.7) and the crate location (section 2.8, the technical director's decision within
  spec §2.2 and ADR 0004).
  **The encoder choice of section 2.3 stays Proposed:** the security-lead ruling on the `unsafe` SIMD layer below
  `zenwebp` (question Q1, keep or swap to `webpkit`) is card PS-355, and the encoder dependency enters
  `crates/image/Cargo.toml` only after that ruling. **Still open:** Q2, the residual of IC7 (the platform decodes a
  valid PNG of attacker-chosen pixels), which has no security-lead ruling yet and is not accepted by this status
  (card PS-355, with the user's signature); Q3, the limits. The other questions of section 5 keep their owners. Values
  the user fixed are marked as such; **every value marked proposed stays proposed** until its question is answered.
- Date: 2026-10-24
- Author: TD-PS302, reworked by TD-PS302-r2 (technical-director) · Reviewer: security-lead
- Spec: `docs/architecture/v1-design.md` §1 (decision log: "Profile images and presence", 2026-10-23; "Stickers are
  static and animated from the start", 2026-10-24), §2.1 and §2.2 (crates and dependency rules), §3.1 (profile images:
  WebP, lossy VP8 only, simple form; Rust-only decoding; the sender always re-encodes), §8 (seam 5, the sticker image
  format ADR)
- Inputs: spike PS-303 (`internal/spikes/PS303-webp-encoder.md`, verdict PASS, encoder `zenwebp` 0.4.4); ADR 0004
  (crate graph, binding table in section 3); ADR 0016 section 2.5 (link previews: the requirements it hands to this
  ADR); the probe of section 7 (run on 2026-10-24 for this card).
- Non-goals: any code; adding a dependency to a `Cargo.toml` or the lockfile (the implementation cards do it,
  section 4); the sticker image format and its decoder policy (card PS-314, section 2.9 says how this ADR leaves
  room); the preview fetch (ADR 0016); the `Profile` record (spec §3.10.3); scheduling of the sender's work on the
  web (worker or thread, client card); editing the spec (section 4, "Spec", says where the spec carries the
  crate, and section 6 says where the decision-log row is).

## 1. Context

Spec §3.1 fixes the format of every profile picture (lossy VP8 WebP, simple form, exact sizes, byte caps) and the
trust rule: pictures arrive from the network inside a signed record, so they are untrusted; decoding happens **in
Rust, never in libwebp or the webview**; the sender always re-encodes. It does not say which crate decodes, which
crate encodes, what happens before the webview shows a picture, which source formats the sender accepts, or where
the code lives. Four things now depend on those answers:

1. **The encoder.** Neither browsers (WebKit has no canvas WebP encoder) nor the webview can be trusted to produce
   the accepted form, so the client encodes in Rust. Spike PS-303 compared nine pure-Rust encoders and recommends
   `zenwebp` 0.4.4, with `webpkit` 0.1.0 as the fallback; it left four decisions to the technical director: the
   `zenwebp` licence history, the yanked 0.4.5, the `unsafe` in its SIMD dependencies, and the receiver side (its
   risk 4 says the receiver could leave decoding to the platform, which spec §3.1 forbids).
2. **The decoder of received pictures** (profile thumbnails and originals, and the link-preview picture of ADR 0016).
3. **The decoders of the sender's source files.** A user picks a camera JPEG or a PNG as an avatar; a preview
   picture comes from an arbitrary web site (ADR 0016 §2.5 proposes JPEG and PNG and leaves them to this ADR). Each
   is a new decoder on untrusted bytes.
4. **The webview.** ADR 0016 §2.5 proposes "the webview is given only a picture that our own code generated (a PNG
   regenerated from the decode)" and says the image codec ADR owns the rule.

The workspace had no image dependency when this ADR was decided (`Cargo.lock`, 2026-10-24).

## 2. Decision

### 2.1 Rules (cited by number from other documents)

| Rule | Text |
|---|---|
| **IC1** | **Two policies, two entry points.** *Received* images (from the network) accept only the simple lossy WebP of spec §3.1. *Source* images (a file the user picked, or a picture a site served to the sender) accept JPEG, PNG and WebP (IC5). They never share a code path that widens the received policy. |
| **IC2** | **Check before allocating, at the size the decoder really allocates.** Our code reads width and height from the header **of the chunk or segment the decoder allocates from** (for WebP that is the inner `VP8 ` or `VP8L` header, not the `VP8X` canvas) and compares width, height and the decoder's **native output bytes** (`width x height x native bytes per pixel`, with `checked_mul`; 4 B/px for RGBA8, 8 B/px for RGBA16) plus the converted RGB8 copy with the limits of the role (sections 2.4, 2.5) **before** a decoder allocates pixel memory. The libraries' own limits are a second line, not the first (section 7 shows why). One transient allocation is outside IC2 and `set_memory_limit`: `image-webp`'s `init_partitions` allocates each extra partition from a 24-bit size field (up to 16 MiB, zeroed, freed when `read_exact` hits EOF) before reading it; it is bounded. |
| **IC3** | **One frame only.** An animated picture is refused, never cut to its first frame (animated WebP, PNG with an `acTL` chunk; a GIF is not an accepted format). |
| **IC4** | **WebP: our strict container check first.** Received bytes must be a RIFF container with exactly one `VP8 ` chunk and nothing else (the form spec §3.1 names; VP8L, VP8X, ALPH, ANIM, ICCP, EXIF, XMP, trailing bytes and size mismatches are refused) before the decoder sees them. The same parser, extended to the chunk list of section 2.5, serves the source path. **Canonical form:** every chunk of odd size is followed by exactly one pad byte that is `0x00`; a non-zero pad byte, a missing pad byte or a RIFF size field that does not equal the length minus 8 is refused, so one picture has one encoding. The decoder is never asked to decide what is accepted. |
| **IC5** | **Source formats: JPEG, PNG and WebP, detected by magic bytes** (never by file name or MIME type). Everything else is refused with a typed error, in particular **HEIC/HEIF, AVIF, GIF, BMP, TIFF, ICO, JPEG XL and SVG** (a document, not a picture, ADR 0016 §2.5). |
| **IC6** | **Metadata is never copied.** Every output is rebuilt from pixels, so location, camera data, ICC profiles, comments and thumbnails are dropped (spec §3.1). The one thing read from a source is the JPEG EXIF orientation (section 2.5). |
| **IC7** | **The webview only receives PNG generated by our code** (section 2.6): bytes we encoded from pixels our decoders produced, never a received, picked or downloaded byte. **Enforced first by a webview policy** (a content-security policy and a request filter that refuse every image source but our own, plus a renderer that never emits an image element) and only second by a type and a source scan. |
| **IC8** | **Pixels are RGB, 8 bits, no alpha, in v1.** Alpha is flattened by the sender before encoding (section 2.5); the pixel type is open for alpha so PS-314 can add it. |
| **IC9** | **The sender checks its own output.** An encoded picture must pass the received-image check (IC4, IC2 with the role's limits) before it is put in a record. |
| **IC10** | **Pins and review.** Codec crates are pinned with `=`; a bump needs a technical-director review, a green `cargo deny`, the hostile-file corpus and the fuzz targets of this ADR to pass. |
| **IC11** | **Decoding is bounded per view** (section 2.4): a decoded picture is cached by content hash, the number of concurrent decodes is capped, and an original is decoded only when the user opens it, so a flood of valid pictures cannot become a CPU or memory denial of service. |

### 2.2 Decoders

Each decoder is a pure-Rust crate, used with the smallest feature set that builds. All three are also what the
`image` crate 0.25.9 uses for these formats (`image-webp` 0.2, `png` 0.18, `zune-jpeg` 0.5.15), so they are the
most exercised pure-Rust choices; the umbrella `image` crate itself is **not** used (more formats, one more layer,
no gain).

| Format | Crate and pin | Licence (crates.io API, 2026-10-24) | `unsafe` in own source | Notes |
|---|---|---|---|---|
| WebP | `image-webp` `=0.2.4` (published 2025-08-27; 93.9 M downloads; repository pushed 2026-05-08) | `MIT OR Apache-2.0` | none: `#![forbid(unsafe_code)]` | Two dependencies, `byteorder-lite` and `quick-error`. Decodes lossy, lossless and animated; IC4 and IC3 keep it to what we accept. **Its `VP8X` path takes the picture size from the canvas, while the frame buffers are allocated from the inner `VP8 ` header** (section 7, probe 5): IC2 reads the inner header. |
| PNG | `png` `=0.18.1` (2026-02-14; 276 M downloads; repository pushed 2026-09-23); `default-features = false` | `MIT OR Apache-2.0` | none: `#![forbid(unsafe_code)]` | Decoding uses `fdeflate` (`forbid(unsafe_code)`); the SIMD checksums `crc32fast` and `simd-adler32` contain `unsafe` (see below). The same crate is the PNG **encoder** of IC7. |
| JPEG | `zune-jpeg` `=0.5.15` (2026-03-26; 140 M downloads; repository pushed 2026-10-23) with `default-features = false, features = ["std"]` | `MIT OR Apache-2.0 OR Zlib` (and `zune-core` 0.5.3, same) | none **with these features**: the crate sets `forbid(unsafe_code)` unless its `x86` or `neon` feature is on, and both are on by default | One dependency, `zune-core` (its "unsafe" matches are doc comments). Without the SIMD features decoding is slower; that is acceptable for a sender-side job on pictures we cap (section 2.5). |

Verified on 2026-10-24 (section 7): the three build for `wasm32-unknown-unknown` with these features; the guard's
cryptographic-package patterns (`CRYPTO_PATTERNS` and `TRANSITIVE_CRYPTO_PATTERNS`, ADR 0004 §6) match none of the
43 packages of the probe's lockfile; `cargo deny check licenses advisories sources` with the repository's
`deny.toml` passes (`advisories ok, licenses ok, sources ok`).

Rejected:

- **`jpeg-decoder` 0.3.2.** Its README says the crate is in maintenance mode while `image-rs` moves to `zune-jpeg`;
  its default build has `unsafe` in the IDCT and `rayon` as a default dependency (`platform_independent` removes the
  `unsafe`, not the maintenance state).
- **The decoder inside `zenwebp`.** It would put the encoder's SIMD layer (`archmage`, `safe_unaligned_simd`, about
  800 lines of `unsafe` by grep) on the path of untrusted bytes. The encoder sees pixels; a decoder sees an attacker's file.
- **`libwebp` through a wrapper, `libheif`, or the platform codecs (browser, webview, OS).** Spec §3.1 forbids
  `libwebp` and the webview for untrusted pictures, and the spike lists RUSTSEC-2023-0060, RUSTSEC-2023-0061 and
  RUSTSEC-2024-0443 for the wrappers. A C library is also outside ADR 0004's Rust-only toolchain.

Dependencies with `unsafe` below the decoders (measured by grep on the sources in the probe, counts approximate):
`crc32fast` 1.5.3 (15 lines, SIMD CRC), `simd-adler32` 0.3.10 (36 lines, SIMD checksum), `flate2` 1.1.10 (37 lines,
used only to encode PNG; the C backend `ffi` is off) and `miniz_oxide` (3 lines, `forbid` attribute present). They
are among the most used crates of the ecosystem and compute checksums over bytes after the format checks of our
code; the security-lead may still ask for more (Q1 covers the same kind of layer for the encoder).

### 2.3 Encoder: `zenwebp` `=0.4.4`, behind one function

- **Choice.** `zenwebp` `=0.4.4` with `default-features = false, features = ["std"]`, used **to encode only** (RGB8
  in, simple lossy WebP out), as spike PS-303 measured it: output is `RIFF` plus one `VP8 ` chunk in all 252 files,
  every cap (12 KiB, 24 KiB, 1 MiB, 2 MiB) is reached by a binary search on quality in at most 7 passes for 9/9
  photos, native and `wasm32-unknown-unknown`, quality close to libwebp (38.35 dB against 38.45 dB at the avatar
  thumbnail cap).
- **Why `=0.4.4` and not newer.** 0.4.4 is the newest release that is not yanked: 0.4.5 (2026-05-02) is **yanked with
  no reason given**, and 0.4.4 is the version the spike measured. The `=` pin makes the build refuse an unreviewed
  move; a newer release needs the review of IC10.
- **Licence, verified.** `AGPL-3.0-only OR LicenseRef-Imazen-Commercial` at 0.4.x (crates.io API). We take the
  **AGPL-3.0-only** leg, which is the licence of this project (`LICENSE`, `Cargo.toml`) and is on the allow-list of
  `deny.toml`; we never use or need the commercial leg. History: `MIT OR Apache-2.0` up to 0.2.1,
  `AGPL-3.0-or-later` in 0.3.x, the current expression since 0.4.0 (three changes in three months). Consequence:
  the pin protects us (a published version keeps its licence), but a future upstream release must not be taken
  without reading its licence (IC10), and a decision to dual-license this project later would need the
  commercial licence of the upstream or the fallback below. **REUSE** is not affected (it covers our files only).
- **cargo-deny, verified.** With the repository's `deny.toml` (all features, all targets) the five-crate probe gives
  `advisories ok, licenses ok, sources ok`. Informational only: `paste` 1.0.15 (RUSTSEC-2024-0436, unmaintained, a
  proc macro that `garb` pulls; the policy fails only on workspace-direct unmaintained crates); `hashbrown` 0.16.1 is
  already skipped in `deny.toml`. The tree adds 25 compiled packages (27 lock entries) to the workspace lock and
  no version clash with it; the one duplicate is inside `png`'s own tree (section 4).
- **`unsafe`, verified.** `zenwebp` has `#![forbid(unsafe_code)]` and no `unsafe` token of its own. Below it,
  `archmage` (218 lines by grep; its macros expand to SIMD intrinsics), `safe_unaligned_simd` (616), `magetypes`
  (72), `bytemuck` (367) and `hashbrown` (351) contain `unsafe`. The encoder never sees a file: it gets pixels that
  our own code decoded, validated and resized. A bug in that layer could still be reachable by crafted **pixel
  values** in a picture, and the SIMD layer is young (the project began in January 2026, 16 stars). **This is the
  point the security-lead must rule on (Q1).**
- **Replaceable by construction.** The encoder is called from one function in the image crate (section 2.8). The
  fallback is `webpkit` `=0.1.0` (`MIT OR Apache-2.0`, no dependencies, `forbid(unsafe_code)`), which the spike
  measured at files 15-36 % larger for the same PSNR (1.06-1.08x at equal SSIM in `Best`, 1.24-1.29x in
  `Balanced`); whether it still reaches every cap for 9/9 photos was not part of the spike's verdict and would be
  measured by the card that swaps it. **Triggers for the swap:** the security-lead rejects the SIMD layer (Q1), an
  advisory or a yank hits 0.4.4, or upstream relicenses the 0.4 line.
- **Output bytes are not pinned in tests.** On baseline wasm `zenwebp` writes different bytes than native for the
  same quality (252/252 files, spike G). Tests check the form, the dimensions, the cap and that the file decodes,
  never a golden file.

### 2.4 Received images (policy 1)

The order is fixed. Spec §3.1 comes first and is not repeated in code a second time: the record size cap and both
signatures are checked before any image header is parsed.

1. **Length** against the role's byte cap (table below).
2. **Strict container check (IC4).** `RIFF`, the size field equal to the length minus 8, `WEBP`, one
   chunk `VP8 ` whose size fits exactly, a zero pad byte if that size is odd, nothing after it. In the VP8 frame header: key frame, start code
   `9d 01 2a`, the two scale bits zero, width and height (14 bits each) non-zero. The PS-303 harness has such a
   parser (`riff.rs`, about 100 lines, with planted bad files); it is the starting point, not a dependency.
3. **Dimensions and decoded size (IC2).** Width and height from step 2 (the `VP8 ` chunk's own header, which is what
   the decoder allocates from) against the role; `width x height x 3` (lossy output is RGB8, probe 3) against the
   role's decoded-byte cap. Done before `image-webp` is constructed.
4. **Decode** with `image-webp` into a buffer of exactly `output_buffer_size()` bytes (which step 3 already bounded);
   check `is_lossy()` and not `is_animated()` again (belt and braces).
5. **Pixels** (RGB8) go to the PNG step of section 2.6.

Roles and limits. The first two columns of the profile rows are in spec §3.1 (user decision, 2026-10-23); the link
preview row repeats what ADR 0016 §2.5 proposes; the decoded-byte cap is derived (`width x height x 3`).

| Role | Bytes | Dimensions | Decoded bytes (cap) |
|---|---|---|---|
| Avatar thumbnail | at most 12 288 | exactly 192 x 192 | 110 592 |
| Banner thumbnail | at most 24 576 | exactly 768 x 256 | 589 824 |
| Avatar original | at most 1 MiB | at most 1024 x 1024 | 3 145 728 |
| Banner original | at most 2 MiB | at most 1800 x 600 | 3 240 000 |
| Link-preview picture (proposed in ADR 0016) | at most 12 KiB | at most 320 x 320 | 307 200 |

A picture that fails any step is **dropped and the record is not**: the profile shows without that picture (the
signature is valid and the record is the user's; a hostile or broken picture does not make a valid record invalid).
Decoding is lazy (when the picture is shown), as ADR 0016 §2.5 says for previews, and not at all when the user turned
showing off. Libraries' own limits are set as well (`image-webp`: `set_memory_limit`, which covers metadata chunks
and animation, not the frame buffers), but IC2 is what bounds allocation. **This is how ADR 0016 §2.5 is met:** it asks
for an allocation limit on decoded bytes "not only by reading the header first"; the library's memory limit does not
cover the frame buffers (section 7, probe 5), so the limit is the header-first IC2 check and the library's limit is
its second line.

**Decoding is bounded per view (IC11; every number proposed, Q3).** A community or a contact list shows many
pictures, and each valid 12 KiB thumbnail costs a decode; a hostile sender can make all of them valid.

- *Cache by content hash.* The decoded `DisplayPng` is cached by the SHA-256 of the received image bytes (for an
  original this is the hash already in its reference, spec §3.10.3; for an inline thumbnail `core` computes it with
  `crypto`: the leaf codec crate has no hash and no cache). Least recently used, bounded in total bytes (proposed
  32 MiB, validated down-only like the other limits). A picture that was refused is cached as refused, so a hostile
  file is not decoded again at every redraw; a refused entry costs a **nominal 1 KiB** against the byte bound and the
  refused entries are also capped at **1024 entries** (both proposed), least recently used first, so a stream of
  unique hostile pictures cannot grow the negative cache without bound.
- *Concurrency cap.* At most **N = 2** decodes run at the same time (proposed; one per core of a small phone, and a
  bot or the SDK may configure a lower value, never a higher); others wait in a queue, and a request for a picture
  that scrolled out of view is dropped from the queue before it starts.
- *Thumbnails by default, originals on open.* A list, a conversation header or a member list shows thumbnails
  (at most 589 824 decoded bytes each). An original (up to 3.2 MB decoded) is fetched and decoded **only when the user
  opens it**, one at a time, and its `DisplayPng` is dropped when the view closes.

### 2.5 Source images (policy 2, sender only)

A source is **new attack surface** that exists only on the sender's device and only when the user picks a file or
the sender fetches a preview picture. The recipient never sees a source (spec §3.1: the sender always re-encodes).

**Pipeline.** magic bytes (IC5) -> byte cap -> header: format, dimensions, frame count, component layout, native
output layout -> IC2 check -> decode (to the native layout of the decoder) -> convert to RGB8 -> orientation -> scale (and crop for avatars and banners) -> encode to the target and cap by the
binary search of the spike -> IC9 self-check. Every step is a typed error that carries no picture content.

**Per format.**

| Format | Accepted | Refused | How the limit is applied |
|---|---|---|---|
| JPEG | baseline and progressive, Huffman, 8 bits, 1 component (grey) or 3 (YCbCr); only the first image of the file (the extra images of an MPO are not frames to show and nothing of them is kept) | 4 components (CMYK, YCCK), 12 bits, arithmetic coding, lossless JPEG, anything `zune-jpeg` rejects | `DecoderOptions::set_max_width`/`set_max_height` and `set_strict_mode(true)` (proposed: a truncated file is an error, not a half picture); then `decode_headers()` and IC2 before `decode()`; component count from `info()` |
| PNG | all colour types and bit depths; non-interlaced and Adam7; `tRNS` | animated (`acTL` present, IC3) | `Decoder::read_header_info()` gives width, height, colour type and bit depth; IC2 **before** `read_info()` allocates and before our output buffer exists; `Transformations::EXPAND` together with `STRIP_16` so the native output is at most 8 bits per channel (RGBA8, 4 B/px, never RGBA16 at 8 B/px); `set_ignore_text_chunk(true)` and `set_ignore_iccp_chunk(true)` so `tEXt`, `zTXt`, `iTXt` and `iCCP` chunks are not inflated into memory (the API exists in `png` 0.18.1; IC6 drops them anyway); `Limits { bytes }` set as a second line; palette and grey to RGB by our conversion |
| WebP | lossy, lossless, with or without alpha, single frame | animated (`ANIM`/`ANMF`, VP8X animation flag, IC3) | **our own parser of the RIFF chunk list first** (next paragraph), then IC2 on the inner dimensions, and only then `image-webp` is built; `ICCP`, `EXIF`, `XMP` chunks are never read |

**Source WebP: our parser, before `image-webp` (IC2, IC4).** `image-webp` 0.2.4 with a `VP8X` header takes width and
height from the canvas and allocates the frame buffers from the inner `VP8 ` header (up to 16 383 x 16 383, about
400 MB), comparing the two only afterwards (section 7, probe 5). So for a source WebP the library is never asked for
the size. The IC4 parser, extended, walks the chunk list itself and requires, in this order, all before
`image-webp` is constructed:

1. canonical RIFF form (IC4): size field, zero pad bytes, no trailing byte, every chunk inside the length;
2. the layout: either exactly one `VP8 ` or `VP8L` chunk (simple), or `VP8X` first, then at most one `ALPH` (only with
   `VP8 `), `ICCP`, `EXIF`, `XMP` chunks (skipped, never read, each inside the byte cap), then exactly one `VP8 ` or
   `VP8L` image chunk; any other chunk, a second image chunk, an `ANIM` or `ANMF` chunk or the `VP8X` animation flag
   is refused (IC3);
3. the **inner dimensions** read from the image chunk's own header (`VP8 `: key frame, start code, 14-bit width and
   height; `VP8L`: signature `0x2f`, 14-bit width minus one and height minus one), non-zero;
4. with a `VP8X` header, the canvas (24 bits plus one) **equals** the inner dimensions (a mismatch is refused);
5. IC2 against the role's limits on those inner dimensions, at the native layout. The alpha indicators are the
   `VP8X` alpha flag, an `ALPH` chunk and the `VP8L` alpha bit: if **any** is present the native size is 4 B/px; if
   they **disagree** (for example the `VP8X` flag is clear but an `ALPH` chunk exists, or the flag is set and the
   image chunk is `VP8 ` without `ALPH`) the file is refused. A `VP8L` file without alpha is still counted at **4 B/px**
   (the decoder holds an RGBA temporary) **plus** the 3 B/px RGB8 buffer; only a `VP8 ` file without alpha is 3 + 3.

The lied-inner-header files (a `VP8X` canvas of 16 x 16 with an inner `VP8 ` header of 16 383 x 16 383, and the same
with `VP8L`) are in the hostile corpus (section 4).

**Limits (proposed, Q3).** Hard ceilings are constants in the crate with their source named; configured values are
validated against them and can only go down (a bot's config cannot raise them). **The cap counts what a decoder
really holds:** the decoder's native output buffer (what `output_buffer_size()` reports after our transformations:
RGBA8 is 4 B/px, and RGBA16 would be 8 B/px, which is why PNG is read with `STRIP_16`) **plus** the RGB8 copy we
convert it to. The scaled output (at most 1 MP, 3 MB) is added to the peak but is negligible. So the **allowed peak is
at most 7 B/px** (4 native plus 3 converted); a JPEG is decoded straight to RGB8 and a lossy WebP without alpha is
3 + 3.

| Role | Input bytes | Per side | Pixels | Allowed peak (native + RGB8) |
|---|---|---|---|---|
| Hard ceiling in code | 32 MiB | 16 383 (the VP8 limit) | 64 000 000 | 448 000 000 (7 B/px) |
| Picked file, default | 16 MiB | 16 383 | 48 000 000 (a 48-megapixel phone photo is 8000 x 6000) | 336 000 000 |
| Site picture for a preview, default | 2 MiB (ADR 0016 §2.5, proposed) | 4096 | 8 000 000 | 56 000 000 |

The check is `width x height x native bytes per pixel + width x height x 3 <= peak` with `checked_mul` and
`checked_add`; a file that would need more than the peak is refused with a typed error before a buffer exists. (A 16-bit RGBA PNG
would be 8 B/px native; because PNG is read with `STRIP_16` it is 4 B/px, and the figure we check is the one
`output_buffer_size()` will report.)

ADR 0016 §2.5 asks that the preview limits be "at least as strict as those for profile originals". A source must be
decoded in full before it is scaled, so its decoded size cannot be as small as the 1 MP *output* caps of section 2.4;
the preview default is the strictest that still lets a normal 1200 x 630 or 4000 x 2000 `og:image` through. The
picked-file default has an open risk on the web: 336 MB at the allowed peak (a 48 MP RGBA8 PNG; a 48 MP JPEG is 144 MB)
must fit the wasm memory of mobile browsers. **The implementation card measures the peak on wasm and lowers the default if it does not fit**
(the spike measured only 13 MiB for 1024 x 1024 encodes).

**Orientation, alpha, colour.**

- *Orientation.* Phone JPEGs rely on the EXIF orientation tag; dropping all metadata without applying it would
  rotate the picture. The code reads **only** tag `0x0112` from the JPEG `APP1` Exif segment (segment at most
  64 KiB, every offset and count bounds-checked, no other tag parsed, any inconsistency means "no orientation"), and
  applies it before scaling. About 60 lines, with its own fuzz target. PNG and WebP orientation is ignored.
- *Alpha.* Flattened onto white before encoding (proposed, Q4). The reason is the spike's risk 6: an alpha channel
  makes the encoder emit `VP8X` + `ALPH`, which the product refuses.
- *Colour.* ICC profiles are ignored and every picture is treated as sRGB (proposed, Q5). Wide-gamut photos look
  slightly desaturated; honouring profiles means a colour-management dependency and more parsing of untrusted bytes.

**Scaling** is our own safe code (area averaging or a separable filter, to be chosen by the implementation card), so
no SIMD resizer crate with `unsafe` enters the tree. **Quality search** is the spike's: highest integer quality whose
file fits the cap, at most 7 passes, on a worker or thread so the web main thread is not blocked for the 0.2-0.4 s a
pass costs on wasm (spike risk 5; scheduling is a client concern).

### 2.6 The webview only receives PNG generated by our code (IC7)

**Rule.** Nothing that came from the network, from a picked file or from a web site is ever handed to the webview as
an image. The webview (WebKitGTK, WKWebView, WebView2 on desktop; the browser itself in the web build) decodes **only
a PNG that our code encoded from the RGB8 pixels our own decoder produced**, or the application's own static assets.

**What this closes.** The WebP, JPEG and PNG decoders inside a browser or OS are the classic target
(`libwebp` CVE-2023-4863 was exploited in browsers through a crafted WebP). With the rule, the bytes the webview
parses have a fixed structure we chose; the attacker controls pixel values and nothing else. What remains is a bug
in the platform's PNG and zlib decoders that a *valid* stream of attacker-chosen pixels can trigger; it is smaller
and it is the platform's best-tested path, but it is not zero (accepted, stated for Q2).

**Why a type is not enough.** Peer text reaches the webview as markup: message text from Phase 2 on and the title,
description and site name of a link preview (ADR 0016 §2.4: plain text, never markdown or HTML; §2.5: the picture). An `<img>` element, a `<picture>`
or `<source>`, an SVG `<image>`, or a CSS `url()` pointing at a remote or `data:` address would make the platform
fetch and decode **attacker bytes** (the very class IC7 closes) and would tell the sender's server the reader's IP
address. A Rust newtype and a source scan do not see that path. So the enforcement is the policy below, and the type
is its second line.

**Form of the PNG** (checked by a strict checker in the image crate's tests, as `riff.rs` does for WebP, and at run
time by the second constructor below): the signature, then exactly `IHDR`, one or more `IDAT`, `IEND`; 8-bit RGB
(RGBA when PS-314 needs it); non-interlaced; **no ancillary chunk** (no `gAMA`, `sRGB`, `iCCP`, `tEXt`, `eXIf`,
`pHYs`), so the platform applies no colour handling of its own; one fixed compression setting. The probe confirmed
that the `png` encoder with default settings writes exactly `IHDR`, `IDAT`, `IEND` (section 7).

**How it is enforced, in order (the first is the real boundary).**

1. **A webview policy (the client card F4 proves it per engine).**
   - *Web build.* The server sends a CSP that, next to the `script-src` of spec §2.2.2 G6, limits images to our own
     origin and to the `blob:` URLs the client makes from a `DisplayPng`: `img-src 'self' blob:` (`data:` only if
     the client card shows a need, and then it is a known widening: CSP cannot restrict the MIME type of a `data:`
     URL), on a baseline of `default-src 'none'` with `connect-src` (only the node and bootstrap origins ADR 0005
     needs, listed, no wildcard) and `form-action 'none'` explicit, `media-src 'none'`, `object-src 'none'`,
     `frame-src 'none'`, `font-src 'self'`, `base-uri 'none'`, and
     `style-src` without remote origins (so no `url()` can load anything). **Spec §2.2.2 G6(b) names `script-src`,
     Trusted Types and COOP/COEP only; it must also send these directives, and its header test ("fails when a header
     is missing or weaker") must cover them.** The gate is the web card's (PS-072); this ADR does not edit it and the
     producer adds the item (follow-up F6).
   - *Desktop builds.* The document is served by our own custom protocol handler, so it carries the same CSP (as a
     header from the handler, or as a `<meta>` tag where an engine ignores the header). In addition a **request
     filter** cancels every request and every navigation whose scheme or origin is not our own handler or `blob:`
     (the mechanism differs: a navigation and custom-protocol handler in the webview library, `WebResourceRequested`
     on WebView2, a content-rule list on WKWebView; the client card picks one per engine and records what each
     engine cannot do). Remote links open in the system browser and are never loaded by the webview.
   - *Renderer.* The message and preview renderer emits only an allow-list of elements (`p`, `strong`, `em`, `s`,
     `code`, `pre`, `h1`-`h3`, `blockquote`, `ul`, `ol`, `li`, `a`; the Phase 2 markdown subset of spec §8 has no
     HTML at all) and **never** `img`, `picture`, `source`, `svg`, `video`, `audio`, `object`, `embed`, `iframe`,
     `link`, a `srcset` attribute, or any `style` value containing `url(`. Link text is text; an `a` element is
     never prefetched.
   - *Client test (acceptance of F4, with a planted-bad control).* A message whose text contains a remote image
     (markdown `![x](https://host/a.png)`, a raw `<img src=https://host/a.png>` as text, a `style="background:
     url(...)"` string) renders no image element and the test server records **zero requests**; and with the
     renderer's allow-list deliberately disabled (the planted bug), the CSP and request filter still stop the load,
     which proves the policy and not the renderer.
2. **A type** (second line): the image crate returns `DisplayPng`, a newtype around `Vec<u8>` with a private field and
   **two** constructors, nothing else (no `From<Vec<u8>>`, no `Default`, no `Deserialize`):
   - `DisplayPng::encode(pixels)`: the PNG encoder, used where the pixels were produced in this process;
   - `DisplayPng::from_checked_bytes(bytes) -> Result`: runs the **strict PNG form checker** (exact chunk list, 8-bit
     RGB, non-interlaced, no ancillary chunk, valid chunk CRCs, `IHDR` dimensions through IC2, total length cap),
     then **decodes the image once through `png`** with `Limits` set and `STRIP_16` and requires the decoded size to
     equal the `IHDR` size, so the `IDAT` deflate stream is validated too, and returns the same type. It exists because the sender's encode may run in a worker and the bytes cross the
     worker boundary, and because the SDK hands `DisplayPng` to `sdk-node` and bots as bytes that come back. A
     checked PNG has the form we chose; it is still an arbitrary pixel stream, which is the residual of Q2.

   The client's image component accepts `DisplayPng` and nothing else; `sdk`, `sdk-node` and bots receive it from
   the SDK as bytes they can render or save.
3. **A source scan** (second line, F4): a lint-style check with a planted-bad fixture, in the manner of
   `tools/guards`, that forbids building an `<img>` source, a blob or data URL, or a `createImageBitmap` call from any
   other type, and forbids `pigeon-client` from depending on a codec crate (it cannot, ADR 0004; the scan covers the
   JavaScript glue as well).
4. **The picker's preview is the same path:** while the user chooses and crops an avatar, the screen shows pixels
   from our decoder as `DisplayPng`, not the file the user picked.

**Alternative kept open.** Painting raw RGBA into a `<canvas>` with `putImageData` would need no image decoder in the
webview at all. It is not chosen because it needs platform-specific script glue and cannot feed a plain `<img>`; it
satisfies IC7 and the client card may use it where the glue is cheap.

### 2.7 Accepted input formats, in one line

Received: simple lossy WebP. Source: JPEG, PNG, WebP. **Not accepted: HEIC/HEIF** (iPhone's default). No pure-Rust
HEVC decoder is mature enough for untrusted input, the alternatives are C libraries (`libheif`/`libde265`, the
class of dependency spec §3.1 rules out for pictures) and HEVC has patent and licence encumbrances we do not want to
carry; AVIF has the same C-or-young-decoder problem. A user with a HEIC photo exports it as JPEG; the error text
says so (copy: UX card). Confirm with the user if the product ever needs HEIC (Q6).

**Display decision (user decision 2026-10-24, recorded by PS-327).** Every image is shown as a WebP thumbnail made
under the rules of this ADR. The full image opens in a viewer, or is downloaded, only on request. A HEIC file has no
preview: it is not decoded and no thumbnail is made for it. This is the product rule for the later attachment phase
(spec §8, phase 3); it adds no limit, format or dependency to this ADR, and what a user can do with a HEIC file beyond
"no preview" is for that phase's design.

### 2.8 Where the code lives: a new leaf crate `pigeon-image` (`crates/image`)

**Decision.** A new crate `pigeon-image` in `crates/image`. It is a **leaf**: it depends on **no internal crate**
(limits and roles come in as parameters; it never touches `proto`, `crypto` or `platform`). Its only internal
dependant is `pigeon-core`, which builds and validates the `Profile` and the preview and re-exports `DisplayPng` for
`sdk` (the pattern ADR 0004 §2 decision 4 used for `Clock`). One edge in: **`pigeon-core -> pigeon-image`**
(ADR 0004 section 3).

**Why this respects the binding rules.**

- *Only `crypto` depends on cryptographic libraries (§2.2).* No codec dependency is cryptographic: none of the 43
  packages of the probe matches the guard's patterns (section 2.2).
- *Only `platform` and its leaf `win32` have platform `cfg` (§2.2, ADR 0004 §11).* The crate is pure
  computation on bytes: no `cfg(target_*)`, no operating-system call, no I/O. It compiles for
  `wasm32-unknown-unknown` unchanged (checked). Threads and workers belong to the client and `platform`.
- *`core` has no direct I/O (§2.1).* A codec is pure, so it is allowed in `core`'s edge set; the edge to the leaf adds
  no path to `store`, `net` or `platform`.
- *`node` never reaches `core` or `sdk` (§2.2) and must not decode pictures.* `node` has no edge to `pigeon-image`
  and its closure does not contain it (a node stores signed records and checks sizes; it never parses an image).

**Why a crate and not a module of `core`.**

- The codec stack is five external crates and 27 lock entries that only this code needs, with its own fuzz targets,
  its own hostile-file corpus and its own `forbid(unsafe_code)` surface. In its own crate a guard can say the
  strongest thing: **only `pigeon-image` may have a codec crate as a direct dependency** (same shape as
  `Rule::Crypto`). In `core` that rule would admit the whole domain crate.
- It keeps `core` readable (ADR 0004 and the handbook: one responsibility per module) and gives the fuzzers a small
  target that builds fast.
- The cost is one more crate in the workspace (the `image` entry of §2.1). ADR 0004 §2 holds that **one trait**
  does not justify a crate of its own; a codec with five dependencies, three decoders on untrusted input and
  its own review cycle is the case that argument left open.

**Why not `platform`** (the spike's follow-up suggestion). `platform` is a leaf for operating-system services and
`crypto` and `node` both depend on it (ADR 0004 section 3): decoders there would enter the dependency closure of
`crypto` and of the node, which must carry no codec. **Why not `sdk`:** `core` validates the signed `Profile` and
must be able to reject or accept its pictures; `core` cannot name `sdk`.

**What changes in ADR 0004 and the guard.** ADR 0004 section 7 holds the amendment (the two rows of the section 3
table, the edits to `tools/guards`, the codec rule `Rule::CodecDependency`, the negative controls), applied by card
PS-354 in the same pass as the crate: the table and `ALLOWED_EDGES` change together
(`tools/guards/tests/adr_graph.rs`), and `just guards` runs with `--require-all-members` (`justfile`, recipe
`guards`), which reports `Rule::Membership` for a listed crate that is not a workspace member. Its checklist is the
list of crate-count tests of section 7, probe 4.

### 2.9 Room for stickers (card PS-314, a separate ADR)

Spec §1 (2026-10-24): stickers are static **and** animated from the first release of Phase 5, and "the lossy-VP8-only
rule of §3.1 stays for profile images and does not apply to them". This ADR therefore decides nothing about the sticker
format, and it leaves these doors open:

- Rules IC1 to IC11 are per role, and a role is data (accepted formats, byte cap, dimensions, frame limit, alpha). PS-314
  adds roles; it does not edit the profile roles. The strict simple-lossy check (IC4) belongs to the profile and
  preview roles only.
- **Phase 3 attachments (spec §8, Phase 3: images that peers send) are a role of the same kind.** An image a peer
  sends is received data: it comes under IC1 (its own role, with its own formats, caps and frame limit, written by
  the attachment card as data), IC2 (check before allocating, at the native size), IC3, IC7 (shown only as a
  `DisplayPng` or through the webview policy of section 2.6) and IC11 (a flood of valid pictures is bounded per view).
  The attachment role is **not** allowed to widen the received profile policy: the simple lossy WebP check of IC4 stays
  as it is, and a larger or more permissive attachment role gets its own entry point and its own limits, with the
  source-path decoders of section 2.5 as the starting point. Attachment thumbnails (descriptor, spec §8 seam 2) are
  decoded under the same bounds.
- The decoders already chosen can read what stickers will probably need (`image-webp`: lossless, alpha, animation;
  `png`: `acTL` and frame control for APNG), so PS-314 may not need a new decoder; it must still apply IC2 per frame
  and a frame-count and total-pixels cap, and it may amend IC3 for its roles.
- The pixel type is open for alpha (IC8). The encoder of section 2.3 was measured for RGB lossy only: if stickers
  need lossless, alpha or animated *encoding*, PS-314 evaluates an encoder; it is a separate decision.
- IC7 stays: the webview receives only bytes our code generated from decoded pixels. For animated stickers the form
  (an APNG or a frame sequence, both producible with the `png` crate) is PS-314's decision under this rule.

## 3. Alternatives considered (summary)

| Alternative | Why not |
|---|---|
| Let the webview decode received WebP (spike risk 4) | Against spec §3.1 and the CVE class above |
| `libwebp` wrapper for decode and encode | C, RUSTSEC history, does not build for `wasm32-unknown-unknown` (spike), against §3.1 |
| `webpkit` as the first choice (no dependencies, permissive licence) | Files 15-36 % larger at equal PSNR; kept as the swap-in fallback (section 2.3) |
| Decode with `zenwebp` too (one crate for both) | SIMD `unsafe` on the untrusted path (section 2.2) |
| `image` umbrella crate | Same decoders, more formats and code than IC5 allows |
| Forward the original, strip metadata with a parser | A parser of metadata is attack surface too; spec §3.1 says the sender re-encodes |
| Codec inside `core` or `platform` or `sdk` | Section 2.8 |
| Accept HEIC | Section 2.7 |
| Raw RGBA to a canvas as the only display path | Section 2.6 (allowed, not required) |
| Newtype and source scan as the only enforcement of IC7 | Peer markup can carry an `img` or `url()` that neither sees (section 2.6) |

## 4. Consequences

- **Dependencies.** `image-webp =0.2.4`, `png =0.18.1`, `zune-jpeg =0.5.15`, `zenwebp =0.4.4`, each with the
  features of section 2, in `crates/image/Cargo.toml` only, each added by the implementation card that first uses it
  (`image-webp` is in); `zenwebp` enters only after the ruling on Q1 (card PS-355, status block). `zune-core` 0.5.3
  comes with `zune-jpeg` (0.5.2 is yanked; the lock must have 0.5.3).
- **`deny.toml`.** `png` 0.18.1 depends on `miniz_oxide` 0.8.9 directly and on 0.9.1 through `flate2` 1.1.10, so
  `cargo deny check bans` fails with `found 2 duplicate entries for crate 'miniz_oxide'` (reproduced in the probe).
  The card that adds `png` to `crates/image/Cargo.toml` adds an exact skip `miniz_oxide@=0.8.9` in the same pass (a
  skip for a package that is not in the lock fails `just deny`), with its parent named, as the
  file's rules require, with the technical director's review. It is the only version clash with the workspace lock
  (section 7).
- **Spec.** The spec carries the crate: the `image` entry of the §2.1 tree, the rule "`core` may also depend on
  `image`" of §2.2 with the codec-library rule, and the §1 decision-log row "Internal crate graph" (a twelfth crate,
  the leaf `image`). The decision-log row "Image codec" with the rules of section 2.1 is in the spec too
  (section 6). The user's own decisions are untouched.
- **Guard.** `Rule::CodecDependency` (`codec-dependency`, the pattern list `CODEC_PATTERNS` in one place) refuses a direct
  dependency on `image-webp`, `zenwebp`, `webpkit`, `png`, `zune-*`, `jpeg-*`, `flate2`, `miniz_oxide`, `image`,
  `webp`, `libwebp*`, `turbojpeg*`, `webp-animation`, `mozjpeg*`, `lodepng`, `png-*`, `webp-sys`, `gif`, `qoi`,
  `tiff`, `bmp`, `ravif`, `rav1e`, `avif-*`, `libavif*`, `dav1d*`, `libheif*`, `jpegxl*`, `oxipng` and `pngquant` in
  any crate but `pigeon-image` (a `*` is a prefix, any other entry is the whole package name, so `imagesize`,
  `image-meta` and `webpki` are not codecs; PS-362), with fixtures that break it (`bad-codec-dependency` and the adversarial
  `renamed-codec-package`, under `tools/guards`).
- **Fuzzing and corpus** (security-lead, F2 and F3): fuzz targets for the strict WebP container check, the PNG form
  checker, the EXIF orientation reader and each decoder entry point with IC2 in front; a corpus of hostile files
  (a PNG header of 60 000 x 60 000, a PNG of RGBA 16-bit at the pixel ceiling, a PNG with large `zTXt` and `iCCP`
  chunks, a JPEG with huge dimensions, truncated files, `acTL` PNG, VP8X with `ALPH`, VP8L, a lied VP8 header,
  **a `VP8X` canvas of 16 x 16 whose inner `VP8 ` header says 16 383 x 16 383, and the same with `VP8L`, a canvas that
  differs from the inner size, a WebP with a non-zero pad byte**, a decompression bomb, a polyglot) that must be refused with typed errors and bounded
  memory. A decode cost bound (time per pixel) is measured by the same fuzz harness, not assumed.
- **Product cost.** No HEIC, no honoured ICC profiles, transparency flattened onto white, JPEGs from CMYK sources
  refused: all four are stated limits (Q4 to Q6), each with a clear error and an exit (convert the file).
- **Follow-ups** (producer creates the cards, points are my estimate): F1 create `crates/image`, amend ADR 0004
  section 3, the guard and the spec (technical-director, 3; card PS-354, done; the `deny.toml` skip goes with `png`,
  see above); F2 received path: strict container
  checker, decode, `DisplayPng`, fuzz targets (sdk-engineer, 5); F3 source path: decoders with IC2, EXIF
  orientation, scaling, quality search, hostile corpus, wasm memory measurement (sdk-engineer, 5); F4 client:
  `DisplayPng`-only image component, the webview policy and its client test (CSP, desktop request filter, renderer
  allow-list, section 2.6), the source scan, worker for the sender job (client-engineer, 5);
  F5 security review of the SIMD layer and the fuzz results (security-lead, 2; card PS-355); F6 extend spec §2.2.2 G6(b) and its
  header test with the image directives of section 2.6, with PS-072 (technical-director, 1).

## 5. Questions that need an answer

| # | Question | Who |
|---|---|---|
| Q1 | Accept `zenwebp` 0.4.4 with the `unsafe` SIMD layer below it (`archmage`, `safe_unaligned_simd`, `magetypes`, `bytemuck`, `hashbrown`), or take the `webpkit` fallback now? This ADR recommends `zenwebp` (smaller files, a verified pass of every cap) and the swap triggers of section 2.3. | security-lead |
| Q2 | Accept the residual risk of IC7 (the platform decodes a valid PNG of attacker-chosen pixels), now that the webview policy of section 2.6 closes the other image sources? Or require the canvas path wherever the glue is possible? | security-lead |
| Q3 | Confirm or change the source limits of section 2.5 (16 MiB, 48 MP, peak 336 MB; preview 2 MiB, 4096, 8 MP, peak 56 MB), the hard ceilings, and the per-view bounds of section 2.4 (cache 32 MiB, N = 2 concurrent decodes). | security-lead, producer |
| Q4 | Flatten transparency onto white, or another colour or a theme-aware choice? | ux-designer |
| Q5 | Ignore ICC profiles (treat as sRGB)? | security-lead, ux-designer |
| Q6 | Refuse HEIC, with the error text of section 2.7. Confirm with the user. **Partly answered by the user decision of 2026-10-24 (section 2.7): a HEIC file has no preview.** | producer |

## 6. Decision-log row in the spec

The row is applied: the decision log of spec §1 has the row "Image codec", next to the row "Images are shown as WebP thumbnails" (card PS-1055). It states what this ADR accepted:
the decoders, the rules IC1 to IC11, the webview rule IC7 with its policy, the source formats and the crate
location. It states as proposed the encoder choice of section 2.3, until card PS-355 rules on Q1, and as open
Q2 (the residual of IC7) and Q3 (the limits). The spec carries the crate and its edge in other places too
(section 4, "Spec"). The row follows the status block of this ADR: a change of the status changes the row in
the same card, and the section 8 log names it.

## 7. Source and what was run

Everything below was run on 2026-10-24 for this card in a throwaway container of the pinned dev image (`pigeon-dev`,
rustc 1.99.1, `cargo-deny` 0.20.2), non-root, with a scratch crate **outside the repository** (not kept; the
commands and results are here). Nothing was added to the workspace.

- **Crates.io API** (`https://crates.io/api/v1/crates/<name>`, User-Agent
  `pigeon-swarm-studio (https://github.com/haskou/pigeon-swarm)`): versions, licences, yank flags and dates quoted
  in sections 2.2 and 2.3. GitHub API (same User-Agent) for the repositories' last push, archived flag and the
  `jpeg-decoder` README warning. `image` 0.25.9 `Cargo.toml` for the decoder versions it uses.
- **Probe 1, dependency and policy check.** A crate with `image-webp =0.2.4`, `png =0.18.1`, `zune-jpeg =0.5.15`
  (`default-features = false, features = ["std"]`) and `zenwebp =0.4.4` (`default-features = false,
  features = ["std"]`), lockfile generated; the probe's own `license = "AGPL-3.0-only"`. `cargo deny --locked check
  licenses advisories sources` with this repository's `deny.toml`: `advisories ok, licenses ok, sources ok`. `check
  bans`: one error, the `miniz_oxide` duplicate (section 4). A comparison of the probe's lockfile with the workspace
  `Cargo.lock`: 27 new packages (including `zlib-rs` and `winarm-cpufeatures`, which are lock entries behind
  features and targets we do not use) and **no** other version clash. The 107 patterns of `CRYPTO_PATTERNS` and
  `TRANSITIVE_CRYPTO_PATTERNS` matched against the 43 package names: no hit.
- **Probe 2, `unsafe`.** `grep` for `unsafe` outside comments and `unsafe_code` attributes in each crate's `src/`
  (counts in sections 2.2 and 2.3 are line counts, approximate). `cargo check --release --target
  wasm32-unknown-unknown` of a library calling the three decoders: passes. The probe compiled `zune-jpeg` with
  `forbid(unsafe_code)` active (its `cfg_attr` on the `x86`/`neon` features), so no ungated `unsafe` is left.
- **Probe 3, behaviour of the libraries** (a 192 x 192 gradient; the JPEG test file made with `jpeg-encoder` 0.7.0, a
  test tool that is not for the product: its licence IJG is not on the `deny.toml` list):

| Check | Observed | Consequence |
|---|---|---|
| `png::Encoder`, default settings, RGB8 | chunks `IHDR`, `IDAT`, `IEND` and nothing else | The PNG of IC7 needs no stripping |
| PNG whose `IHDR` says 60 000 x 60 000 (CRC recomputed), `Limits { bytes: 8 MiB }` | `read_info()` succeeds; `output_buffer_size()` is `Some(10 800 000 000)` | The library's limit does not stop us from being asked for 10.8 GB: IC2 must read the header first |
| Same file, `read_header_info()` | width, height and `is_animated()` available before any buffer | The place to apply IC2 and IC3 |
| `zune-jpeg` with `set_max_width(100)` on a 192-wide file | refused: "Image width 192 greater than width limit 100" | The option works; IC2 still runs first |
| `zune-jpeg`, strict mode, file cut in half | error "Exhausted data in the image" | Strict mode turns truncation into an error |
| `zenwebp` lossy encode then `image-webp` | 870 bytes, `RIFF`/`WEBPVP8 `, dimensions 192 x 192, `is_lossy()` true, `is_animated()` false, decodes | Encoder and decoder agree on the simple form |
| `image-webp` lossless file (`VP8L`) | `is_lossy()` is false | Cannot replace IC4; our check refuses `VP8L` first |
| Simple lossy file with the VP8 header patched to 16 383 x 16 383 | the decoder builds and `output_buffer_size()` is 805 208 067 | Same lesson as the PNG: bound the size before the decoder runs |

- **Probe 4, the guard amendment.** A scratch copy of `tools/guards` and of ADR 0004 with `("pigeon-image", &[])`,
  the edge `core -> image` and the two rows in the table, run with `cargo nextest run --locked --no-fail-fast`: the
  table sync tests passed (`rules_match_the_edge_table_of_adr_0004`) and exactly the crate-count tests failed
  (`graph_covers_spec_2_1_crates_and_names_only_known_ones`, `require_all_members_flags_missing_crates`,
  `pass_fixture_keeps_every_rule`), which are the tests that a new crate updates (spec §2.2.1, "The clippy ban list", item 6). (Other failures in that run came from
  the scratch layout, which lacks the repository root files, and are not about the amendment.)
- **Probe 5, rework (2026-10-24, reading sources, not a run).** The `image-webp` 0.2.4 and `png` 0.18.1 crates were
  downloaded from `static.crates.io` (same User-Agent) into a scratch directory outside the repository and read.
  `image-webp` `src/decoder.rs`: for a `VP8X` file the decoder sets `width` and `height` from the canvas; `src/vp8.rs`
  `read_frame_header` reads the inner 14-bit width and height and allocates `ybuf`, `ubuf` and `vbuf` from them
  (`mbwidth * 16 * mbheight * 16` and two quarter-size planes) before any comparison, which is the finding of the
  security review (SL-R-PS302) on card PS-302. Its memory limit does not cover these buffers. `png` 0.18.1
  `src/decoder/mod.rs` has `Decoder::set_ignore_text_chunk` and `set_ignore_iccp_chunk`, and `Transformations` has
  `STRIP_16` and `EXPAND`. The hostile files of section 4 are built by the implementation cards; none was run here.
- **Spike PS-303** (`internal/spikes/PS303-webp-encoder.md`): measurements, the candidate table, risks 1 to 6.
- **Spec §3.1, §1, §8; ADR 0004; ADR 0016 §2.5.**
- **Not verified here:** behaviour of the encoder on non-photographic content (the spike used photographs); the
  wasm memory peak for 48 MP sources; the decode time of the largest accepted pictures; `zune-jpeg` without its SIMD
  features on a corpus (speed and strict-mode refusals). Each is an acceptance item of F2 or F3.

## 8. Amendments

| Date | Card | Change |
|---|---|---|
| 2026-10-24 | PS-302 | ADR written; status Proposed |
| 2026-10-24 | PS-302 (rework, security-lead review) | M1: source WebP is parsed by our own RIFF walker and IC2 reads the inner `VP8 `/`VP8L` dimensions, equal to the `VP8X` canvas, before `image-webp` exists (IC2, section 2.5, corpus). M2: IC7 gets a webview policy as its real enforcement (CSP `img-src`, desktop request filter, renderer allow-list, client test; spec §2.2.2 G6 and ADR 0016 cross-referenced), the type and the scan become the second line (section 2.6). L1: caps count the native decoder buffer plus the RGB8 copy, allowed peak 7 B/px, PNG read with `STRIP_16` (IC2, section 2.5). L2: `DisplayPng::from_checked_bytes` as a second constructor. L3: zero pad byte in IC4. L4: PNG text and `iCCP` chunks ignored. L5: Phase 3 attachments as a role (section 2.9). L6: new IC11, bounded decoding per view (section 2.4). INFO: ADR 0016 §2.5 is met header-first. New values marked proposed; Q2 and Q3 reworded; follow-ups F4 and F6 |
| 2026-10-24 | PS-302 (fix before QA, security-lead approval) | 1: source WebP native size is 4 B/px if any alpha indicator is present (`VP8X` flag, `ALPH`, `VP8L` alpha bit), refused when they disagree, `VP8L` without alpha counts 4 + 3 B/px (section 2.5). 2: `DisplayPng::from_checked_bytes` decodes once through `png` and checks the `IHDR` size, so the `IDAT` stream is validated (section 2.6). 3: refused cache entries cost a nominal 1 KiB and are capped at 1024 entries, both proposed (section 2.4, IC11). 4: CSP baseline `default-src 'none'` with `connect-src` and `form-action` explicit (section 2.6) |
| 2026-10-24 | PS-362 | Guard pattern list of section 4 widened with `image`, `webp`, `libwebp*`, `turbojpeg*`, `webp-animation`, `mozjpeg*`, `lodepng`, `png-*`, `webp-sys`, `gif`, `qoi`, `tiff`, `bmp`, `ravif`, `rav1e`, `avif-*`, `libavif*`, `dav1d*`, `libheif*`, `jpegxl*`, `oxipng` and `pngquant` (the guard's pattern test is amended with it); optional, target-specific and git dependencies are pinned by fixtures |
| 2026-10-24 | PS-337 (fix before QA) | IC2 notes the transient extra-partition allocation of `image-webp` (`init_partitions`, up to 16 MiB, bounded, not covered by IC2 or `set_memory_limit`) |
| 2026-10-30 | PS-327 (technical-director) | Section 2.7 records the user decision of 2026-10-24: every image is shown as a WebP thumbnail, the full image opens in a viewer or downloads on request, and a HEIC file has no preview; Q6 notes it. No limit, format or dependency changes |
| 2026-11-07 | PS-1036 (security-lead SL-PS1036) | Status: Accepted on the approval SL-R2-PS302 (card PS-302, 2026-10-24), except the encoder choice of section 2.3, which stays Proposed until card PS-355 rules on Q1; the condition "required review before any code follows" narrowed to that open point; section 2.8 cites ADR 0004 §2 in its current wording ("a crate of its own"); Q2 (the IC7 residual) and Q3 named open; section 2.6 item 1 drops "proposed" (the webview policy is accepted, F4 still proves it per engine). No rule, limit, format or dependency changes |
| 2026-11-07 | PS-1052 (technical-director TD-PS1052; SL-PS1036 follow-up) | Body states the decision in force; the replaced text is in git ae7a7d8. Non-goals: the spec pointer names section 6 (it named section 5, the questions). Section 1: the workspace had no image dependency when this ADR was decided (it said "today"). Section 2.2: "verified for this card" dated. Section 2.8: one edge in, platform `cfg` in `platform` and its leaf `win32` (spec §2.2, ADR 0004 §11), the cost is one more crate in the workspace (it said "one more crate than §2.1 lists"), the ADR 0004 paragraph states the amendment of ADR 0004 section 7 as applied by PS-354 (the reason it waited for the crate card is cut). Section 4: dependencies enter with the implementation cards (`image-webp` is in, `zenwebp` after PS-355); the `deny.toml` skip goes with the card that adds `png` (ADR 0004 §7 item 7; it named the crate card); the spec carries the crate (§2.1, §2.2, §1 row "Internal crate graph"; it said "§2.1 lists eleven crates"); the guard rule `Rule::CodecDependency` exists (it said the crate card adds it); F1 is PS-354 (done), F5 is PS-355. Section 6: the proposed row's status follows the status block, encoder proposed until PS-355, Q2 and Q3 open (it said "proposed until the security-lead approves"; spec §1 row "Internal crate graph" records the crate without "proposed"), and the row is not in the spec. No rule, limit, format, value or dependency changes |
| 2026-11-07 | PS-1055 (technical-director TD-PS1055; SL-PS1052-REV INFO 1, 2) | Section 6: the decision-log row is applied to the spec (§1, row "Image codec"), and the section no longer carries a copy of the proposed text (it is in git 4741d2f). Section 4 "Spec" and the non-goals line point to the row and to section 6. Section 2.8: the platform `cfg` bullet and the cost bullet are wrapped. No rule, limit, format, value or dependency changes |
