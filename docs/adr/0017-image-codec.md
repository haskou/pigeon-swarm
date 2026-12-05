<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0017 — Image codec: decoders, encoder, the webview rule and where the code lives

- Status: **Accepted** (2026-10-24) for the decoders and their order (sections 2.2, 2.4 and 2.5), rules IC1 to IC11,
  the webview rule IC7 with the webview policy of section 2.6, the source formats (section 2.7) and the crate location
  (section 2.8, within ADR 0004 section 13.2 and ADR 0004). What is built is said in each section: the received path
  for profile thumbnails and the crate are built; the source path, the webview rule and the PNG step are not (planned
  for milestone M4).
  **The encoder choice of section 2.3 stays Proposed:** the decision on the `unsafe` SIMD layer below `zenwebp`
  (question Q1, keep or swap to `webpkit`) is still to come, and the encoder dependency enters
  `crates/image/Cargo.toml` only after that decision. **Still open:** Q2, the residual of IC7 (the platform decodes a
  valid PNG of attacker-chosen pixels), which is not accepted yet; Q3, the limits. The other questions of section 5
  stay open. Values decided on 2026-10-23 and 2026-10-24 are marked as such; **every value marked proposed stays
  proposed** until its question is answered.
- Date: 2026-10-24
- Spec: ADR 0004 sections 13.1 and 13.2 (crates and dependency rules); the profile image format (WebP, lossy VP8
  only, simple form) is in ADR 0011 section 2.6.4, and Rust-only decoding and the sender's re-encode are IC1, IC4 and
  IC6 below
- Inputs: the WebP encoder spike (report not in the public tree; verdict PASS, encoder `zenwebp` 0.4.4); ADR 0004
  (crate graph, binding table in section 3); ADR 0016 section 2.5 (link previews: the requirements it hands to this
  ADR).
- Non-goals: any code; adding a dependency to a `Cargo.toml` or the lockfile (the implementation does it, section 4); the sticker image format and its decoder policy (a separate ADR, not written yet; section 2.9 says how this ADR leaves room); the preview fetch (ADR 0016); the `Profile` record (ADR 0011); scheduling of the sender's work on the
  web (worker or thread, client work).
- Where the values are: **the accepted values and rules are in section 2 of this page**, each subsection 2.N before its
  reasons. **The proposed ones are marked proposed** (sections 2.3, 2.4, 2.5). A rule, decoder or step that is not built
  yet says so.

Amended 2026-10-24: written; reworked after review and its fix list.
Amended 2026-10-24: guard pattern list widened.
Amended 2026-10-24: the transient allocation of `image-webp` noted in IC2.
Amended 2026-10-30: display decision, section 2.7.
Amended 2026-11-07: status Accepted except the encoder; the decision-log row applied.
Amended 2026-11-16: standard form; accepted values and rules moved to the image codec design; this page keeps the reasons and the proposals.
Amended 2026-11-23: the accepted values and rules of the image codec design for the received image path are back in section 2; the rules, decoders and steps of the source image path and the webview are marked not built yet.
Amended 2026-11-25: wording only, no value: the edge `core -> image` is allowed and not built, because the dependency that no code used was removed; section 2.8 and the drop rule of section 2.2.
Amended 2026-12-04: wording only, no value: the edge `core -> image` is built, because `profile_record` of `core` runs the received-image check on the thumbnails of a `Profile` (IC9 for the writer, IC2 to IC4 for the reader); sections 2.2 and 2.8.
Amended 2026-12-05: status and citations match the code; section 2.4 states the drop rule and the link-preview role; sections 2.5 and 2.6 summarize the accepted source and webview rules; Q7 closed: section 2.6 now matches the status (the IC7 residual is not accepted, Q2 open); no value changed.
Amended 2026-12-05: an original reference in a `Profile` is WebP only (the PNG and JPEG wire values are reserved and refused), section 2.4; the proposed link-preview row and its role are removed until ADR 0016 O4 is decided, sections 2.4 and 2.5.

## 1. Context

ADR 0011 section 2.6.4 fixes the format of every profile picture (lossy VP8 WebP, simple form) and the trust rule:
pictures arrive from the network inside a signed record, so they are untrusted; decoding happens **in Rust, never in
libwebp or the webview**; the sender always re-encodes. Section 2.4 of this ADR holds the exact sizes and byte caps.
None of these says which crate decodes, which crate encodes, what happens before the webview shows a picture, which source formats the sender accepts, or where
the code lives. Four things now depend on those answers:

1. **The encoder.** Neither browsers (WebKit has no canvas WebP encoder) nor the webview can be trusted to produce
   the accepted form, so the client encodes in Rust. The encoder spike compared nine pure-Rust encoders and recommends
   `zenwebp` 0.4.4, with `webpkit` 0.1.0 as the fallback; it left four decisions open: the
   `zenwebp` licence history, the yanked 0.4.5, the `unsafe` in its SIMD dependencies, and the receiver side (its
   risk 4 says the receiver could leave decoding to the platform, which section 2.4 forbids).
2. **The decoder of received pictures** (profile thumbnails and originals, and the link-preview picture of ADR 0016).
3. **The decoders of the sender's source files.** A user picks a camera JPEG or a PNG as an avatar; a preview
   picture comes from an arbitrary web site (ADR 0016 section 2.5 proposed JPEG and PNG and left them to this ADR; IC5 accepts them). Each
   is a new decoder on untrusted bytes.
4. **The webview.** ADR 0016 section 2.5 proposed that the webview is given only a picture that our own code
   generated (a PNG regenerated from the decode); this ADR owns the rule (IC7).

The workspace had no image dependency when this ADR was decided (`Cargo.lock`, 2026-10-24).

## 2. Decision

Each subsection 2.N states its accepted values and rules and then the decision and its reasons; the proposals of
this ADR are in the subsection itself, marked proposed.

### 2.1 Rules (cited by number from other documents)

| Rule | Text |
|---|---|
| **IC1** | **Two policies, two entry points.** *Received* images (from the network) accept only the simple lossy WebP of section 2.4. *Source* images (a file the user picked, or a picture a site served to the sender) accept JPEG, PNG and WebP (IC5). They never share a code path that widens the received policy. |
| **IC2** | **Check before allocating, at the size the decoder really allocates.** Our code reads width and height from the header **of the chunk or segment the decoder allocates from** (for WebP that is the inner `VP8 ` or `VP8L` header, not the `VP8X` canvas) and compares width, height and the decoder's **native output bytes** (`width x height x native bytes per pixel`, with `checked_mul`; 4 B/px for RGBA8, 8 B/px for RGBA16) plus the converted RGB8 copy with the limits of the role (section 2.4, section 2.5) **before** a decoder allocates pixel memory. The libraries' own limits are a second line, not the first. One transient allocation is outside IC2 and `set_memory_limit`: `image-webp`'s `init_partitions` allocates each extra partition from a 24-bit size field (up to 16 MiB, zeroed, freed when `read_exact` hits EOF) before reading it; it is bounded. |
| **IC3** | **One frame only.** An animated picture is refused, never cut to its first frame (animated WebP, PNG with an `acTL` chunk; a GIF is not an accepted format). |
| **IC4** | **WebP: our strict container check first.** Received bytes must be a RIFF container with exactly one `VP8 ` chunk and nothing else (the simple form of ADR 0011 section 2.6.4; VP8L, VP8X, ALPH, ANIM, ICCP, EXIF, XMP, trailing bytes and size mismatches are refused) before the decoder sees them. The same parser, extended to the chunk list of section 2.5, serves the source path. **Canonical form:** every chunk of odd size is followed by exactly one pad byte that is `0x00`; a non-zero pad byte, a missing pad byte or a RIFF size field that does not equal the length minus 8 is refused, so one picture has one encoding. The decoder is never asked to decide what is accepted. |
| **IC5** | **Not built yet.** **Source formats: JPEG, PNG and WebP, detected by magic bytes** (never by file name or MIME type). Everything else is refused with a typed error, in particular **HEIC/HEIF, AVIF, GIF, BMP, TIFF, ICO, JPEG XL and SVG** (a document, not a picture, ADR 0016 section 2.5). |
| **IC6** | **Not built yet.** **Metadata is never copied.** Every output is rebuilt from pixels, so location, camera data, ICC profiles, comments and thumbnails are dropped (ADR 0011 section 2.6.4). The one thing read from a source is the JPEG EXIF orientation (section 2.5). |
| **IC7** | **Not built yet.** **The webview only receives PNG generated by our code** (section 2.6): bytes we encoded from pixels our decoders produced, never a received, picked or downloaded byte. **Enforced first by a webview policy** (a content-security policy and a request filter that refuse every image source but our own, plus a renderer that never emits an image element) and only second by a type and a source scan. |
| **IC8** | **Pixels are RGB, 8 bits, no alpha, in v1.** Alpha is flattened by the sender before encoding (section 2.5); the pixel type is open for alpha so the sticker format can add it. |
| **IC9** | **Built for the thumbnails of a `Profile`** (`pigeon_core::profile_record::sign_own_profile`): nothing is signed before each thumbnail passes the received-image check; not built for the other pictures. **The sender checks its own output.** An encoded picture must pass the received-image check (IC4, IC2 with the role's limits) before it is put in a record. |
| **IC10** | **Pins and review.** Codec crates are pinned with `=`; a bump needs a review, a green `cargo deny`, the hostile-file corpus and the fuzz targets of section 4 to pass. |
| **IC11** | **Not built yet.** **Decoding is bounded per view** (section 2.4): a decoded picture is cached by content hash, the number of concurrent decodes is capped, and an original is decoded only when the user opens it, so a flood of valid pictures cannot become a CPU or memory denial of service. |

Their reasons:

- **IC2, check before allocating.** The libraries' own limits are a second line, not the first. Reading sources and
  running probes on 2026-10-24 showed why: a PNG whose `IHDR` says 60 000 x 60 000 passes `Limits { bytes: 8 MiB }`
  at `read_info()` and then reports `output_buffer_size()` of 10 800 000 000; a simple lossy WebP with the VP8 header
  patched to 16 383 x 16 383 builds a decoder that reports 805 208 067; `image-webp` takes the size of a `VP8X` file
  from the canvas and allocates the frame buffers from the inner `VP8 ` header (`src/decoder.rs`, `src/vp8.rs`
  `read_frame_header`), comparing the two only afterwards, and its memory limit does not cover those buffers. So the
  rule reads the header of the chunk the decoder allocates from, before the decoder exists.
- **IC4, our container check first.** The decoder is never asked to decide what is accepted: `image-webp` also reads
  lossless files (a `VP8L` file gives `is_lossy()` false), so it cannot replace the check. The canonical form (zero
  pad byte, exact RIFF size) gives one picture one encoding.
- **IC11, bounded per view.** A community or a contact list shows many pictures, and a hostile sender can make all
  of them valid; each valid 12 KiB thumbnail still costs a decode.

### 2.2 Decoders

Each decoder is a pure-Rust crate, used with the smallest feature set that builds. All three are also what the `image` crate 0.25.9 uses for these formats (`image-webp` 0.2, `png` 0.18, `zune-jpeg` 0.5.15); the umbrella `image` crate itself is **not** used (more formats, one more layer, no gain).

| Format | Crate and pin | Licence (crates.io API, 2026-10-24) | `unsafe` in own source | Notes |
|---|---|---|---|---|
| WebP | `image-webp` `=0.2.4` | `MIT OR Apache-2.0` | none: `#![forbid(unsafe_code)]` | Two dependencies, `byteorder-lite` and `quick-error`. Decodes lossy, lossless and animated; IC4 and IC3 keep it to what we accept. **Its `VP8X` path takes the picture size from the canvas, while the frame buffers are allocated from the inner `VP8 ` header**: IC2 reads the inner header. |
| PNG | `png` `=0.18.1`; `default-features = false` | `MIT OR Apache-2.0` | none: `#![forbid(unsafe_code)]` | **Not built yet** (not a dependency of `pigeon-image`). Decoding uses `fdeflate` (`forbid(unsafe_code)`); the SIMD checksums `crc32fast` and `simd-adler32` contain `unsafe` (below). The same crate is the PNG **encoder** of IC7. |
| JPEG | `zune-jpeg` `=0.5.15` with `default-features = false, features = ["std"]` | `MIT OR Apache-2.0 OR Zlib` (and `zune-core` 0.5.3, same) | none **with these features**: the crate sets `forbid(unsafe_code)` unless its `x86` or `neon` feature is on, and both are on by default | **Not built yet** (not a dependency of `pigeon-image`). One dependency, `zune-core` (its "unsafe" matches are doc comments). Without the SIMD features decoding is slower; that is acceptable for a sender-side job on pictures we cap (section 2.5). |

The three build for `wasm32-unknown-unknown` with these features. Dependencies with `unsafe` below the decoders (measured by grep on the sources, counts approximate): `crc32fast` 1.5.3 (15 lines, SIMD CRC), `simd-adler32` 0.3.10 (36 lines, SIMD checksum), `flate2` 1.1.10 (37 lines, used only to encode PNG; the C backend `ffi` is off) and `miniz_oxide` (3 lines, `forbid` attribute present). They are among the most used crates of the ecosystem and compute checksums over bytes after the format checks of our code; a review may still ask for more (section 5, Q1 covers the same kind of layer for the encoder).

Verified on 2026-10-24 on a scratch crate outside the repository: the three build for `wasm32-unknown-unknown` with
the chosen features; the guard's cryptographic-package patterns (`CRYPTO_PATTERNS` and `TRANSITIVE_CRYPTO_PATTERNS`,
ADR 0004 section 6) match none of the 43 packages of the probe's lockfile; `cargo deny check licenses advisories sources`
with the repository's `deny.toml` passes.

Rejected:

- **`jpeg-decoder` 0.3.2.** Its README says the crate is in maintenance mode while `image-rs` moves to `zune-jpeg`;
  its default build has `unsafe` in the IDCT and `rayon` as a default dependency (`platform_independent` removes the
  `unsafe`, not the maintenance state).
- **The decoder inside `zenwebp`.** It would put the encoder's SIMD layer (`archmage`, `safe_unaligned_simd`, about
  800 lines of `unsafe` by grep) on the path of untrusted bytes. The encoder sees pixels; a decoder sees an attacker's file.
- **`libwebp` through a wrapper, `libheif`, or the platform codecs (browser, webview, OS).** IC1 and ADR 0011
  section 2.6.4 forbid `libwebp` and the webview for untrusted pictures, and the spike lists RUSTSEC-2023-0060, RUSTSEC-2023-0061 and
  RUSTSEC-2024-0443 for the wrappers. A C library is also outside ADR 0004's Rust-only toolchain.

### 2.3 Encoder: `zenwebp` `=0.4.4`, behind one function (proposed until the decision on the SIMD layer)

This subsection is a proposal.

- **Choice.** `zenwebp` `=0.4.4` with `default-features = false, features = ["std"]`, used **to encode only** (RGB8
  in, simple lossy WebP out), as the encoder spike measured it: output is `RIFF` plus one `VP8 ` chunk in all 252 files,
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
- **cargo-deny, verified.** With the repository's `deny.toml` the five-crate probe gives `advisories ok, licenses ok,
  sources ok`. Informational only: `paste` 1.0.15 (RUSTSEC-2024-0436, unmaintained, a proc macro that `garb` pulls; the
  policy fails only on workspace-direct unmaintained crates). The tree adds 25 compiled packages (27 lock entries) to
  the workspace lock and no version clash with it; the one duplicate is inside `png`'s own tree (section 2.8).
- **`unsafe`, verified.** `zenwebp` has `#![forbid(unsafe_code)]` and no `unsafe` token of its own. Below it,
  `archmage` (218 lines by grep; its macros expand to SIMD intrinsics), `safe_unaligned_simd` (616), `magetypes`
  (72), `bytemuck` (367) and `hashbrown` (351) contain `unsafe`. The encoder never sees a file: it gets pixels that
  our own code decoded, validated and resized. A bug in that layer could still be reachable by crafted **pixel
  values** in a picture, and the SIMD layer is young (the project began in January 2026, 16 stars). **This is the
  point that needs a decision (Q1).**
- **Replaceable by construction.** The encoder is called from one function in the image crate (section 2.8). The
  fallback is `webpkit` `=0.1.0` (`MIT OR Apache-2.0`, no dependencies, `forbid(unsafe_code)`), which the spike
  measured at files 15-36 % larger for the same PSNR (1.06-1.08x at equal SSIM in `Best`, 1.24-1.29x in
  `Balanced`); whether it still reaches every cap for 9/9 photos was not part of the spike's verdict and would be
  measured by the change that swaps it. **Triggers for the swap:** the decision rejects the SIMD layer (Q1), an
  advisory or a yank hits 0.4.4, or upstream relicenses the 0.4 line.
- **Output bytes are not pinned in tests.** On baseline wasm `zenwebp` writes different bytes than native for the
  same quality (252/252 files, spike G). Tests check the form, the dimensions, the cap and that the file decodes,
  never a golden file.

### 2.4 Received images (policy 1)

The order is fixed. The record rules of ADR 0011 section 2.6.4 come first and are not repeated in this path: the record size cap and both signatures are checked before any image header is parsed.

1. **Length** against the role's byte cap (ADR 0011 section 2.6.4).
2. **Strict container check (IC4).** `RIFF`, the size field equal to the length minus 8, `WEBP`, one chunk `VP8 ` whose size fits exactly, a zero pad byte if that size is odd, nothing after it. In the VP8 frame header: key frame, start code `9d 01 2a`, the two scale bits zero, width and height (14 bits each) non-zero.
3. **Dimensions and decoded size (IC2).** Width and height from step 2 (the `VP8 ` chunk's own header, which is what the decoder allocates from) against the role; `width x height x 3` (lossy output is RGB8) against the role's decoded-byte cap. Done before `image-webp` is constructed.
4. **Decode** with `image-webp` into a buffer of exactly `output_buffer_size()` bytes (which step 3 already bounded); check `is_lossy()` and not `is_animated()` again (belt and braces).
5. **Pixels** (RGB8) go to the PNG step of section 2.6. Not built yet: no PNG step exists. Steps 1 to 3 are `validate_received` and step 4 is `decode_rgb`, both in `crates/image/src/webp`.

Roles and limits. The roles are the four profile pictures: avatar thumbnail, banner thumbnail, avatar original and banner original. Their byte caps and dimensions are the profile image sizes in the table of [ADR 0011 section 2.6.4](0011-identity-signing-domains.md#the-records-the-version-rule-the-merge-and-the-revoked-key), the one home of those values; this section does not repeat them. The decoded-byte cap of a role is derived: `width x height x 3` at the role's largest dimensions.

| Role | Decoded bytes (cap) |
|---|---|
| Avatar thumbnail | 110 592 |
| Banner thumbnail | 589 824 |
| Avatar original | 3 145 728 |
| Banner original | 3 240 000 |

No link-preview role exists until ADR 0016 decides its values (O4 there); `crates/image/src/webp/limits.rs` has the four
rows above only. An original reference in a `Profile` names WebP only: the record format refuses the reserved PNG and
JPEG values in every image slot (ADR 0011 section 2.6.4), so a received record cannot steer a reader to a source
decoder (IC1). A Pigeon sender encodes originals as simple lossy WebP, and a reader decodes a received original only in that
form; it drops any other picture and keeps the record (this section and section 2.7). Fetching and showing originals,
and the sender's encoder, are not built yet.

A picture that fails any step is **dropped and the record is not**: the profile shows without that picture (the signature is valid and the record is the user's; a hostile or broken picture does not make a valid record invalid). Decoding is lazy (when the picture is shown), as ADR 0016 section 2.5 says for previews, and not at all when the user turned showing off. Libraries' own limits are set as well (`image-webp`: `set_memory_limit`, which covers metadata chunks and animation, not the frame buffers), but IC2 is what bounds allocation. **Built for the thumbnails of a `Profile`:** `pigeon-core` (`profile_record`) checks each thumbnail with `validate_received` after the signatures verified, and a picture that fails is dropped while the record is kept (`ReceivedPicture::Dropped`). Not built: `decode_rgb` has no caller outside the crate, and the drop rule has no code for originals, because nothing fetches them.

**Decoding is bounded per view (IC11).** Not built yet. A community or a contact list shows many pictures, and each valid 12 KiB thumbnail costs a decode; a hostile sender can make all of them valid. The numbers are proposals (below).

- *Cache by content hash.* The decoded `DisplayPng` is cached by the SHA-256 of the received image bytes (for an original this is the hash already in its reference, [ADR 0011, Fields and caps](0011-identity-signing-domains.md#fields-and-caps); for an inline thumbnail `core` computes it with `crypto`: the leaf codec crate has no hash and no cache). Least recently used, bounded in total bytes. A picture that was refused is cached as refused, so a hostile file is not decoded again at every redraw; a refused entry costs a nominal size against the byte bound and the refused entries are also capped in number, least recently used first, so a stream of unique hostile pictures cannot grow the negative cache without bound.
- *Concurrency cap.* At most N decodes run at the same time; others wait in a queue, and a request for a picture that scrolled out of view is dropped from the queue before it starts.
- *Thumbnails by default, originals on open.* A list, a conversation header or a member list shows thumbnails (at most 589 824 decoded bytes each). An original (up to 3.2 MB decoded) is fetched and decoded **only when the user opens it**, one at a time, and its `DisplayPng` is dropped when the view closes.

The strict container
parser of the spike harness (`riff.rs`, about 100 lines, with planted bad files) is the starting point of step 2, not
a dependency.

**This is how ADR 0016 section 2.5 is met:** it asks for an allocation limit on decoded bytes "not only by reading the
header first"; the library's memory limit does not cover the frame buffers (section 2.1, IC2), so the limit is the
header-first IC2 check and the library's limit is its second line.

**Proposed: the numbers of IC11 (Q3).** The mechanism is in the IC11 paragraph above.

- *Cache.* Bounded in total bytes: **32 MiB** (validated down-only like the other limits). A refused entry costs a
  **nominal 1 KiB** against the byte bound, and the refused entries are also capped at **1024 entries**.
- *Concurrency cap.* **N = 2** decodes at the same time (one per core of a small phone); a bot or the SDK may configure a lower value, never a higher.

### 2.5 Source images (policy 2, sender only)

Decided and not built yet: the pipeline, the per-format rules, the source WebP parser, the orientation rule and the alpha rule.
A source is new attack surface that exists only on the sender's device; the recipient never sees one. In short:

- **Pipeline.** Magic bytes (IC5), byte cap, header (format, dimensions, frame count), the IC2 check, decode, conversion
  to RGB8, orientation, scaling (and crop for avatars and banners), encoding with a binary search on quality, and the IC9
  self-check. Every step has a typed error that carries no picture content.
- **Per format.** JPEG: baseline and progressive, 8 bits, grey or YCbCr; CMYK, 12 bits, arithmetic and lossless JPEG are
  refused. PNG: every colour type and bit depth, read with `STRIP_16` so the native output is at most 4 bytes per pixel;
  animated (`acTL`) is refused. WebP: lossy or lossless, one frame; animated is refused.
- **Source WebP.** Our own chunk-list parser (the IC4 parser, extended) runs before `image-webp` is built: canonical RIFF
  form; either exactly one `VP8 ` or `VP8L` chunk, or `VP8X` first, then at most one `ALPH` (only with `VP8 `), `ICCP`,
  `EXIF` and `XMP` chunks (skipped, never read), then exactly one image chunk. Any other chunk, a second image chunk,
  `ANIM`, `ANMF` or the animation flag is refused. The inner dimensions come from the image chunk, are non-zero and, with
  a `VP8X` header, equal the canvas; IC2 runs on them; alpha indicators that disagree refuse the file.
- **Orientation.** Only the EXIF orientation tag `0x0112` of a JPEG is read, with every offset and count bounds-checked,
  and applied before scaling.

**Proposed: the source limits (Q3).** Hard ceilings are constants in the crate with their source named; configured
values are validated against them and can only go down (a bot's config cannot raise them). The cap counts what a
decoder really holds (IC2): the native output buffer plus the RGB8 copy. The scaled output (at most 1 MP, 3 MB) is
added to the peak but is negligible. So the **allowed peak is at most 7 B/px** (4 native plus 3 converted).

| Role | Input bytes | Per side | Pixels | Allowed peak (native + RGB8) |
|---|---|---|---|---|
| Hard ceiling in code | 32 MiB | 16 383 (the VP8 limit) | 64 000 000 | 448 000 000 (7 B/px) |
| Picked file, default | 16 MiB | 16 383 | 48 000 000 (a 48-megapixel phone photo is 8000 x 6000) | 336 000 000 |
| Site picture for a preview, default | 2 MiB (ADR 0016 section 2.5, proposed) | 4096 | 8 000 000 | 56 000 000 |

(A 16-bit RGBA PNG would be 8 B/px native; because PNG is read with `STRIP_16` it is 4 B/px, and the figure we check
is the one `output_buffer_size()` will report.)

ADR 0016 section 2.5 asks that the preview limits be "at least as strict as those for profile originals". A source must be
decoded in full before it is scaled, so its decoded size cannot be as small as the 1 MP *output* caps of the design; the preview default is the strictest that still lets a normal 1200 x 630 or 4000 x 2000 `og:image` through.
The picked-file default has an open risk on the web: 336 MB at the allowed peak (a 48 MP RGBA8 PNG; a 48 MP JPEG is
144 MB) must fit the wasm memory of mobile browsers. **The implementation measures the peak on wasm and lowers
the default if it does not fit** (the spike measured only 13 MiB for 1024 x 1024 encodes). A link-preview picture
has no received role until ADR 0016 decides its values (O4 there; section 2.4).

**Proposed: the JPEG strict mode.** `DecoderOptions::set_strict_mode(true)`: a truncated file is an error, not a half
picture.

**Proposed: alpha and colour.**

- *Alpha* is flattened onto white before encoding (Q4). The reason is the spike's risk 6: an alpha channel makes the
  encoder emit `VP8X` + `ALPH`, which the product refuses.
- *Colour.* ICC profiles are ignored and every picture is treated as sRGB (Q5). Wide-gamut photos look slightly
  desaturated; honouring profiles means a colour-management dependency and more parsing of untrusted bytes.

### 2.6 The webview only receives PNG generated by our code (IC7)

Decided (Accepted) and not built yet: the rule, the form of the PNG, the webview policy and the type `DisplayPng`. In short:

- **Form of the PNG.** The signature, then exactly `IHDR`, one or more `IDAT` and `IEND`; 8-bit RGB; non-interlaced; no
  ancillary chunk, so the platform applies no colour handling of its own.
- **The policy, first line.** The web build sends a content-security policy that limits images to the page's own origin
  and to the `blob:` URLs the client makes from a `DisplayPng` (`img-src 'self' blob:`, on a `default-src 'none'`
  baseline). Desktop builds serve the document through their own protocol handler with the same policy and add a request
  filter that cancels every request and navigation that is not the handler or `blob:`. The renderer emits only an
  allow-list of text elements and never `img`, `picture`, `source`, `svg`, `video`, `audio`, `object`, `embed`, `iframe`,
  `link`, a `srcset` attribute or a `style` value with `url(`.
- **The type, second line.** `DisplayPng` has a private field and two constructors: `encode` (pixels our own decoder
  produced) and `from_checked_bytes` (a strict form check, then one decode whose size must equal the header size). The
  client's image component accepts nothing else.
- **The test.** A message whose text holds a remote image renders no image element and the test server records zero
  requests, also with the renderer's allow-list switched off.

**What this closes.** The WebP, JPEG and PNG decoders inside a browser or OS are the classic target (`libwebp`
CVE-2023-4863 was exploited in browsers through a crafted WebP). With the rule, the bytes the webview parses have a
fixed structure we chose; the attacker controls pixel values and nothing else. What remains is a bug in the platform's
PNG and zlib decoders that a *valid* stream of attacker-chosen pixels can trigger; it is smaller and it is the
platform's best-tested path, but it is not zero (not accepted yet: open, Q2).

**Why a type is not enough.** Peer text reaches the webview as markup: message text (the markdown subset, not built yet) and the title and
description of a link preview (ADR 0016 section 2.4: plain text, never markdown or HTML; section 2.5: the picture).
An `<img>` element, a `<picture>` or `<source>`, an SVG `<image>`, or a CSS `url()` pointing at a remote or `data:`
address would make the platform fetch and decode **attacker bytes** (the very class IC7 closes) and would tell the
sender's server the reader's IP address. A Rust newtype and a source scan do not see that path. So the enforcement is
the policy, first, and the type and the scan are its second line.

**Alternative kept open.** Painting raw RGBA into a `<canvas>` with `putImageData` would need no image decoder in the
webview at all. It is not chosen because it needs platform-specific script glue and cannot feed a plain `<img>`; it
satisfies IC7 and the client may use it where the glue is cheap.

### 2.7 Accepted input formats, in one line

Received: simple lossy WebP. Source: JPEG, PNG, WebP. **Not accepted: HEIC/HEIF** (iPhone's default).
No pure-Rust HEVC decoder is mature enough for untrusted input, the alternatives are C libraries
(`libheif`/`libde265`, the class of dependency section 2.2 rules out for pictures) and HEVC has patent and licence
encumbrances we do not want to carry; AVIF has the same C-or-young-decoder problem. Confirm if the
product ever needs HEIC (Q6). The display decision of 2026-10-24 is in the decision-log rows of section 6.

### 2.8 Where the code lives: a new leaf crate `pigeon-image` (`crates/image`)

A **leaf**: it depends on **no internal crate** (limits and roles come in as parameters; it never touches `proto`, `crypto` or `platform`). The only crate allowed to depend on it is `pigeon-core`, which is to build and validate the `Profile` and the preview and re-export `DisplayPng` for `sdk`. Built: `pigeon-core` depends on the crate and its `profile_record` module calls `validate_received` for the thumbnails of a `Profile`. Not built: `DisplayPng` does not exist, no encoder exists, and `decode_rgb` has no caller outside the crate. One edge in: **`pigeon-core -> pigeon-image`** (ADR 0004 section 3). The crate is pure computation on bytes: no `cfg(target_*)`, no operating-system call, no I/O; it compiles for `wasm32-unknown-unknown` unchanged. `node` has no edge to `pigeon-image` and its closure does not contain it (a node stores signed records and checks sizes; it never parses an image).

**Dependencies.** `image-webp =0.2.4`, `png =0.18.1` and `zune-jpeg =0.5.15`, each with the features of section 2.2, in `crates/image/Cargo.toml` only, each added by the implementation that first uses it; `zune-core` 0.5.3 comes with `zune-jpeg` (0.5.2 is yanked; the lock must have 0.5.3). The encoder dependency enters only after the decision on ADR 0017 Q1 (pending).

**`deny.toml`.** `png` 0.18.1 depends on `miniz_oxide` 0.8.9 directly and on 0.9.1 through `flate2` 1.1.10, so `cargo deny check bans` fails with `found 2 duplicate entries for crate 'miniz_oxide'`. The change that adds `png` to `crates/image/Cargo.toml` adds an exact skip `miniz_oxide@=0.8.9` in the same pass (a skip for a package that is not in the lock fails `just deny`), with its parent named, as the file's rules require, and after a review. It is the only version clash with the workspace lock.

**Guard.** `[codec-dependency]` of `tools/guards/metadata_check.py` (the pattern list `CODEC_PATTERNS` in one place) refuses a direct dependency on `image-webp`, `zenwebp`, `webpkit`, `png`, `zune-*`, `jpeg-*`, `flate2`, `miniz_oxide`, `image`, `webp`, `libwebp*`, `turbojpeg*`, `webp-animation`, `mozjpeg*`, `lodepng`, `png-*`, `webp-sys`, `gif`, `qoi`, `tiff`, `bmp`, `ravif`, `rav1e`, `avif-*`, `libavif*`, `dav1d*`, `libheif*`, `jpegxl*`, `oxipng` and `pngquant` in any crate but `pigeon-image` (a `*` is a prefix, any other entry is the whole package name, so `imagesize`, `image-meta` and `webpki` are not codecs), with fixtures that break it (`bad-codec-dependency` and the adversarial `renamed-codec-package`, under `tools/guards`).

**Why this respects the binding rules.**

- *Only `crypto` depends on cryptographic libraries (ADR 0004 section 13.2).* No codec dependency is cryptographic: none of the 43
  packages of the probe matches the guard's patterns (section 2.2).
- *Only `platform` and its leaf `win32` have platform `cfg` (ADR 0004 sections 13.2 and 11).* The crate is pure computation on
  bytes. Threads and workers belong to the client and `platform`.
- *`core` has no direct I/O (ADR 0004 section 13.1).* A codec is pure, so it is allowed in `core`'s edge set; the edge to the leaf adds
  no path to `store`, `net` or `platform`.
- *`node` never reaches `core` or `sdk` (ADR 0004 section 13.2) and must not decode pictures.* Its closure does not
  contain `pigeon-image` (see above).

**Why a crate and not a module of `core`.**

- The codec stack is five external crates and 27 lock entries that only this code needs, with its own fuzz targets,
  its own hostile-file corpus and its own `forbid(unsafe_code)` surface. In its own crate a guard can say the
  strongest thing: **only `pigeon-image` may have a codec crate as a direct dependency** (same shape as
  `[crypto]` of `metadata_check.py`). In `core` that rule would admit the whole domain crate.
- It keeps `core` readable (ADR 0004: one responsibility per module) and gives the fuzzers a small
  target that builds fast.
- The cost is one more crate in the workspace (the `image` entry of ADR 0004 section 13.1). ADR 0004 section 2 holds that **one trait**
  does not justify a crate of its own; a codec with five dependencies, three decoders on untrusted input and
  its own review cycle is the case that argument left open.

**Why not `platform`** (the spike's follow-up suggestion). `platform` is a leaf for operating-system services and
`crypto` and `node` both depend on it (ADR 0004 section 3): decoders there would enter the dependency closure of
`crypto` and of the node, which must carry no codec. **Why not `sdk`:** `core` validates the signed `Profile` and
must be able to reject or accept its pictures; `core` cannot name `sdk`.

**What changes in ADR 0004 and the guard.** ADR 0004 section 7 holds the amendment, applied in the
same pass as the crate: the table and `ALLOWED_EDGES` of `metadata_check.py` change together (`tools/guards/tests/adr_graph.rs`), and `just
guards` runs with `--require-all-members` (`justfile`, recipe `guards`), which reports `[membership]` of `metadata_check.py` for a listed
crate that is not a workspace member. A new crate updates the crate-list tests of
`tools/guards/tests` (`support/metadata_check_units.py`, `metadata_check.rs` and `fixtures.rs`; ADR 0004 section 13.3,
"The clippy ban list", item 6).

### 2.9 Room for stickers (a separate ADR, not written yet)

Decided on 2026-10-24: stickers are static **and** animated from the first release of the stickers work (milestone M5),
and the lossy-VP8-only rule stays for profile images and does not apply to them (ADR 0011 section 2.6.4). This ADR
therefore decides nothing about the sticker format. Not built yet: the design of the sticker format is not published
yet; its ADR is planned for milestone M5. The doors this ADR leaves open: the pixel type is open for alpha (IC8), and a
role is data, so a new place (stickers, or the attachments work, milestone M2.7) adds a role and a decision of its own
and never widens the received profile policy.

## 3. Alternatives considered (summary)

| Alternative | Why not |
|---|---|
| Let the webview decode received WebP (spike risk 4) | Against section 2.4 and the CVE class of section 2.6 |
| `libwebp` wrapper for decode and encode | C, RUSTSEC history, does not build for `wasm32-unknown-unknown` (spike), against ADR 0011 section 2.6.4 |
| `webpkit` as the first choice (no dependencies, permissive licence) | Files 15-36 % larger at equal PSNR; kept as the swap-in fallback (section 2.3) |
| Decode with `zenwebp` too (one crate for both) | SIMD `unsafe` on the untrusted path (section 2.2) |
| `image` umbrella crate | Same decoders, more formats and code than IC5 allows |
| Forward the original, strip metadata with a parser | A parser of metadata is attack surface too; section 2.5 says the sender re-encodes |
| Codec inside `core` or `platform` or `sdk` | Section 2.8 |
| Accept HEIC | Section 2.7 |
| Raw RGBA to a canvas as the only display path | Section 2.6 (allowed, not required) |
| Newtype and source scan as the only enforcement of IC7 | Peer markup can carry an `img` or `url()` that neither sees (section 2.6) |

## 4. Consequences

- **Dependencies.** The pins are in section 2.8. `image-webp` is in; `zenwebp =0.4.4` enters only after the decision on
  Q1 (the status block), with the features of section 2.3.
- **`deny.toml`.** The `miniz_oxide` skip is in section 2.8. The duplicate was reproduced in a probe.
- **Crate graph.** ADR 0004 carries the crate: the `image` entry (section 13.1), the rule "`core` may also depend on
  `image`" with the codec-library rule (section 13.2), and the decision row "Internal crate graph" (one more crate,
  the leaf `image`; section 13.5). The decision "Image codec" is in section 6 of this page.
- **Guard.** `[codec-dependency]` of `metadata_check.py` and its pattern list are in section 2.8.
- **Fuzzing and corpus** (F2 and F3): fuzz targets for the strict WebP container check, the PNG form
  checker, the EXIF orientation reader and each decoder entry point with IC2 in front; a corpus of hostile files
  (a PNG header of 60 000 x 60 000, a PNG of RGBA 16-bit at the pixel ceiling, a PNG with large `zTXt` and `iCCP`
  chunks, a JPEG with huge dimensions, truncated files, `acTL` PNG, VP8X with `ALPH`, VP8L, a lied VP8 header,
  **a `VP8X` canvas of 16 x 16 whose inner `VP8 ` header says 16 383 x 16 383, and the same with `VP8L`, a canvas that
  differs from the inner size, a WebP with a non-zero pad byte**, a decompression bomb, a polyglot) that must be refused
  with typed errors and bounded memory. A decode cost bound (time per pixel) is measured by the same fuzz harness, not
  assumed.
- **Product cost.** No HEIC, no honoured ICC profiles, transparency flattened onto white, JPEGs from CMYK sources
  refused: all four are stated limits (Q4 to Q6), each with a clear error and an exit (convert the file).
- **Follow-ups:** F1 create `crates/image`, amend ADR 0004 section 3 and the guard (done; the `deny.toml` skip goes with `png`); F2 received path: strict container checker, decode, `DisplayPng`, fuzz targets;
  F3 source path: decoders with IC2, EXIF orientation, scaling, quality search, hostile corpus, wasm memory
  measurement; F4 client: `DisplayPng`-only image component, the webview policy and its client test (CSP, desktop
  request filter, renderer allow-list, section 2.6), the source scan, worker for the sender job; F5 security review of the SIMD layer and the fuzz results; F6 extend ADR 0005 section 2.4 G6(b) and its header test with the image directives of section 2.6, together with the web threat model work (CSP, Trusted Types, COOP/COEP).
- **Not verified here:** behaviour of the encoder on non-photographic content (the spike used photographs); the wasm
  memory peak for 48 MP sources; the decode time of the largest accepted pictures; `zune-jpeg` without its SIMD
  features on a corpus (speed and strict-mode refusals). Each is an acceptance item of F2 or F3.

## 5. Questions that need an answer

| # | Question |
|---|---|
| Q1 | Accept `zenwebp` 0.4.4 with the `unsafe` SIMD layer below it (`archmage`, `safe_unaligned_simd`, `magetypes`, `bytemuck`, `hashbrown`), or take the `webpkit` fallback now? This ADR recommends `zenwebp` (smaller files, a verified pass of every cap) and the swap triggers of section 2.3. |
| Q2 | Accept the residual risk of IC7 (the platform decodes a valid PNG of attacker-chosen pixels), now that the webview policy of section 2.6 closes the other image sources? Or require the canvas path wherever the glue is possible? |
| Q3 | Confirm or change the source limits of section 2.5 (16 MiB, 48 MP, peak 336 MB; preview 2 MiB, 4096, 8 MP, peak 56 MB), the hard ceilings, and the per-view bounds of section 2.4 (cache 32 MiB, N = 2 concurrent decodes). |
| Q4 | Flatten transparency onto white, or another colour or a theme-aware choice? |
| Q5 | Ignore ICC profiles (treat as sRGB)? |
| Q6 | Refuse HEIC, with the error text of section 2.7. **Partly answered on 2026-10-24 (section 2.7): a HEIC file has no preview.** |

## 6. Decision-log rows

The rows follow the status block of this ADR: a change of the status changes the rows in the same change.

**Profile images and presence (decided on 2026-10-23; ADR 0011 section 2.6.4)**

Profile images are WebP, lossy VP8 only; the sizes are in the table of ADR 0011 section 2.6.4.

**Image codec (ADR 0017, accepted on 2026-10-24 except the encoder; the encoder decision is pending)**

**Accepted (rules IC1 to IC11 of section 2.1).** Received pictures are decoded in Rust by `image-webp`, never by libwebp or the webview, after our strict check of the simple lossy WebP form (IC4) and a check of width, height and decoded size before any allocation, at the size the decoder really allocates (IC2). **Crate location:** the leaf crate `pigeon-image` (`crates/image`), which only `pigeon-core` may depend on, and `pigeon-core` does, for the thumbnails of a `Profile` (section 2.8; row "Internal crate graph").

**Images are shown as WebP thumbnails (decided on 2026-10-24; ADR 0017)**

Every image is shown as a WebP thumbnail.

## 7. Source

- Crates.io API (`https://crates.io/api/v1/crates/<name>`), read on 2026-10-24: versions, licences, yank flags and
  dates; the GitHub API for the repositories' last push and the `jpeg-decoder` README warning; `image` 0.25.9
  `Cargo.toml` for the decoder versions it uses.
- The WebP encoder spike report (not in the public tree): measurements, the candidate table, risks 1 to 6.
- ADR 0011 section 2.6.4 (profile image format); ADR 0004; ADR 0016 section 2.5.
