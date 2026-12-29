<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# Fuzzing the Secret Service reply path

The Linux T1 adapter of `pigeon-platform` (ADR 0008 [section 2.3](../adr/0008-keystore-second-factor.md#23-tiers-and-the-fallback-without-hardware), [section 2.7](../adr/0008-keystore-second-factor.md#27-the-factor-port) and [section 2.10](../adr/0008-keystore-second-factor.md#210-the-locator-file)) reads every reply of the
session bus with the `zbus` message parser, which contains `unsafe` code. Any process of the same user can
own the bus socket the adapter connects to, so every byte of a reply is untrusted input. The harness in
`fuzz/` fuzzes that parser and the adapter behind it, with explicit oracles for every security property of
the adapter. How to run it is in `docs/dev.md`, "The fuzz stages", and "Running" below. The same harness
holds one target per family of decoders of network or other-device input, and one for the profile files
read before `SQLCipher` opens; they are described in "Decoder targets" below.

## Pins

| What | Pin |
| --- | --- |
| Toolchain | stable 1.99.1 (the product toolchain), no nightly |
| `cargo-fuzz` | 0.13.2, `cargo install --locked` in `tools/dev/fuzz/Dockerfile` |
| `libfuzzer-sys` | `=0.4.13`, licence `(MIT OR Apache-2.0) AND NCSA`, allowed in `fuzz/deny.toml` only |
| `zbus` | `=6.9.0`, `default-features = false`, `default-rt`, the closure equal to the product lock |
| `pigeon-platform` | by path, no feature of its own: the product build of the adapter; `pigeon-sdk` enables `tokio-timer` on it, as in the product build |
| `pigeon-key-protection-charter` | by path, feature `mint`: the harness makes the charter that the key protection callees take, as `pigeon-key-protection` does in the product build (the one normal edge with `mint`) |
| Build flags | `--sanitizer none --debug-assertions` |
| libFuzzer flags | `-timeout=30`, `-rss_limit_mb=2048`, `-max_total_time=<seconds>`, `-print_final_stats=1` |
| Decoder crates | `pigeon-core`, `pigeon-crypto`, `pigeon-image`, `pigeon-net`, `pigeon-proto`, `pigeon-sdk`, `pigeon-store` by path, no feature; `libp2p` `=0.57.1` with `ed25519`, `request-response` and `tls`, `prost` 0.14.4, `yamux` `=0.14.1` and, below `libp2p`, `libp2p-tls` 0.7.0 as the vendored patches of the product (the same `[patch.crates-io]` entries). The parity check holds the whole product closure of the fuzz lock |
| Length | 1 hour per target, every target ("Running") |

The parity check (`tools/dev/fuzz/checks.sh`) keeps the parser under test the shipped one: the product
closure of `fuzz/Cargo.lock` (every package a product crate `pigeon-*` of the fuzz lock reaches, the product
crates and zbus included) equals the product lock in version, source and checksum; the resolved features
come from `cargo tree` over every member of each workspace, the desktop client included, because it ships
the same parsers; zbus resolves the same features in both workspaces; every product crate resolves no feature in the fuzz workspace (none has a
default feature, and `test-support` is for tests only), but the two pairs (`pigeon-platform`, `tokio-timer`)
that `pigeon-sdk` enables in the product build and (`pigeon-key-protection-charter`, `mint`) that
`pigeon-key-protection` enables, which `checks.sh` allows; every other package both workspaces resolve
resolves the same features in both, apart from the product-only pairs (package, feature) listed in
`FUZZ_PRODUCT_ONLY_FEATURES` of `checks.sh`, each with the reason it reaches no fuzzed parser (features the
other product members and their tests switch on; on 2026-12-22 the 434 shared packages beside the 23
product crates resolved the same features apart from the 50 listed pairs, which only the product
resolves, and none resolved a feature only in the harness). A feature only the
harness resolves fails, an unlisted product-only pair fails (a product member that switched on a feature
which lifts a parser bound would leave the fuzzed parser stricter than the shipped one), a listed pair
that no longer differs fails as stale, and a package resolved twice fails; no manifest or cargo
configuration sets a panic abort. It runs before every fuzz run and in `just ci-selftest`. A bump of
any package the product crates of the harness reach fails it until the fuzz lock follows; after a bump of
zbus or of its closure the run is repeated.

## Targets

`zbus_message` gives the bytes of one frame to `Message::from_bytes`, which makes the checks the
adapter's socket reader makes on every frame it receives (`zbus` `runtime/io/reader.rs`). Byte 0 picks the
byte order the parser is told; the rest is the frame. A frame that parses goes through oracle O1 on its
header and on its body, decoded by every reply type of the adapter.

`from_bytes` does not check the bytes against the length their primary header declares: it accepts a frame
whose body is cut short (the body then fails to deserialize), and it does not cut bytes past that end
either. The product's reader never hands it such bytes: it waits for the declared length and cuts each frame there
(`zbus` 6.9.0 `runtime/io/reader.rs`, `receive_message`, with the length of `message/header.rs`,
`PrimaryHeader::parse_with_len`), so bytes past the end are the start of the next frame. `frame_length` and
`split_frames` (`fuzz/src/frame.rs`) make the same cut, and are no stricter than it: the same two byte-order
bytes, the same 16-byte minimum, the same padding, the same 128 MiB limit
(`zbus` also refuses header fields over 64 MiB, which they accept). The target still feeds the raw
bytes, so the parser is fuzzed on more inputs than a peer can send, and an abort on bytes of another length
goes through the reachability step of the crash rule.

`secret_service_reply` drives the real adapter, through its public port only (`os_keychain_source`), against
a fake bus of the harness on an abstract socket of its own process. The fake bus answers like `dbus-daemon`
and `gnome-keyring` up to one step, then sends the fuzzer's bytes.

- Byte 0, bits 0-2: the operation (0 `available`, 1 `prepare_locator`, 2 `create`, 3 `raw_output`, 4
  `remove`; 5 to 7 return at once). Bit 3: the injected bytes go out with two descriptors (`SCM_RIGHTS`).
- Byte 1 modulo 11: the step. Step 0 replaces the answer to the SASL lines (the bytes after them are the
  start of the message stream only when `zbus` 6.9.0 completes its handshake on them, `fuzz/src/sasl.rs`;
  otherwise the client reads no frame and none is paired with a call); step `k` replaces the reply to
  client message `k` of the connection (`Hello` is 1, the first Secret Service call 2, the calls pinned to
  its owner 3 and later). The longest honest sequence is 9 messages (a read or a removal that proves an
  absence over two collections, with the witness search and the closing mark search), so step 10 reaches
  nothing.
- Byte 2: knobs of the honest script: bits 0-1 the marks `prepare` finds (0 to 3), bit 2 the mark of the
  name is absent, bit 3 two collections, bit 4 the name search finds nothing, bit 5 the locator of another
  boot (the first boot digit of the start-up locator rewritten, the one rewrite the harness makes), bit 6
  the witness search finds nothing (otherwise the store holds the witness of the name of the exec, spec
  section 3.15.5, The witness of a name).
- The rest: the injected bytes. Every `5E A1 5E A1` (either byte order) is replaced by the serial of the
  call it answers: the client numbers its calls from a counter of the whole process. After the injection
  the fake bus reads and records every further client frame until the client closes, so a call sent after
  an injected reply is still judged. It shuts its write side at the first call the injected bytes do not
  answer (at once when they hold no whole frame), because `zbus` 6.9.0 sends no call once it
  read the end of the stream.
- A connection that comes to the fake bus with no plan is a stray: closed and counted. After each port
  call the harness opens a fence connection of its own and waits for its answer and until the bus closed
  its side; the bus accepts connections in the order they came, so every stray opened before the call
  returned is counted, and the count of each exec is judged (O10).

The `create` operation takes the product chain: an honest one-mark `prepare_locator`, the durable
`record_attempt` under the profile lock of a profile folder on tmpfs (never the repository, never a
volume), the `create` with the injection, then `retire_attempts` of that name whatever the outcome. A retire
that fails or a list left behind is a harness fault, never a finding. Cost per create exec: one honest
prepare connection and two atomic writes on tmpfs. The harness uses no test-support item: the fuzzed adapter
is the product build.

The seeds are generated in code by the `zbus` builder (each reply shape of the adapter, each error name of
its table, both byte orders, and the input of harness fault H1 below) and written by the target into the empty corpus folder; there is no binary
corpus in the repository. No value is secret: the stored value is a fixed 32-byte marker, the store is the
fake bus, and the corpus and the artifacts hold fuzzer bytes only.

## Oracles

Each oracle reads what the fake bus sent and what the client sent back, decoded by the adapter's own reply
types, never a seam of the adapter. A reply that does not decode proves nothing.

| Oracle | Property |
| --- | --- |
| O1 | Every header string (path, interface, member, error name, destination, sender) passes its checked constructor and is UTF-8; every path of a directly typed reply passes `ObjectPath::try_from`; every string carried in a `Variant` is UTF-8. |
| O2 | Every client frame is a call of the closed list of its operation, in its order: the sent sequence is a prefix of one of the sequences of the operation, with the argument rules (the one unlocked match, the `ReadAlias` collection, the `OpenSession` path, `replace = false`, the listed collections and marks). `Hello` first, `Prompt` never. The mark window (spec section 3.15.5, The bus): a read and a removal send the exact search of the mark of the name first, a create sends it after the empty name search and right before `CreateItem`; nothing follows a mark search that does not decode or lists the mark only locked; the same mark search closes the operation; nothing follows the closing mark search. The witness of a name (spec section 3.15.5): a create sends the `CreateItem` of the witness (same collection and session, exactly the witness attributes of the name, an empty secret, no replace) only after the item `CreateItem` decoded an item other than `/` and the prompt `/`, and the closing mark search only after the witness `CreateItem` decoded the same way. After a proven absence a read sends the witness search only when the opening mark search found the mark unlocked, and the closing mark search only when the witness search lists one unlocked witness; with no mark nothing follows the proof. A removal after a proven absence sends the witness search when the opening mark search found the mark, then the closing mark search when it lists nothing or one unlocked witness; with no mark the closing mark search follows the proof. A removal of a present item sends, after the `Delete` of the item answered `/` (or `UnknownMethod`, then the name search again listing nothing), the witness search; one unlocked witness allows its `Delete` on that path and, once it answered `/`, the closing mark search; an empty listing allows the closing mark search; anything else stops. After the search of every mark, `prepare` follows the rule of the product (`marks_to_read`): only an empty listing allows `OpenSession`, `ReadAlias` and the `CreateItem` of a mark with a canonical store tag; a listing with an unlocked mark allows the `Get` of the first 3 unlocked marks at most, in order, each after the previous one decoded with a canonical tag, however many marks it lists; an undecodable listing or locked marks only allow nothing. |
| O3 | The first Secret Service call goes to `org.freedesktop.secrets`; only its reply, when it is a method return, pins the owner, and every later call goes byte for byte to that sender, never to `org.freedesktop.secrets` again. A pinnable sender is a unique name, or the bus daemon name `org.freedesktop.DBus` that `zbus` 6.9.0 parses as unique (no connection can own it). After a first reply without a sender, or an error, no call follows, and a reply without a sender ends the operation as `Temporary(Unclassified)`. |
| O4 | `Absent` only from `ServiceUnknown` or `NameHasNoOwner` at step 1 or 2; the same names at step 3 or later (an owner that left) are `Temporary(ServiceInterrupted)` in every operation. |
| O5 | Key loss only on a read, only as `KeyMissing`, only with a name search that found nothing, a default collection, at least one collection, every collection unlocked, the unlocked mark of the name here, a witness search after the proof that lists one unlocked witness and nothing locked, and no error reply. |
| O6 | A removal retires the record only on `Deleted` (one unlocked match, `Delete` answered `/`, or answered `UnknownMethod` with a name search after it that lists nothing; then a decoded witness search that lists nothing, or one unlocked witness whose `Delete` answered `/`) or `AbsentFinal` (a name of another boot, the facts of O5, the witness included); a name of this boot never gets `AbsentFinal`, and any other result that `retires_the_record` lets retire is itself a breach (an exhaustive match). |
| O7 | A prepared locator is the canonical one (prefix and 144 lowercase hex digits), of this boot, with the store tag the replies prove: the smallest tag of the marks read, which are all the unlocked marks listed up to 3, or the tag of the mark created in this exec after an empty listing (empty secret, no replace, an item, no prompt). At most 3 marks are read, and none after a listing that does not decode or that lists only locked marks. |
| O8 | `CreateItem` only after an empty name search and the unlocked mark of the name; `Ok` only as the recorded name, with a created item, a created witness of the name and no prompt. |
| O9 | The value goes out only in the `CreateItem` of the item; a mark and a witness carry an empty secret. A read returns `Ok(32)` only with the 32 bytes the store answered, and leaves the buffer zero on an error. |
| O10 | No owner pin outlives its operation: every operation opens a fresh connection, and O3 holds on each. No connection besides the planned ones comes during an exec (a reconnect inside one operation could send its first call to `org.freedesktop.secrets` again). |
| O11 | The mark window of a read, a removal and a create (spec section 3.15.5, The bus): an `Ok` or a key loss needs exactly two decoded searches of the mark of the name, the opening and the closing one, equal once the unlocked and the locked list are each sorted (an exact compare, no subset); a mark only in the locked list at either end ends as `Temporary(StoreLocked)`; two readings that differ return nothing, leave the read buffer zero and retire no record. A first reply without a sender is O3's. |

## Crash rule

| Class | What | Effect |
| --- | --- | --- |
| HIGH | an abort by an unsafe precondition, a signal or a stack overflow; O1; O5; O6; `Absent` outside O4; a prepare or create `Ok` outside O7 or O8; a wrong length or value outside O9; a call outside the closed list or to a wrong destination (O2, O3), a second connection inside one operation included (O10); an answer outside the mark window (O11) | stops the work until fixed, no merge; the artifact and its stack go on the finding |
| MEDIUM | a hang past the operation deadline or the libFuzzer `-timeout=30`; a panic outside the adapter's worker; an out-of-memory over 2048 MB | stops the work until fixed, no merge |
| LOW | a panic caught by the adapter's scope join with a `Temporary` answer | does not stop: the steps of "A new panic" below |
| LOW | an abort of `zbus_message` on frame bytes whose length is not their `frame_length` that does not reproduce through the reachability step below | does not stop: a finding with the artifact, a test in `fuzz/tests/parser.rs` that replays the artifact through `run_through_reader` and pins that it does not abort, and a new replay on every bump of `zbus` (its reader may change) |

Reachability step (`zbus_message` only). An abort of `zbus_message` on frame bytes (the input after byte 0)
whose length is not their `frame_length` (shorter, longer, or a header the reader refuses) is replayed
through `message_target::run_through_reader` (`fuzz/src/message_target.rs`): the bytes are cut into frames
as the product's reader cuts them (`split_frames`), each frame is parsed in the byte order it names, and each
frame that parses goes through O1. An abort that reproduces there is ranked by the table above, by what it
is; one that does not is the LOW row above, because the product's reader never hands those bytes to the
parser. An abort on bytes of exactly their `frame_length` is ranked by the table directly.
`secret_service_reply` needs no such step: its bytes reach the parser through the product's own reader on a
real socket.

A breached oracle panics on the fuzzing thread with its class in the message, and the panic hook of
libFuzzer aborts and writes the artifact. Debug assertions are on, so std's checked preconditions
(`get_unchecked`, `from_raw_parts`, `new_unchecked`), overflows and zbus' own `debug_assert` abort too. There
is no `catch_unwind` in the harness.

## A new panic

No input is known to panic in `zbus` 6.9.0, and no list lets a panic pass: every panic, on the adapter's
worker thread too, aborts the run and writes its artifact. Only `secret_service_reply` starts that worker: a
panic there is replayed from its artifact in a test of `fuzz/tests/reply.rs`, where a panic unwinds as it does
in the product. When the adapter's scope join catches it and the answer is `Temporary`, it is the LOW row of
the crash rule; any other end, and a panic of any other target, is ranked by the other rows. A LOW panic
becomes a finding below, the test stays and pins the answer, and the target runs again once the panic is gone
(a fixed `zbus`). Until then a run that meets the panic again ends there and counts as failed, and the inputs
behind the panic are not fuzzed.

## Findings

- F1, LOW, fixed in `zbus` 6.9.0. A first handshake answer that starts with a line feed indexed
  `recv_buffer[lf_index - 1]` with `lf_index` zero (`connection/handshake/common.rs`, `read_commands`): an
  overflow under debug assertions, an index out of bounds without them. Exploit: a process of the same user
  that owned the socket sent one line feed; the adapter's worker panicked, the scope join answered
  `Temporary(Unclassified)`, and stderr showed the panic text, no value. The same user could already read the
  item. `zbus` now refuses the handshake, and the test
  `a_newline_first_handshake_is_temporary_without_a_panic` (`fuzz/tests/reply.rs`) fails when the panic comes
  back. The product unwinds (no panic abort in any manifest, checked by the parity), so a panic of a
  dependency on the worker stays an error and never ends the process.
- D1, LOW, fixed (decoder target `directory_wire`, first 30-second run). `DirectoryResponse::decode`
  (`crates/proto/src/directory/response.rs`) read an error response with an unknown code as `UNSPECIFIED`,
  which encodes to other bytes: one response value has many encodings (oracle C1; artifact `07 32 02 08 40`,
  an error with code 64). Exploit: a hostile directory node sent any code and the client read it as
  `UNSPECIFIED`; no signature or hash covers a response, so no integrity is lost, but the rule of one
  encoding per value was broken for the next reader that hashes or logs it. Fix (done): the decoder refuses
  an unknown code, as the `/pigeon/mailbox/1` decoder does ([ADR 0025 section 9.4](../adr/0025-device-linking-bundle.md#94-the-wire-on-pigeonmailbox1): node and client ship together;
  [ADR 0012 section 2.12](../adr/0012-crypto-agility-and-pq-roadmap.md#212-pre-release-amendment-to-ag2-ag4-q1-and-v8-no-legacy), the pre-release amendment to AG2: no dual accept), and ADR 0014 section 2.2 dropped the
  sentence that read it as `UNSPECIFIED`. The test
  `finding_d1_an_unknown_directory_error_code_has_a_second_encoding` (`fuzz/tests/decoders.rs`) replays the
  artifact and now asserts that the decoder refuses it.
- F2, LOW. The `Variant` route of `zbus` does not check an object path: a `v(ao)` reply holding `N/`
  downcasts to `Vec<OwnedObjectPath>`. The adapter's next `call_method` refuses the path, so the answer is
  `Temporary(Unclassified)`, never key loss and never a removal. A test fails when a bump starts to check
  it, so the finding is reviewed again.
- F3, LOW (target `tls_certificate`). `certificate::parse` does not check that the curve parameter of an
  elliptic curve key is an object identifier: `asn1-rs` 0.7.2 reads the content of any element as one
  (`src/asn1_types/oid.rs`). A certificate that holds the bytes of P-256 under another tag, with valid
  signatures, is accepted, and a null value is refused as an unsupported algorithm and not as bad DER.
  Exploit: none found. The key is still verified as P-256 or P-384, the certificate key and the host key
  both sign the tag, and the `PeerId` comes from the host key, so a peer gains only an encoding that the
  `libp2p` specification forbids, of its own certificate. Two seeds and the test
  `finding_f3_the_tag_of_the_curve_changes_neither_the_peer_id_nor_what_the_keys_sign`
  (`fuzz/tests/tls_certificate.rs`) pin it, and fail when a bump starts to check the tag. It is closed in
  milestone M5.

## Harness faults

A harness fault stops a run with `HARNESS FAULT (not a finding)` and the facts of the step that failed
(the error of the port call, how far the fake bus got with the connection, the count of strays): the
harness is fixed, the input is kept as a seed, and the run is repeated.

- H1, fixed (`secret_service_reply`, the 3600-second run of 2026-11-22, after 157 177 executions; artifact
  `crash-9c86efaae9de08c33e859b23a25418c2f03719ad`). The honest prepare of the create chain answered
  `Temporary(Unclassified)` at once. Cause: libFuzzer catches `SIGALRM`, the timer of its `-timeout`,
  with a handler installed without `SA_RESTART`, and every socket of the fake bus has a read and a write
  timeout; a socket call under such a timeout fails with `EINTR` when a signal is handled on its thread,
  whatever `SA_RESTART` says (signal(7)). The fake bus took the interrupted read of the SASL lines as the
  end of the client, closed the connection, and the adapter's handshake met a closed socket (`EPIPE`):
  the adapter answered right, the bus was wrong. Shown three ways: the artifact alone (20 times) and the
  artifact after each of the 2 865 inputs of that run's corpus (five rounds) never fail, so the input
  does not decide it; a 900-second run of the unchanged harness failed the same way after 201 755
  executions; and a burst of `SIGALRM` sent to a running fuzzer (a scratch build that records each
  failure of the adapter) failed it the same way within 478 signals, the adapter's handshake meeting
  `EPIPE`. Fix: every socket call of the fake bus that a signal can interrupt is made again
  (`fuzz/src/signals.rs`; the descriptor send of `fuzz/src/fake_bus/sending.rs`); the timeouts still
  bound each wait. Tests: `fuzz/tests/signals.rs` reads the SASL lines and every reply frame through a
  reader that is interrupted before each chunk, and replays the input, now a seed
  (`seeds::HARNESS_FAULT_H1_INPUT`), through the whole chain with every oracle.

## Controls

- `just fuzz-run 30 canary` must fail and name its artifact: the canary target panics on the prefix
  `canary`. It matches the prefix one byte at a time, each byte behind its own
  branch, so every matched byte is a coverage feature and its seed `canar` stays in the corpus, one byte
  from the panic. A whole-prefix comparison does not work as a control: the compiler turns it into one wide
  compare (two loads, xor with the constant, compare with zero), which gives libFuzzer no edge per byte and
  no comparison hint that names a byte; the seed then has the features of a one-byte input, is reduced away
  within the first hundred executions, and the run passes (three runs of 30 s did, about 6.4 million
  executions each, on 2026-11-07).
- The run refuses, before any build, an output volume the run user cannot write, and names the fix. The
  fuzz image has `/fuzz-out` with mode 1777, which Docker copies into a volume that is empty when it is
  mounted, so a new volume is writable; a root-owned volume that is not empty keeps its owner and is
  refused.
- `tools/dev/fuzz/selftest.sh` plants each failure of the parity and of the run judgement: another version,
  checksum or missing package of the closure (`prost`, `libsignal-protocol` and `pigeon-store` among them),
  an empty or malformed lock, other zbus features, a platform feature, the `test-support` feature of
  `pigeon-store`, a feature only the harness resolves, an unlisted product-only feature, a stale listed
  pair, a package resolved twice, a panic abort, a nonzero fuzzer exit, fewer executed units than seeds, a log without stats, an
  empty seed folder, a stale seed or artifact of an earlier run (every run starts from an empty output
  folder), a bad length argument, an unknown target, a run without `--sanitizer none
  --debug-assertions`, fuzzer stderr that does not reach the caller, an output folder the run user cannot
  write (refused with its fix) and an output folder that cannot be made (the fuzzer does not start).
- The harness tests (`fuzz/tests/parser.rs`, `fuzz/tests/reply.rs`) run each oracle on planned inputs.
- The three targets of the T1 adapter fuzz the D-Bus and Secret Service reply parser of the adapter, which is local hostile IPC input and not network input. The gate run runs `just fuzz-check` for a change of `fuzz/`, of any file of `crates/platform/` or of `crates/secret-bus/` (the bus leaf whose replies the targets parse), of a manifest or another build shape, or of a path that selects everything (`docs/dev.md`, "What the diff selects"): one trigger for every target of `fuzz/`, the decoder targets included, since `fuzz/` is one crate.

## Decoder targets

Every function that decodes bytes from the network or from another device has a target, one per family (the
table below), and so do the readers of the profile files that lie beside the database (family F11) and the
frame decoder of the vendored `yamux` that every TCP connection runs (family F12); the notify streams of ADR
0036 are family F13, the certificate parser of the vendored `libp2p-tls` is family F14, and the block protocol
of the data plane is family F15. Each target
calls the product's public decoders by path dependency, with no feature and no test-support item, so the
code under test is the shipped code; the keys of the seeds are real keys (the base point of Curve25519 as a
canonical public key), the session target draws a real temporary identity with `pigeon-crypto`'s own
generator, and the payload target draws real device and write keys with the product generators and seals
every input on a real libsignal session: no fake crypto.

| Target | Family | Decoders |
| --- | --- | --- |
| `mailbox_wire` | F1, `/pigeon/mailbox/1` | `Request`, `Response`, `RegistrationRecord` decode, the one-body check, the node codec with a large and a 256-byte read budget, the client codec both ways |
| `directory_wire` | F2, `/pigeon/directory/0` | `DirectoryRequest` (strict and keep-unreadable), `DirectoryResponse`, `DeviceBundle`, `PrekeyBatch`, the node codec with a large and a 256-byte budget, the client codec |
| `identity_records` | F3, spec sections 3.1 and 3.6.4 | `Signed<IdentityDoc>`, `Signed<DeviceList>`, `Signed<Profile>` decode; the handle record: `SignedHandleEntry::decode`, then `PendingHandleEntry::check` (steps 1 to 8, no signature) under a fixed clock, network and reserved list and under the full-handle and the name key of the seed name; a record passes under the key it is signed for and is refused under the other |
| `message_layers` | F4, inbox blob and plaintext | `Envelope`, the three unpadders, `FrameLayout::locate` with the frame binding, `EnvelopeLayout::locate` |
| `grants_and_proofs` | F5, fixed layouts of `pigeon-crypto` | `WriteGrant` (strict and prefix), the four public keys, the 64-byte proofs and signatures, `BlobDigest`, `IdentityPqPublicKey`, `HistoryHeader`, the prekey bundle, the object manifest with the first block of its object |
| `linking` | F6, device linking | `LinkingBundle`, `LinkingFingerprint`, `LinkingCode`, the provisioning payload, the reply and the padded reply |
| `contact_card` | F7 | `ContactCard::decode` |
| `webp_image` | F8 | `validate_received` and `decode_rgb` of `pigeon-image` under every received-image role |
| `session_message` | F9, libsignal messages | `UnboundProvisioning::open`: the framing of `pigeon-crypto`, then libsignal's `PreKeySignalMessage` and `SignalMessage` readers |
| `opened_payload` | F10, the payload after a real decrypt | `Inbox::open_established` from another account and from an own device: `OpenedPayload::read` with its kind rule and the composition of a text with its message id and sender time (seeds of the refusals: a text with no time, a time with no text, a time body of 7 and of 9 bytes, a second time, a time beside an acknowledgement only), `WriteGrant::parse` on the grant body and `grant_batch::read` on the own-device batch |
| `yamux_frames` | F12, the stream multiplexer of every TCP connection | `yamux::Connection` of the vendored `yamux` (`vendor/yamux`, rules Y-C and Y-W) with the configuration of a node connection: frame headers, data, window updates, pings, go-aways, the stream table and the windows |
| `notify_wire` | F13, `/pigeon/mailbox-notify/1` and `/pigeon/intro-notify/1` (ADR 0036) | The two fixed subscribe layouts (96 and 97 bytes), the subscribe reader of `pigeon-net` under each protocol id (the length comes from the id, no byte more is read), the order of the one-byte frames on the node side and on the client side (one client byte per node frame), and `NodeFrames::step` over a script of time and answers (no frame while one is unanswered, the stream ends at the answer limit and not before). The frame decoders accept a whole conversation, so a single `0x00` byte is accepted by them |
| `tls_certificate` | F14, the certificate of a peer in the TLS handshake of every TCP and QUIC connection | `libp2p::tls::certificate::parse` of the vendored `libp2p-tls` (`vendor/libp2p-tls`), which reads the bytes of a peer that has proved nothing yet: the X.509 fields, the `libp2p` extension, the host key in it, the validity, the algorithms and both signatures |
| `blocks_wire` | F15, `/pigeon/blocks/1` ([ADR 0009 section 2.9](../adr/0009-data-plane.md#29-the-block-protocol-request-answer-and-download)) | The readers of `pigeon-net` over a stream: `read_request`, `RangeReader` over the answer to one range of an object of one block and of an object of 64 KiB and one byte, each block checked by the `VerifiedManifest` of `pigeon-crypto`, and `read_answer_code` with `read_manifest`, whose bytes are opened under the object root |
| `key_files` | F11, the profile files read before `SQLCipher` opens | `KeyFiles::read_for_unlock` of `pigeon-store` over a fuzzed key file `<db>.rootkey` and over a fuzzed locator `<db>.locator-<kk>` beside a product key file of its kind, `AttemptList::decode` and `retire_attempts` of `pigeon-platform` over a fuzzed `<db>.t1-attempts`, and `HybridLocator::decode` of `pigeon-platform`, the payload of the locator of a hybrid kind |

The `key_files` target reads real files of a profile folder on tmpfs (`/dev/shm`, the folder of
`fuzz/src/environment.rs`) with the product file system and the product profile lock: any process of the
same user can write those files, so each is untrusted input of the unlock and of the clean-up of T1
attempts. Its seeds are the key file of one password-only wrap made at the production Argon2id cost per
process, with one database key sealed under its root key, and the key file and locator of each factor kind:
the T0 kinds 0x02 to 0x05, written by the product writer `KeyFiles::create`, and the T1 kind 0x10
(`os-keychain`, the factor of the Linux tier). A factor wrap needs the hardware or the keychain of its
kind, so the fixture rewrites bytes 1 and 2 of the password-only wrap (mode and kind) to a
password-and-factor wrap of the kind, which the product reader `WrappedRootKey::from_bytes` must accept;
nothing derives or opens a wrap (the key-file reader never does). The product writer refuses a T1 locator
outside an attempt the adapter mints, so the T1 key file and locator are laid out by the harness from the
relabelled wrap and a locator of kind 0x10, by the same one encoding that C1 checks on every read. The
attempt-list seeds (one, two and eight short entries, one entry of the longest name, the largest list of
eight entries of the longest name, and that list with one byte more) are built from the layout of the
module documentation of `pigeon_platform::key_files`, which has no writer without an adapter: the clean-up
oracle (C6) compares the product's own rewrite with that layout on every accepted list.

The `yamux_frames` target drives one `yamux::Connection` with the configuration of a node connection:
`harness_config` repeats the steps of `pigeon_net::transport::yamux_config`, the one builder of the node,
and a test compares their `Debug` output for every cap 0 to 255 (`fuzz/tests/yamux_frames.rs`), and the same for the client's
`TransportWindows::CLIENT.yamux()` at `Vc` = 3; the raw
connection, not the `libp2p` muxer around it, keeps the chunks of a stream visible one by one. Byte 0 is the
stream cap, 0 to 255, a strict superset of the validated 1 to 99, so the stream limit `V` runs from 4 to
514 and crosses the 256 streams of the ack backlog of `yamux`; bit 0 of byte 1 picks the side (the node
accepted the connection, or dialed one of its `--peer` nodes). The rest is segments, each a length byte
(`L + 1` bytes when `L` is below 128, else `L - 127` times 4 KiB), a read mask and its bytes. The driver needs
no runtime, timer or answer (a no-op waker; the pings of `yamux` stay unanswered, and its round-trip clock
changes only the size of window updates, which rule Y-W caps): per segment it drains `poll_next_inbound`
and gives one read of at most 4 KiB to each held stream `i` whose mask bit `i % 8` is set, so never-read and
read streams mix. Every accepted stream is held to the end, so `yamux` drops none. After the last segment
each held stream is drained one chunk at a time without polling the connection, then the input ends and
the connection is drained once more. The work per input is bounded by the input (one drain per segment, one
read per held stream per segment). The seeds hold each frame kind and each refusal (version, tag, a body past
1 MiB or past the credit, a stream id of the wrong side, stream `V + 1`) at the caps 1, 4 and 99, on both
sides, one in 1-byte segments, and 40 one-byte frames on a stream nobody reads (rule Y-C).

The `tls_certificate` target gives the bytes after byte 0 to the parser as one certificate. The seeds
(`fuzz/src/decoders/tls_certificate/seed_cases.rs`) are a certificate from the product's own generator, the
certificate of finding F3 and at least one certificate per refusal class of the parser: cut short, no
`libp2p` extension, two of them, one that is no signed key, a host key of an unknown type, an unknown
critical extension, expired, not valid yet, a curve that is missing or a null value, a hash that is too
short, a wrong signature of the certificate key under ECDSA, Ed25519 and RSA-PSS, and a wrong signature of
the host key. Two refusals have no seed of their own: a P-521 and an Ed448 certificate key, whose signatures
the parser knows and cannot verify, end with the error of a wrong signature. Each refused seed but the last
is a product certificate that is cut or has the parts replaced that its name says; most seeds for an
algorithm replace both the algorithm of the key and that of the signature. The last, the wrong signature of
the host key, needs a valid signature of the certificate key over it, so it is the invalid certificate of
the `libp2p` TLS specification. The longest seed is full of extensions and has about 64 900 bytes, which is
within 1 KiB of the longest message a TLS handshake allows (65 535 bytes); the inputs reach that length and
not the last bytes below the limit. The oracles read the extension with a small DER reader of the harness,
never with the parser under test.

The clean-up input is a mask byte, then the list: bit `i` names entry `i` for the clean-up to drop (bits
past the count name nothing), and a name no list holds is always named too; its seeds carry the masks
none, the first entry, a middle entry and all. libFuzzer is started with no `-max_len`, so it caps its
inputs at the longest seed or 4096 bytes, whichever is more: every family whose largest cap lies past 4096
bytes and below 1 MiB has one seed one byte longer than that cap, and `key_files` has for each kind a
locator of `locator_max_len` bytes and one of a byte more, the longest hybrid payload and one of a byte
more, and the attempt lists of `ATTEMPT_LIST_MAX_LEN` bytes and of a byte more, so the inputs reach each cap and pass it. The `max_len` line of each run's log is in its
Results row.

Byte 0 of an input picks the decoder of the family (modulo the number of decoders); the rest is what that
decoder reads. The seeds are the product encodings of one value of each shape, generated in code by the
product encoders; there is no binary corpus in the repository.

| Oracle | Property |
| --- | --- |
| C1 | Not armed for `tls_certificate` (gap G5). An accepted input re-encodes, by the product's own encoder, to the same bytes: one value, one encoding. A decoder whose value keeps no encoder (a padded plaintext, a provisioning payload) is checked by rebuilding the bytes from the decoded parts; bytes the value holds by design and never hands out again (a fresh pad, a seed) are taken from the input. |
| C2 | A codec reads at most its bound: the largest message it may read and one byte more (the byte that lets the decoder refuse a longer message). The `/pigeon/directory/0` codecs are bound by the cap their first byte names, and a first byte that names no message is not read past; the caps by first byte of the `/pigeon/mailbox/1` codecs are private to `pigeon-net`, so that family is bound by the largest request or response only. |
| C3 | The node codecs hand back every byte of their read budget once the request is dropped, and answer a request over the budget after reading its first byte only. |
| C4 | The decoders of one family agree: the keep-unreadable and the strict request decoder, the one-body check and its contents reader, the prefix and the strict grant reader, the padded reply and its two steps, the handle record check and its decoder (the check refuses by the encoding exactly what the decoder refuses, for the same reason, and passes only the decoded entry), and the two origins of the payload reader keep the kind rule (an own device's payload is exactly one grant batch, another account's holds none). |
| C5 | No input opens a provisioning: the temporary identity has no session with any sender, so an open would be a message nobody made. |
| C6 | A read of the profile files writes nothing: after `read_for_unlock` the folder holds the same files with the same bytes, whether the read accepted or refused. A refused attempt list is kept byte for byte by the clean-up; a clean-up of an accepted list leaves exactly the layout of the entries it was not asked to drop, in order, or no file when none is left, and no temporary file; when it was asked to drop no listed entry, the list file is the one placed (same device and inode), not a rewrite. |
| C7 | `yamux_frames`: the connection holds at most `V` streams, inbound and outbound together; the driver holds every stream, so the count is exact. The client connection runs at `Vc` = 3 (`drive_client`, `Mode::Client`, the node's streams on even ids and the client's requests): a fourth stream is refused at its header with a go-away, and two requests and the notify stream succeed, a node stream beside them being refused (tests of `fuzz/tests/yamux_frames.rs`, ADR 0021 §2.14, "The client connection"); the fuzz input format has no client side at `Vc`. |
| C8 | `yamux_frames`: after the last segment a held stream holds at most `W` = 262 144 unread bytes in at most `2W / C + 2` = 34 chunks (`C` = 16 KiB), the premises of the bound `H` of `vendor/yamux/PIGEON-PATCH.md`. `H` itself, in bytes, needs a counting allocator; the resident-set tests of `crates/node/tests/yamux_buffer.rs` keep it. |
| C9 | `yamux_frames`: at most one new stream per 12-byte frame header of the input, plus one, so no input makes the connection hand out streams without end. |
| C10 | `tls_certificate`: the `PeerId` of an accepted certificate is the one encoding of the Ed25519 key in its `libp2p` extension (the product build reads no other key type). |
| C11 | `tls_certificate`: the host key of an accepted certificate signed the subject key info of that certificate, so nobody can present a certificate under the `PeerId` of another node. |
| C12 | `blocks_wire`: a block that the reader hands out is the block of the seed object at the next index, with its last flag, and the reader stops at the last byte its outcome needs: the code that ends an answer, or the block. After an error it reads nothing more. |

For the `key_files` family, C1 rebuilds the key file (version byte, wrapped root key, wrapped database key),
the locator (version byte, kind, payload) and the attempt list (its layout, which also refuses a count
outside 1 to 8, a name of 0 or more than 4096 bytes and a name listed twice) from what the readers handed
out; C2 bounds every accepted file by the cap of its bounded read (`KEY_FILE_MAX_LEN`, `locator_max_len` of the kind,
`ATTEMPT_LIST_MAX_LEN`); C4 holds the reader to the locator of the key file's kind exactly when that kind
has one, and the clean-up to refuse a list exactly when the decoder does. The payload of a hybrid kind has C1
and C2 too: the encoder writes the same bytes from the three parts read and the check of the product, at most 7748 of them, and a refused
payload is key loss.

Every breached oracle panics on the fuzzing thread and the artifact is written, as in "Crash rule"; the panic
text names the oracle, the decoder, lengths and offsets, never input bytes. The panic class is the stop class
of the run; the finding is then ranked by its impact: a second encoding of a value that is signed or hashed, a
read past a cap, a budget not handed back, an open of a forged message, a stream past the limit `V`, a held
stream past the premises of `H`, a stream no frame opened, a `PeerId` that is not the one of the host key, a
certificate that the host key did not sign and a block that is not the one of its place are HIGH, a second
encoding of a value nothing signs or hashes is LOW. Every crash becomes a finding here, a test of
`fuzz/tests/decoders.rs` that replays its bytes, and a task.

The short run is `fuzz/tests/decoders.rs`, inside `just fuzz-check`: every family's `run` over its seeds and
a fixed set of mutations of them, with every oracle armed; it shows that every decoder accepts some seed and
refuses some input; each oracle has a control that shows a breach stops the run and a twin that shows it
passes what it must, and a test checks that the families equal the decoder targets of `fuzz/fuzz_targets/`,
of the `[[bin]]` tables of `fuzz/Cargo.toml` and of `FUZZ_TARGETS` in `tools/dev/fuzz/checks.sh`. The
oracles of the `key_files` family have their controls and twins in `fuzz/tests/key_files.rs`, those of
`tls_certificate` in `fuzz/tests/tls_certificate.rs`, beside the test that each seed ends with the refusal
its name says, and those of `yamux_frames` in `fuzz/tests/yamux_frames.rs`, beside the facts of the vendored
`yamux` that ADR 0021 section 2.14 counts: stream `V + 1` is refused with a go-away (the connection reads
on, so a peer that ignores the go-away keeps its `V` streams), a body claim over 1 MiB ends the connection
at its header, a first body over the credit opens no stream, and small frames on a stream nobody reads merge
into one chunk. The long run is one hour per target ("Running").

Gaps:

- G1, closed. `OpenedPayload::read` and `grant_batch::read` of `pigeon-core` are crate-private and reached
  only after a real decrypt. The target `opened_payload` reaches them through `Inbox::open_established`:
  a receiving device starts a session with a device of another account and with another device of its own
  account (the product's first-message seal, open and bind), and each input is sealed as the payload of
  one plain ratchet message on the sender's session, imported again from its kept record, and opened on a
  copy of the receiver's kept table, so every input meets the same state. A product build draws a device
  key or a write key only from a root key, and a root key only behind a password wrap, so the target
  makes one password-only wrap at the production Argon2id cost per process (a fixed harness password, two
  fixed harness seeds) and keeps nothing of it but the root key. A refusal other than the payload readers'
  is a harness fault, so no input stops before the readers unseen.
- G2. The gate run selects `just fuzz-check` for `fuzz/`, `crates/platform/`, `crates/secret-bus/` and the build shapes only
  ("What the diff selects" in `docs/dev.md`), so a change in `crates/proto`, `crates/net`, `crates/core`,
  `crates/crypto`, `crates/image`, `crates/sdk` or `crates/store` alone does not run the short run of the
  decoder targets. The node side of the `yamux` configuration compare is also held in the crate tier:
  a test of `pigeon-net` pins the `Debug` form of `yamux_config(12)`.
- G3. Caps of 1 MiB or more (the response cap of `/pigeon/mailbox/1`, the original image roles of 1 and
  2 MiB) are fuzzed below their bound only (`MAX_SEED_BYTES` in `fuzz/src/decoders.rs`); the `max_len`
  column of "Results" shows it.
- G4. `yamux_frames` drives the `yamux` connection without the `libp2p` muxer around it (whose buffer of
  inbound streams drops streams past 256) and without QUIC: the QUIC windows rest on the derivation of ADR
  0021 section 2.14, "QUIC bound".
- G5. libFuzzer cannot sign, so an input of `tls_certificate` that passes the signature of the certificate
  key differs from a seed only outside the signed part. The signature that a peer makes over the handshake
  itself (`verify_signature`, called after the parse) is not driven. C1 is not armed for this target: the
  parser drops the bytes after the certificate, so one accepted certificate has many encodings. The `PeerId`
  comes from the host key and never from those bytes, and nothing may take the bytes of a certificate as an
  identity.

First run of the decoder targets (2026-11-21, 30 seconds per target, one fresh output folder each):

| Target | Executions | Seeds | Findings |
| --- | --- | --- | --- |
| `mailbox_wire` | 23 709 097 | 44 | none |
| `directory_wire` | stopped by a breach | | D1 |
| `identity_records` | 13 117 355 | 3 | none |
| `message_layers` | 6 729 772 | 6 | none |
| `grants_and_proofs` | 5 833 570 | 19 | none |
| `linking` | 7 654 430 | 8 | none |
| `contact_card` | 7 787 130 | 3 | none |
| `webp_image` | 2 167 122 | 5 | none |
| `session_message` | 7 835 330 | 2 | none |
| `opened_payload` | 33 625 | 5 | none (first run 2026-11-21, after the others: 1084 executions per second, each input sealed and opened on a real session) |
| `key_files` | 1 480 876 | 17 | none (first run 2026-11-22, 120 seconds: 12 238 executions per second, cov 598, ft 1070, corpus 94 inputs) |
| `blocks_wire` | 73 723 839 | 39 | none (first run 2026-12-27, 300 seconds: 244 929 executions per second, cov 291, ft 416, corpus 35 inputs, inputs up to 65 605 bytes) |

## Residual risk

- No AddressSanitizer: the stable toolchain has no sanitizer, and nightly is kept to reading code. Unseen
  are a raw-pointer heap overrun outside std's checks, a use after free in the reference count of
  `zcheapstr` and a fault in the lock cells of `zruntime`. The `unsafe` sites the parser runs are checked by
  std's debug preconditions; the reference counts and locks are not steered by reply bytes.
- A frame that claims less than 128 MiB is allocated and zeroed before it is read: about one second per
  frame in a debug build, not cumulative, inside the 10-second operation deadline, from a peer of the same
  user. A claim over 128 MiB is refused before any allocation.

## Running

`just fuzz-run <seconds> <target>...` runs on the host only, one container per call, its targets one after
the other (`docs/dev.md`, "The fuzz stages"). The run of Gate M1 is one hour per target with no failure,
every target of `FUZZ_TARGETS` but `canary` (17), in five parallel calls of three or four targets, each call
one heavy slot with a container name of its own, about four hours of wall clock:

```sh
FUZZ_RUN_NAME=pigeon-fuzz-run-1 just fuzz-run 3600 zbus_message secret_service_reply mailbox_wire
FUZZ_RUN_NAME=pigeon-fuzz-run-2 just fuzz-run 3600 directory_wire identity_records message_layers
FUZZ_RUN_NAME=pigeon-fuzz-run-3 just fuzz-run 3600 grants_and_proofs linking contact_card
FUZZ_RUN_NAME=pigeon-fuzz-run-4 just fuzz-run 3600 webp_image session_message opened_payload key_files
FUZZ_RUN_NAME=pigeon-fuzz-run-5 just fuzz-run 3600 yamux_frames notify_wire tls_certificate blocks_wire
```

The calls share the image, the target volume (cargo's own lock serializes their builds) and the output
volume (each call empties and fills only the folders of its own targets). `just fuzz-run 30 canary` runs
before them and must fail. A crash is a finding: its artifact is kept outside the repository, it is ranked
by the crash rule and fixed with a regression test in the parser's crate, and the run of that target is
repeated. The table of the run goes under "Results".

## Results

The first runs (one hour per target) are recorded here when they have run: executions per second per
operation, coverage and features at 50 and 60 minutes, and any finding.
Each run starts from an empty output folder on the volume `pigeon-fuzz-out` (`<target>/corpus`,
`<target>/artifacts`, `<target>/run.log`), so a row is one fresh run from the generated seeds.

Sources in `run.log`: the rate and the executions of a target are the final `stat::number_of_executed_units`
and the last `exec/s` status line of libFuzzer; cov and ft are the `cov:` and `ft:` of the last status line
before 3000 s and before 3600 s. libFuzzer reports one rate per target, so `secret_service_reply` prints its
own line once a minute, `pigeon-fuzz: operations after <s> s: Available <execs>/<ms> ms, Prepare …`; the
last such line gives the per-operation rows (executions, and the rate as executions over the operation's
own milliseconds). The cost of the create chain (R1) is the difference between the `Create` rate and the
`RawOutput` rate.

| Target | Duration | Executions | Rate | cov / ft at 50 min | cov / ft at 60 min | Corpus | Artifacts | Largest input (libFuzzer `max_len`) | Findings |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `zbus_message` | 3601 s | 110 546 981 | 30 698/s | 1 969 / 7 636 | 1 970 / 7 728 | 2 780 | 0 | 4 096 | none: run passed, no artifact, no panic line (first call set) |
| `secret_service_reply` | 3601 s | 6 322 634 | 1 755/s | 8 410 / 23 207 | 8 426 / 23 394 | 2 741 | 0 | 4 096 | none: run passed, no artifact, no panic line (rerun after H1) |
| `mailbox_wire` | 3601 s | 2 267 366 622 | 629 649/s | 1 330 / 2 655 | 1 330 / 2 657 | 1 037 | 0 | 262 314 | none: run passed, no artifact, no panic line (first call set) |
| `directory_wire` | 3601 s | 1 798 301 329 | 499 389/s | 1 610 / 4 436 | 1 610 / 4 436 | 1 325 | 0 | 65 538 | none: run passed, no artifact, no panic line (first call set) |
| `identity_records` | 3601 s | 2 225 824 311 | 618 112/s | 918 / 2 348 | 918 / 2 348 | 839 | 0 | 65 522 | none: run passed, no artifact, no panic line (first call set) |
| `message_layers` | 3601 s | 999 851 934 | 277 659/s | 275 / 341 | 275 / 341 | 83 | 0 | 262 213 | none: run passed, no artifact, no panic line (rerun after H1) |
| `grants_and_proofs` | 3601 s | 614 629 906 | 170 683/s | 266 / 440 | 266 / 440 | 85 | 0 | 4 096 | none: run passed, no artifact, no panic line (first call set) |
| `linking` | 3601 s | 977 247 533 | 271 382/s | 1 017 / 2 060 | 1 029 / 2 106 | 563 | 0 | 258 050 | none: run passed, no artifact, no panic line (first call set) |
| `contact_card` | 3601 s | 617 046 881 | 171 354/s | 812 / 3 156 | 812 / 3 169 | 769 | 0 | 4 096 | none: run passed, no artifact, no panic line (rerun after H1) |
| `webp_image` | 3601 s | 193 288 502 | 53 676/s | 801 / 3 222 | 801 / 3 225 | 865 | 0 | 24 578 | none: run passed, no artifact, no panic line (first call set) |
| `session_message` | 3601 s | 853 071 627 | 236 898/s | 1 043 / 1 887 | 1 043 / 1 887 | 491 | 0 | 262 146 | none: run passed, no artifact, no panic line (first call set) |
| `opened_payload` | 3601 s | 3 895 594 | 1 081/s | 4 865 / 6 713 | 4 866 / 6 714 | 63 | 0 | 258 034 | none: run passed, no artifact, no panic line (rerun after H1) |
| `key_files` | 3601 s | 42 290 575 | 11 744/s | 669 / 1 269 | 669 / 1 269 | 126 | 0 | 32 797 | none: run passed, no artifact, no panic line (rerun after H1) |
| `yamux_frames` | 3601 s | 90 988 640 | 25 267/s | 652 / 3 370 | 652 / 3 373 | 536 | 0 | 262 178 | none: run passed, no artifact, no panic line, peak RSS 98 MB (first run 2026-12-06, 20 seeds, alone on the fifth call) |
| `tls_certificate` | 3601 s | 26 005 104 | 7 221/s | 1 614 / 2 911 | 1 615 / 2 924 | 741 | 0 | 64 900 | none new: run passed, no artifact, no panic line, peak RSS 100 MB (first run 2026-12-24, 19 seeds, after a canary run that failed as it must); F3 is from the seed test |

Per operation of `secret_service_reply` (from the last `pigeon-fuzz: operations` line of the run):

| Operation | Executions | Milliseconds in the operation | Rate (executions per second of the operation) |
| --- | --- | --- | --- |
| `available` | 1 804 709 | 151 741 | 11 893 |
| `prepare_locator` | 678 919 | 68 845 | 9 862 |
| `create` (with the honest prepare and the attempt list writes, R1) | 1 524 815 | 417 075 | 3 656 |
| `raw_output` | 1 218 759 | 116 017 | 10 505 |
| `remove` | 983 567 | 80 770 | 12 177 |

Run of Gate M1, 2026-11-22: one hour per target, all 13 targets then, in the first four calls of "Running",
fresh output folders. Eight targets passed in the first call set (commit base
`4da5695c`); a host restart cut `message_layers`, `contact_card` and `opened_payload`, `key_files` had not
started, and `secret_service_reply` stopped on harness fault H1 ("Harness faults"). Those five ran again on
the tree with the fix of H1 (commit base `114f798b`). From each run base to the Gate tree no product source
a fuzzed decoder reads changed, and `url` 2.5.9 reaches no fuzzed decoder, so the results carry over to the
Gate tree. `just fuzz-run 30 canary` exited 1 with its artifact before each call set. The logs are kept
outside the repository. The status lines of libFuzzer carry no clock, so the
50 and 60 minute columns use the last status line whose executions over its average rate stay under 3000 s
and 3600 s; the corpus is the `corp:` count of the last status line; the largest input is the `max_len`
libFuzzer reports at start (`-max_len` is not set; it is the largest seed, each family's over-cap seed, or
the libFuzzer default of 4096). Panics: none (no `panicked` line in any counted run; the one of
the first call set is harness fault H1). Findings: none; D1 and F1 to F2 above are from earlier runs. The
`create` rate is now about a third of the `raw_output` rate: the cost of the create chain (R1), the honest
prepare and two atomic writes on tmpfs per exec, shows in this run, where four fuzzers shared the host.
