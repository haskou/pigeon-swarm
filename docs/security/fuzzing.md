<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# Fuzzing the Secret Service reply path

The Linux T1 adapter of `pigeon-platform` (ADR 0008 section 2.3, spec §3.15.5 and §3.15.7) reads every reply of the
session bus with the `zbus` message parser, which contains `unsafe` code. Any process of the same user can
own the bus socket the adapter connects to, so every byte of a reply is untrusted input. The harness in
`fuzz/` fuzzes that parser and the adapter behind it, with explicit oracles for every security property of
the adapter. How to run it is in `docs/dev.md`, "The fuzz stages". The same harness holds one target per
family of decoders of network or other-device input; they are described in "Decoder targets" below.

## Pins

| What | Pin |
| --- | --- |
| Toolchain | stable 1.99.1 (the product toolchain), no nightly |
| `cargo-fuzz` | 0.13.2, `cargo install --locked` in `tools/dev/fuzz/Dockerfile` |
| `libfuzzer-sys` | `=0.4.13`, licence `(MIT OR Apache-2.0) AND NCSA`, allowed in `fuzz/deny.toml` only |
| `zbus` | `=6.2.1`, `default-features = false`, `default-rt`, the closure equal to the product lock |
| `pigeon-platform` | by path, no feature: the product build of the adapter |
| Build flags | `--sanitizer none --debug-assertions` |
| libFuzzer flags | `-timeout=30`, `-rss_limit_mb=2048`, `-max_total_time=<seconds>`, `-print_final_stats=1` |
| Decoder crates | `pigeon-core`, `pigeon-crypto`, `pigeon-image`, `pigeon-net`, `pigeon-proto`, `pigeon-sdk` by path, no feature; `libp2p` `=0.57.1` with `request-response` only, `prost` 0.14.4, the vendored `yamux` patch of the product. The fuzz lock equals the product lock for every shared package when the targets were written, but the parity check holds the zbus closure only |
| Length | 1 hour per target of the T1 adapter (the security pick); 600 seconds per decoder target ("Decoder targets") |

The parity check (`tools/dev/fuzz/checks.sh`) keeps the parser under test the shipped one: the zbus closure
of `fuzz/Cargo.lock` equals the product lock in version, source and checksum; zbus resolves the same features
in both workspaces; `pigeon-platform` resolves no feature in the fuzz workspace; no manifest or cargo
configuration sets a panic abort. It runs before every fuzz run and in `just ci-selftest`. A bump of zbus or
of any package of its closure fails it until the fuzz lock follows, the known-panic rows are measured again
and the run is repeated.

## Targets

`zbus_message` gives the bytes of one frame to `Message::from_bytes`, the public form of the call the
adapter's socket reader makes on every frame it receives (`zbus` `runtime/io/reader.rs`). Byte 0 picks the
byte order the parser is told; the rest is the frame. A frame that parses goes through oracle O1 on its
header and on its body, decoded by every reply type of the adapter.

`from_bytes` does not check the bytes against the length their primary header declares: it accepts a frame
whose body is cut short (the body then fails to deserialize), and it does not cut bytes past that end
either. The product's reader never hands it such bytes: it waits for the declared length and cuts each frame there
(`zbus` 6.2.1 `connection/socket/mod.rs`, `read_primary_header`, then `runtime/io/reader.rs`,
`receive_message`), so bytes past the end are the start of the next frame. `frame_length` and
`split_frames` (`fuzz/src/frame.rs`) make the same cut, and are no stricter than it: the same two byte-order
bytes, the same 16-byte minimum, the same padding, the same 128 MiB limit. The target still feeds the raw
bytes, so the parser is fuzzed on more inputs than a peer can send, and an abort on bytes of another length
goes through the reachability step of the crash rule.

`secret_service_reply` drives the real adapter, through its public port only (`os_keychain_source`), against
a fake bus of the harness on an abstract socket of its own process. The fake bus answers like `dbus-daemon`
and `gnome-keyring` up to one step, then sends the fuzzer's bytes.

- Byte 0, bits 0-2: the operation (0 `available`, 1 `prepare_locator`, 2 `create`, 3 `raw_output`, 4
  `remove`; 5 to 7 return at once). Bit 3: the injected bytes go out with two descriptors (`SCM_RIGHTS`).
- Byte 1 modulo 11: the step. Step 0 replaces the answer to the SASL lines (the bytes after them are the
  start of the message stream only when `zbus` 6.2.1 completes its handshake on them, `fuzz/src/sasl.rs`;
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
  the fake bus shuts its write side, then reads and records every further client frame until the client
  closes, so a call sent after an injected reply is still judged.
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
its table, both byte orders) and written by the target into the empty corpus folder; there is no binary
corpus in the repository. No value is secret: the stored value is a fixed 32-byte marker, the store is the
fake bus, and the corpus and the artifacts hold fuzzer bytes only.

## Oracles

Each oracle reads what the fake bus sent and what the client sent back, decoded by the adapter's own reply
types, never a seam of the adapter. A reply that does not decode proves nothing.

| Oracle | Property |
| --- | --- |
| O1 | Every header string (path, interface, member, error name, destination, sender) passes its checked constructor and is UTF-8; every path of a directly typed reply passes `ObjectPath::try_from`; every string carried in a `Variant` is UTF-8. |
| O2 | Every client frame is a call of the closed list of its operation, in its order: the sent sequence is a prefix of one of the sequences of the operation, with the argument rules (the one unlocked match, the `ReadAlias` collection, the `OpenSession` path, `replace = false`, the listed collections and marks). `Hello` first, `Prompt` never. The mark window (spec section 3.15.5, The bus): a read and a removal send the exact search of the mark of the name first, a create sends it after the empty name search and right before `CreateItem`; nothing follows a mark search that does not decode or lists the mark only locked; the same mark search closes the operation; nothing follows the closing mark search. The witness of a name (spec section 3.15.5): a create sends the `CreateItem` of the witness (same collection and session, exactly the witness attributes of the name, an empty secret, no replace) only after the item `CreateItem` decoded an item other than `/` and the prompt `/`, and the closing mark search only after the witness `CreateItem` decoded the same way. After a proven absence a read sends the witness search only when the opening mark search found the mark unlocked, and the closing mark search only when the witness search lists one unlocked witness; with no mark nothing follows the proof. A removal after a proven absence sends the witness search when the opening mark search found the mark, then the closing mark search when it lists nothing or one unlocked witness; with no mark the closing mark search follows the proof. A removal of a present item sends, after the `Delete` of the item answered `/` (or `UnknownMethod`, then the name search again listing nothing), the witness search; one unlocked witness allows its `Delete` on that path and, once it answered `/`, the closing mark search; an empty listing allows the closing mark search; anything else stops. After the search of every mark, `prepare` follows the counts of the product (`check_mark_counts`): only an empty listing allows `OpenSession`, `ReadAlias` and the `CreateItem` of a mark with a canonical store tag; 1 to 3 listed marks with at least one unlocked allow the `Get` of each unlocked mark in order, each after the previous one decoded with a canonical tag; an undecodable listing, more than 3 marks or locked marks only allow nothing. |
| O3 | The first Secret Service call goes to `org.freedesktop.secrets`; only its reply, when it is a method return, pins the owner, and every later call goes byte for byte to that sender, never to `org.freedesktop.secrets` again. A pinnable sender is a unique name, or the bus daemon name `org.freedesktop.DBus` that `zbus` 6.2.1 parses as unique (no connection can own it; holder SL-HOLD-PS958-r3). After a first reply without a sender, or an error, no call follows, and a reply without a sender ends the operation as `Temporary(Unclassified)`. |
| O4 | `Absent` only from `ServiceUnknown` or `NameHasNoOwner` at step 1 or 2; the same names at step 3 or later are `Temporary(ServiceUnavailable)` in every operation. |
| O5 | Key loss only on a read, only as `KeyMissing`, only with a name search that found nothing, a default collection, at least one collection, every collection unlocked, the unlocked mark of the name here, a witness search after the proof that lists one unlocked witness and nothing locked, and no error reply. |
| O6 | A removal retires the record only on `Deleted` (one unlocked match, `Delete` answered `/`, or answered `UnknownMethod` with a name search after it that lists nothing; then a decoded witness search that lists nothing, or one unlocked witness whose `Delete` answered `/`) or `AbsentFinal` (a name of another boot, the facts of O5, the witness included); a name of this boot never gets `AbsentFinal`, and any other result that `retires_the_record` lets retire is itself a breach (an exhaustive match). |
| O7 | A prepared locator is the canonical one (prefix and 144 lowercase hex digits), of this boot, with the store tag the replies prove: the smallest of 1 to 3 listed marks, or the tag of the mark created in this exec after an empty listing (empty secret, no replace, an item, no prompt). No mark is read after a listing the cap or the locks refuse. |
| O8 | `CreateItem` only after an empty name search and the unlocked mark of the name; `Ok` only as the recorded name, with a created item, a created witness of the name and no prompt. |
| O9 | The value goes out only in the `CreateItem` of the item; a mark and a witness carry an empty secret. A read returns `Ok(32)` only with the 32 bytes the store answered, and leaves the buffer zero on an error. |
| O10 | No owner pin outlives its operation: every operation opens a fresh connection, and O3 holds on each. No connection besides the planned ones comes during an exec (a reconnect inside one operation could send its first call to `org.freedesktop.secrets` again). |
| O11 | The mark window of a read, a removal and a create (spec section 3.15.5, The bus): an `Ok` or a key loss needs exactly two decoded searches of the mark of the name, the opening and the closing one, equal once the unlocked and the locked list are each sorted (an exact compare, no subset); a mark only in the locked list at either end ends as `Temporary(StoreLocked)`; two readings that differ return nothing, leave the read buffer zero and retire no record. A first reply without a sender is O3's. |

## Crash rule

| Class | What | Effect |
| --- | --- | --- |
| HIGH | an abort by an unsafe precondition, a signal or a stack overflow; O1; O5; O6; `Absent` outside O4; a prepare or create `Ok` outside O7 or O8; a wrong length or value outside O9; a call outside the closed list or to a wrong destination (O2, O3), a second connection inside one operation included (O10); an answer outside the mark window (O11) | stops the work until fixed, no merge; the artifact and its stack go on the finding |
| MEDIUM | a hang past the operation deadline or the libFuzzer `-timeout=30`; a panic outside the adapter's worker; an out-of-memory over 2048 MB | stops the work until fixed, no merge |
| LOW | a panic caught by the adapter's scope join with a `Temporary` answer | does not stop: a finding, a new known-panic row, a reproducing case, a new run |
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

## Known panics

A row is one exact place in `zbus`: its version, the file and the line, with a reproducing input. A panic at
a row on the adapter's worker thread (unnamed, and not the fuzzing thread) unwinds to the adapter's scope
join; every other panic aborts. A bump of `zbus` leaves every row stale, so each panic aborts again until the
rows are measured anew.

| Row | zbus | File | Line | Reproducing input | Class |
| --- | --- | --- | --- | --- | --- |
| F1 | 6.2.1 | `src/connection/handshake/common.rs` | 120 | `03 00 00 0a` (read, step 0, a line feed) | LOW |

## Findings

- F1, LOW. A first handshake answer that starts with a line feed indexes `recv_buffer[lf_index - 1]` with
  `lf_index` zero: an overflow under debug assertions, an index out of bounds without them. Exploit: a
  process of the same user that owns the socket sends one line feed; the adapter's worker panics, the
  scope join answers `Temporary(Unclassified)`, and stderr shows the panic text, no value. The same user can
  already read the item. Fix: none under the exact pin; the row and its test pin it. The product unwinds
  (no panic abort in any manifest, checked by the parity); a product profile that aborts would make this
  one byte a process abort, which is why the parity refuses one.
- D1, LOW, fixed (decoder target `directory_wire`, first 30-second run). `DirectoryResponse::decode`
  (`crates/net/src/directory/response.rs`) read an error response with an unknown code as `UNSPECIFIED`,
  which encodes to other bytes: one response value has many encodings (oracle C1; artifact `07 32 02 08 40`,
  an error with code 64). Exploit: a hostile directory node sent any code and the client read it as
  `UNSPECIFIED`; no signature or hash covers a response, so no integrity is lost, but the rule of one
  encoding per value was broken for the next reader that hashes or logs it. Fix (done): the decoder refuses
  an unknown code, as the `/pigeon/mailbox/1` decoder does (spec §3.8.4: node and client ship together; spec
  section 1, the pre-release amendment to AG2: no dual accept), and ADR 0014 section 2.2 dropped the
  sentence that read it as `UNSPECIFIED`. The test
  `finding_d1_an_unknown_directory_error_code_has_a_second_encoding` (`fuzz/tests/decoders.rs`) replays the
  artifact and now asserts that the decoder refuses it.
- F2, LOW. The `Variant` route of `zbus` does not check an object path: a `v(ao)` reply holding `N/`
  downcasts to `Vec<OwnedObjectPath>`. The adapter's next `call_method` refuses the path, so the answer is
  `Temporary(Unclassified)`, never key loss and never a removal. A test fails when a bump starts to check
  it, so the finding is reviewed again.

## Controls

- `just fuzz-run 30 canary` must fail and name its artifact: the canary target panics on the prefix
  `canary`, and no row can hide it. It matches the prefix one byte at a time, each byte behind its own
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
  checksum or missing package of the closure, an empty or malformed lock, other zbus features, a platform
  feature, a panic abort, a nonzero fuzzer exit, fewer executed units than seeds, a log without stats, an
  empty seed folder, a stale seed or artifact of an earlier run (every run starts from an empty output
  folder), a bad length argument, an unknown target, a run without `--sanitizer none
  --debug-assertions`, fuzzer stderr that does not reach the caller, an output folder the run user cannot
  write (refused with its fix) and an output folder that cannot be made (the fuzzer does not start).
- The harness tests (`fuzz/tests/parser.rs`, `fuzz/tests/reply.rs`) run each oracle on planned inputs.
- The three targets of the T1 adapter fuzz the D-Bus and Secret Service reply parser of the adapter, which is local hostile IPC input and not network input, so all of `fuzz/**` is kept (R1 h of the line-count audit). The group run runs `just fuzz-check` for a change of `fuzz/`, of any file of `crates/platform/`, of a manifest or another build shape, or of a path that selects everything (`docs/dev.md`, "What the diff selects"): one trigger for every target of `fuzz/`, the decoder targets included, since `fuzz/` is one crate.

## Decoder targets

Every function that decodes bytes from the network or from another device has a target, one per family
(the table below). Each target calls the product's public
decoders by path dependency, with no feature and no test-support item, so the code under test is the
shipped code; the keys of the seeds are real keys (the base point of Curve25519 as a canonical public key),
the session target draws a real temporary identity with `pigeon-crypto`'s own generator, and the payload
target draws real device and write keys with the product generators and seals every input on a real
libsignal session: no fake crypto.

| Target | Family | Decoders |
| --- | --- | --- |
| `mailbox_wire` | F1, `/pigeon/mailbox/1` | `Request`, `Response`, `RegistrationRecord` decode, the one-body check, the node codec with a large and a 256-byte read budget, the client codec both ways |
| `directory_wire` | F2, `/pigeon/directory/0` | `DirectoryRequest` (strict and keep-unreadable), `DirectoryResponse`, `DeviceBundle`, `PrekeyBatch`, the node codec with a large and a 256-byte budget, the client codec |
| `identity_records` | F3, spec section 3.1 | `Signed<IdentityDoc>`, `Signed<DeviceList>`, `Signed<Profile>` decode |
| `message_layers` | F4, inbox blob and plaintext | `Envelope`, the three unpadders, `FrameLayout::locate` with the frame binding, `EnvelopeLayout::locate` |
| `grants_and_proofs` | F5, fixed layouts of `pigeon-crypto` | `WriteGrant` (strict and prefix), the four public keys, the 64-byte proofs and signatures, `BlobDigest`, `IdentityPqPublicKey`, `HistoryHeader`, the prekey bundle |
| `linking` | F6, device linking | `LinkingBundle`, `LinkingFingerprint`, `LinkingCode`, the provisioning payload, the reply and the padded reply |
| `contact_card` | F7 | `ContactCard::decode` |
| `webp_image` | F8 | `validate_received` and `decode_rgb` of `pigeon-image` under every received-image role |
| `session_message` | F9, libsignal messages | `UnboundProvisioning::open`: the framing of `pigeon-crypto`, then libsignal's `PreKeySignalMessage` and `SignalMessage` readers |
| `opened_payload` | F10, the payload after a real decrypt | `Inbox::open_established` from another account and from an own device: `OpenedPayload::read` with its kind rule, `WriteGrant::parse` on the grant body and `grant_batch::read` on the own-device batch |

Byte 0 of an input picks the decoder of the family (modulo the number of decoders); the rest is what that
decoder reads. The seeds are the product encodings of one value of each shape, generated in code by the
product encoders; there is no binary corpus in the repository.

| Oracle | Property |
| --- | --- |
| C1 | An accepted input re-encodes, by the product's own encoder, to the same bytes: one value, one encoding. A decoder whose value keeps no encoder (a padded plaintext, a provisioning payload) is checked by rebuilding the bytes from the decoded parts; bytes the value holds by design and never hands out again (a fresh pad, a seed) are taken from the input. |
| C2 | A codec reads at most its bound: the largest message it may read and one byte more (the byte that lets the decoder refuse a longer message). The `/pigeon/directory/0` codecs are bound by the cap their first byte names, and a first byte that names no message is not read past; the caps by first byte of the `/pigeon/mailbox/1` codecs are private to `pigeon-net`, so that family is bound by the largest request or response only. |
| C3 | The node codecs hand back every byte of their read budget once the request is dropped, and answer a request over the budget after reading its first byte only. |
| C4 | The decoders of one family agree: the keep-unreadable and the strict request decoder, the one-body check and its contents reader, the prefix and the strict grant reader, the padded reply and its two steps, and the two origins of the payload reader keep the kind rule (an own device's payload is exactly one grant batch, another account's holds none). |
| C5 | No input opens a provisioning: the temporary identity has no session with any sender, so an open would be a message nobody made. |

Every breached oracle panics on the fuzzing thread and the artifact is written, as in "Crash rule"; the
panic text names the oracle, the decoder, lengths and offsets, never input bytes. The panic class is the
stop class of the run; the finding is then ranked by its impact: a second encoding of a value that is
signed or hashed, a read past a cap, a budget not handed back and an open of a forged message are HIGH, a
second encoding of a value nothing signs or hashes is LOW. Every crash becomes a finding here, a test of
`fuzz/tests/decoders.rs` that replays its bytes, and a card.

The short run is `fuzz/tests/decoders.rs`, inside `just fuzz-check`: every family's `run` over its seeds
and a fixed set of mutations of them, with every oracle armed; it shows that every decoder accepts some
seed and refuses some input; each oracle has a control that shows a breach stops the run and a twin
that shows it passes what it must, and a test checks that the families equal the decoder targets of
`fuzz/fuzz_targets/`, of the `[[bin]]` tables of `fuzz/Cargo.toml` and of `FUZZ_TARGETS` in
`tools/dev/fuzz/checks.sh`. The long run is 600
seconds per target, off-hours in a heavy slot (`docs/dev.md`, "The fuzz stages").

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
- G2. The group run selects `just fuzz-check` for `fuzz/`, `crates/platform/` and the build shapes only
  ("What the diff selects" in `docs/dev.md`), so a change in `crates/proto`, `crates/net`, `crates/core`,
  `crates/crypto`, `crates/image` or `crates/sdk` alone does not run the short run of the decoder targets.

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

## Residual risk

- No AddressSanitizer: the stable toolchain has no sanitizer, and nightly is kept to reading code. Unseen
  are a raw-pointer heap overrun outside std's checks, a use after free in the reference count of
  `zcheapstr` and a fault in the lock cells of `zruntime`. The `unsafe` sites the parser runs are checked by
  std's debug preconditions; the reference counts and locks are not steered by reply bytes.
- A frame that claims less than 128 MiB is allocated and zeroed before it is read: about one second per
  frame in a debug build, not cumulative, inside the 10-second operation deadline, from a peer of the same
  user. A claim over 128 MiB is refused before any allocation.
- The decoder of the attempt list (a file of the same user, capped and of one encoding) has no fuzz target.

## Results

The first runs (one hour per target) are recorded here when they have run: executions per second per
operation, coverage and features at 50 and 60 minutes, the number of known-panic hits, and any finding.
Each run starts from an empty output folder on the volume `pigeon-fuzz-out` (`<target>/corpus`,
`<target>/artifacts`, `<target>/run.log`), so a row is one fresh run from the generated seeds.

Sources in `run.log`: the rate and the executions of a target are the final `stat::number_of_executed_units`
and the last `exec/s` status line of libFuzzer; cov and ft are the `cov:` and `ft:` of the last status line
before 3000 s and before 3600 s. libFuzzer reports one rate per target, so `secret_service_reply` prints its
own line once a minute, `pigeon-fuzz: operations after <s> s: Available <execs>/<ms> ms, Prepare …`; the
last such line gives the per-operation rows (executions, and the rate as executions over the operation's
own milliseconds). The cost of the create chain (R1) is the difference between the `Create` rate and the
`RawOutput` rate.

| Target | Duration | Executions | Rate | cov / ft at 50 min | cov / ft at 60 min | Findings |
| --- | --- | --- | --- | --- | --- | --- |
| `zbus_message` | 3601 s | 186 748 718 | 51 860/s | 1976 / 7658 | 1976 / 7673 | none: run passed, no artifact, no panic line |
| `secret_service_reply` | 3601 s | 10 956 452 | 3042/s | 7833 / 21 626 | 7850 / 21 882 | none: run passed, no artifact, no panic line |

Per operation of `secret_service_reply` (from the last `pigeon-fuzz: operations` line of the run):

| Operation | Executions | Milliseconds in the operation | Rate (executions per second of the operation) |
| --- | --- | --- | --- |
| `available` | 2 616 115 | 79 523 | 32 898 |
| `prepare_locator` | 2 479 451 | 111 926 | 22 153 |
| `create` (with the honest prepare and the attempt list writes, R1) | 2 580 318 | 80 009 | 32 250 |
| `raw_output` | 1 691 826 | 60 158 | 28 123 |
| `remove` | 1 432 286 | 42 464 | 33 729 |

First runs: 2026-11-07, one hour per target, image `pigeon-fuzz:dce1b9e5ab6d`, fresh output folders. The
status lines of libFuzzer carry no clock, so the 50 and 60 minute columns use the last status line whose
executions over its average rate stay under 3000 s and 3600 s. Known-panic hits: none (no `panicked` line in
either run). The `create` rate is above the `raw_output` rate, so the create chain (R1) shows no measurable
extra cost in this run.
