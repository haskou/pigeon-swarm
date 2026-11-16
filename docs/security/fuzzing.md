<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# Fuzzing the Secret Service reply path

The Linux T1 adapter of `pigeon-platform` (ADR 0008 section 2.3, spec §3.15.5 and §3.15.7) reads every reply of the
session bus with the `zbus` message parser, which contains `unsafe` code. Any process of the same user can
own the bus socket the adapter connects to, so every byte of a reply is untrusted input. The harness in
`fuzz/` fuzzes that parser and the adapter behind it, with explicit oracles for every security property of
the adapter. How to run it is in `docs/dev.md`, "The fuzz stages".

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
| Length | 1 hour per target (the security pick, the only length in the sources) |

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
- Byte 1 modulo 10: the step. Step 0 replaces the answer to the SASL lines (the bytes after them are the
  start of the message stream only when `zbus` 6.2.1 completes its handshake on them, `fuzz/src/sasl.rs`;
  otherwise the client reads no frame and none is paired with a call); step `k` replaces the reply to
  client message `k` of the connection (`Hello` is 1, the first Secret Service call 2, the calls pinned to
  its owner 3 and later). The longest honest sequence is 8 messages (a read that proves an absence over two
  collections), so step 9 reaches nothing.
- Byte 2: knobs of the honest script: bits 0-1 the marks `prepare` finds (0 to 3), bit 2 the mark of the
  name is absent, bit 3 two collections, bit 4 the name search finds nothing, bit 5 the locator of another
  boot (the first boot digit of the start-up locator rewritten, the one rewrite the harness makes).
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
| O2 | Every client frame is a call of the closed list of its operation, in its order: the sent sequence is a prefix of one of the sequences of the operation, with the argument rules (the one unlocked match, the `ReadAlias` collection, the `OpenSession` path, `replace = false`, the listed collections and marks). `Hello` first, `Prompt` never, nothing after a `CreateItem` or a `Delete`. After the search of every mark, `prepare` follows the counts of the product (`check_mark_counts`): only an empty listing allows `OpenSession`, `ReadAlias` and the `CreateItem` of a mark with a canonical store tag; 1 to 3 listed marks with at least one unlocked allow the `Get` of each unlocked mark in order, each after the previous one decoded with a canonical tag; an undecodable listing, more than 3 marks or locked marks only allow nothing. |
| O3 | The first Secret Service call goes to `org.freedesktop.secrets`; only its reply, when it is a method return, pins the owner, and every later call goes byte for byte to that sender, never to `org.freedesktop.secrets` again. A pinnable sender is a unique name, or the bus daemon name `org.freedesktop.DBus` that `zbus` 6.2.1 parses as unique (no connection can own it; holder SL-HOLD-PS958-r3). After a first reply without a sender, or an error, no call follows, and a reply without a sender ends the operation as `Temporary(Unclassified)`. |
| O4 | `Absent` only from `ServiceUnknown` or `NameHasNoOwner` at step 1 or 2; the same names at step 3 or later are `Temporary(ServiceUnavailable)` in every operation. |
| O5 | Key loss only on a read, only as `KeyMissing`, only with a name search that found nothing, a default collection, at least one collection, every collection unlocked, the unlocked mark of the name here and no error reply. |
| O6 | A removal retires the record only on `Deleted` (one unlocked match, `Delete` answered `/` or `UnknownMethod`) or `AbsentFinal` (a name of another boot, the facts of O5); a name of this boot never gets `AbsentFinal`, and any other result that `retires_the_record` lets retire is itself a breach (an exhaustive match). |
| O7 | A prepared locator is the canonical one (prefix and 144 lowercase hex digits), of this boot, with the store tag the replies prove: the smallest of 1 to 3 listed marks, or the tag of the mark created in this exec after an empty listing (empty secret, no replace, an item, no prompt). No mark is read after a listing the cap or the locks refuse. |
| O8 | `CreateItem` only after an empty name search and the unlocked mark of the name; `Ok` only as the recorded name, with a created item and no prompt. |
| O9 | The value goes out only in the `CreateItem` of the item; a mark carries an empty secret. A read returns `Ok(32)` only with the 32 bytes the store answered, and leaves the buffer zero on an error. |
| O10 | No owner pin outlives its operation: every operation opens a fresh connection, and O3 holds on each. No connection besides the planned ones comes during an exec (a reconnect inside one operation could send its first call to `org.freedesktop.secrets` again). |

## Crash rule

| Class | What | Effect |
| --- | --- | --- |
| HIGH | an abort by an unsafe precondition, a signal or a stack overflow; O1; O5; O6; `Absent` outside O4; a prepare or create `Ok` outside O7 or O8; a wrong length or value outside O9; a call outside the closed list or to a wrong destination (O2, O3), a second connection inside one operation included (O10) | stops the work until fixed, no merge; the artifact and its stack go on the finding |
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
- The three targets fuzz the D-Bus and Secret Service reply parser of the T1 adapter, which is local hostile IPC input and not network input, so all of `fuzz/**` is kept (R1 h of the line-count audit). The group run runs `just fuzz-check` for a change of `fuzz/`, of any file of `crates/platform/`, of a manifest or another build shape, or of a path that selects everything (`docs/dev.md`, "What the diff selects"): one trigger for the three targets, since `fuzz/` is one crate.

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
