<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# The command line client

`pigeon-cli` is the headless client of Pigeon Swarm. Today it has three
commands. `create-identity` makes a new account and publishes it on a node.
`send` and `receive` prove one thing end to end: a message encrypted on one
machine reaches another machine through a node's mailbox and is decrypted
there. It is not a chat client yet.

This page lists every command and flag that exists. A test in `crates/cli`
compares it with the real command line and fails when a command or a flag is
missing here or documented here without existing.

## How it works

- Keys live in memory for one run. Nothing secret is written to disk, to the
  arguments or to the environment.
- For `send` and `receive`, the first line of standard input is the 64-character
  recovery seed. The rest of standard input is the message (`send`) or the
  message that `receive` expects (`--expect-stdin`). `create-identity` makes its
  own seed and reads no seed line (see below).
- Standard input is limited to 300 KiB. Longer input is refused.
- For `send` and `receive` the seed is read before the command runs, so they
  always need a seed line, even when they only check something.
- Logs go to standard error. Set `RUST_LOG` to change the levels (the default is
  `info`). The libsignal crates stay capped at `warn` whatever `RUST_LOG` says,
  because they log identifiers at `info`. Neither the seed nor the message is
  ever logged.
- Before it does anything else the process disables core dumps and refuses to
  start when the environment variable `SSLKEYLOGFILE` is set (even for
  `--help`), so TLS session secrets cannot reach a file.

## Global options

| Flag | What it does |
| --- | --- |
| `--help` | Prints the usage of the program, or of a command (`send --help`), and exits 0. |
| `--version` | Prints the program version and exits 0. |

## Running it through `./dev`

There is no Rust on the host, so build and run through `./dev` (see
[the developer guide](../dev.md)). Arguments for the program go after `--`:

```sh
./dev cargo run -q -p pigeon-cli -- --help
./dev cargo run -q -p pigeon-cli -- send --help
```

The seed and the message reach the program on standard input, for example:

```sh
printf '%s\n%s' "$SEED" 'hello' | ./dev cargo run -q -p pigeon-cli -- send --node "$NODE" --to bob.card
```

`./dev` runs each command in its own container, so a client started that way
only reaches a node it can dial from inside that container (see
[running a node](node.md)). The two-client run that the project tests lives in
`e2e/` and starts the nodes and the clients on one Docker network.

## `create-identity`

Makes a new account, shows its recovery seed once, asks you to type one group of
it back, and publishes the account on a node.

| Flag | Required | Default | What it does |
| --- | --- | --- | --- |
| `--node <multiaddr>` | yes | none | The node that takes the identity: an address ending in `/p2p/<peer-id>`, as the node prints it on its `LISTEN` lines. |
| `--network <hex>` | yes | none | A network the account enters, written as the hexadecimal of its id (1 to 255 bytes). Repeat the flag to list several. The node takes a new account only if it lists a network that the node serves. |
| `--one-time-prekeys <n>` | no | `100` | How many one-time prekeys to publish. One batch holds at most 100. |

What happens, in this order:

1. The command makes a seed and writes it to standard output as 16 numbered
   groups of four characters, four groups a line. This is the only time the
   seed is shown. Nothing keeps it: write it on paper at once. Anyone who has the
   seed controls the account, and nobody can recover it for you.
2. It asks for one group, by its number, on standard error, and reads your
   answer from one line of standard input. Case, spaces and dashes do not matter.
   A wrong answer discards that seed and the command starts again with a new one.
3. It signs the account's records and publishes them on the node, in the order
   the node accepts them: the identity record (public key and networks), the
   device list (this device), the device bundle (signed prekey, post-quantum
   prekey) and the batch of one-time prekeys. It then reads the identity record
   and the device list back and checks that the node serves exactly what it was
   given.
4. It prints one line on standard output, `account-id <64 hexadecimal digits>`,
   and exits 0.

```sh
./dev cargo run -q -p pigeon-cli -- create-identity --node "$NODE" --network 7075626c6963
```

Standard input is the terminal (or whatever supplies the answer): the question
is on standard error and the seed is the only thing on standard output until
the last line, so a script reads the groups from standard output and the number
asked from standard error. Standard output holds the seed: do not send it to a
file, a log or a shared terminal.

The node must be set to accept new identities and to serve the network you name
(see [running a node](node.md)). Otherwise the node refuses with
`RegistrationClosed` or `NetworkNotListed` and the command exits 1.

## `receive`

Registers an inbox on a node, writes your contact card, waits for one message,
and prints it.

| Flag | Required | Default | What it does |
| --- | --- | --- | --- |
| `--node <multiaddr>` | yes | none | The node that keeps your mailbox: an address ending in `/p2p/<peer-id>`, as the node prints it on its `LISTEN` lines. |
| `--card-out <path>` | yes | none | Where to write your contact card once the inbox is ready. The card is public data: give it to the sender. |
| `--timeout-secs <n>` | no | `60` | Seconds to wait for a message before failing. |
| `--expect-stdin` | no | off | Treat the rest of standard input as the expected message. Prints `payload matches` and exits 0 when the received message is equal; fails otherwise. The message itself is never printed. |

Without `--expect-stdin` the decrypted message is written to standard output
exactly as received, with no added newline. Standard input still has to carry
the seed line.

```sh
printf '%s\n' "$SEED" | ./dev cargo run -q -p pigeon-cli -- receive --node "$NODE" --card-out bob.card --timeout-secs 90
```

The line `contact card written` appears on standard error once the card exists;
send only after that.

## `send`

Encrypts the message from standard input for the owner of a contact card and
stores it in that contact's mailbox.

| Flag | Required | Default | What it does |
| --- | --- | --- | --- |
| `--node <multiaddr>` | yes | none | The node that keeps this device's own mailbox: an address ending in `/p2p/<peer-id>`. `send` registers an inbox there so the contact can answer. |
| `--to <path>` | yes | none | The contact card of the recipient, written by the recipient's `--card-out`. The message is written to the node that the card names. |
| `--card-out <path>` | no | none | Where to write this device's own contact card, so the recipient can write back. |

```sh
printf '%s\n%s' "$SEED" 'hello' | ./dev cargo run -q -p pigeon-cli -- send --node "$NODE" --to bob.card --card-out alice.card
```

## Exit codes

| Code | When |
| --- | --- |
| `0` | The command succeeded; `--help` and `--version` also exit 0. |
| `1` | The command failed: a core-dump guard or `SSLKEYLOGFILE` refusal at start, unreadable standard input (too large, or no newline after the seed), a bad seed, an unreadable or invalid card, a node that cannot be reached or refuses (for example one that does not accept new mailboxes or new identities), a node that does not serve back what `create-identity` published, standard input that ends before the seed group is typed, a timeout, a payload that differs under `--expect-stdin`, or a failure to write standard output. The reason is one line on standard error, starting with `pigeon-cli:`; it never contains the seed or the message. |
| `2` | The arguments are wrong (a missing required flag, an unknown flag or command). The usage is printed on standard error. |

## What is not implemented yet

- `create-identity` keeps nothing: the seed, the device key and the private
  halves of the prekeys are gone when the command exits. The published records
  are real and the node serves them, but nobody can open a session with the
  published one-time prekeys, because their private halves were not kept. A
  profile on disk, protected by a password, comes later. To use the account
  again, you need the seed.
- The question is read from the terminal with the answer visible; the answer is
  four characters of a seed you just wrote down.
- Only the first device of an account is published. Linking more devices and
  publishing a profile (display name and pictures) are not in the CLI yet.
- There is no directory lookup: the contact card is the only way to find
  someone, and you pass it by hand (a file you copy yourself).
- `send` writes to the node named in the card, and the client has no way to ask
  a node to copy the message elsewhere. `pigeon-node` can forward accepted
  writes to its peers (`--replicate`), but the client does not use that: it does
  not look for the message on any node other than the one in the card.
- One message per run: `receive` waits for a single message and exits. There is
  no history, no conversation, no group and no delivery receipt.
- No state is kept between runs. The seed is the only identity, and it has to be
  supplied on every run.
- The node must accept new mailboxes (`--allow-new-mailboxes` with
  `--max-mailboxes`), because `send` and `receive` register an inbox.
- There is no configuration file and no bot runner yet.
