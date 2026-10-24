<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# The command line client

`pigeon-cli` is the headless client of Pigeon Swarm. Today it has three
commands. `create-identity` makes a new account and publishes it on a node.
`send` and `receive` prove one thing end to end: a message encrypted on one
machine reaches another machine through a node's mailbox and is decrypted
there. They keep a profile on disk, protected by a password (see
[The profile](#the-profile)). It is not a chat client yet.

This page lists every command and flag that exists. A test in `crates/cli`
compares it with the real command line and fails when a command or a flag is
missing here or documented here without existing.

## How it works

- The seed and the message live in memory for one run. The seed is never
  written to disk, to the arguments or to the environment. What `send` and
  `receive` keep on disk is the profile, and the password never reaches it.
- For `send` and `receive`, standard input is, in this order: the password line
  (unless `--password-file` supplies the password), the 64-character recovery
  seed line, and the rest, which is the message (`send`) or the message that
  `receive` expects (`--expect-stdin`). `create-identity` makes its own seed and
  reads no seed line: its standard input is the password line (unless
  `--password-file` supplies the password), then the one group you retype (see
  below).
- Standard input is limited to 300 KiB. Longer input is refused.
- For `send` and `receive` the password and the seed are read before the
  command runs, so they always need a seed line, even when they only check
  something.
- Logs go to standard error. Set `RUST_LOG` to change the levels (the default is
  `info`). The libsignal crates stay capped at `warn` whatever `RUST_LOG` says,
  because they log identifiers at `info`. Neither the password, the seed nor the
  message is ever logged.
- Before it does anything else the process disables core dumps and refuses to
  start when the environment variable `SSLKEYLOGFILE` is set (even for
  `--help`), so TLS session secrets cannot reach a file.

## Global options

| Flag | What it does |
| --- | --- |
| `--help` | Prints the usage of the program, or of a command (`send --help`), and exits 0. |
| `--version` | Prints the program version and exits 0. |

## The profile

`create-identity`, `send` and `receive` keep the state of this device in a
profile, so that it is the same device on every run (spec section 3.2).
`create-identity` creates it. A profile is two files:

- the database, at the path you give to `--profile`: an encrypted `SQLCipher`
  file that holds the device's registration id and device authentication key,
  the id of the account it belongs to, and the ids of the one-time prekeys the
  device has published (it never draws one of them again);
- the key file, next to it, named `<profile>.rootkey` (for `--profile
  alice.db` that is `alice.db.rootkey`): the database key, locked by the
  password. It holds no secret in the clear.

`--profile` is required: the CLI has no default location. The first run with a
path that has no key file creates the profile and sets its password to the one
you supply. Later runs open it and need the same password; a wrong password
stops the command before it touches the network, with the error `the password
or the device key is wrong`. The same error appears if the key file was edited.
The password is stretched with Argon2id (256 MiB of memory at least, about one
second) and the parameters are raised on open when the machine allows it
(ADR 0002). There is no password recovery: a lost password loses the profile.
If the database file is deleted but its key file is not, the command stops with
an error; delete the key file too to start a new profile.

Where the password comes from:

- By default, the first line of standard input. The line end is not part of the
  password. This is an interim: the terminal shows what you type, so use it only
  from a script until the no-echo prompt exists.
- With `--password-file <path>`, the first line of that file; standard input then
  starts with the seed line. Use a file with owner-only access, or a descriptor
  the caller opens, for example `--password-file /dev/fd/3` with `3<<<"$PASSWORD"`
  in the shell. The password is never taken from an argument or from the
  environment, because both are visible to other programs.

A password is 1 to 1024 bytes of UTF-8 text. A new profile also refuses a
password with a character that Unicode 17 does not assign. The password is
normalized (NFKC) before use, so the same text typed in another form still
opens the profile.

The recovery seed on standard input is still required on every `send` and
`receive` run: the profile does not keep it. A new profile mixes the seed into
its root key, and every run checks that the seed is the one of the account the
profile belongs to. A seed of another account stops the command before it
touches the network, with the error `the profile belongs to another account than
this seed`; the error does not repeat the seed. A profile made before this check
existed is bound to the account of the first seed it is opened with.

## Running it through `./dev`

There is no Rust on the host, so build and run through `./dev` (see
[the developer guide](../dev.md)). Arguments for the program go after `--`:

```sh
./dev cargo run -q -p pigeon-cli -- --help
./dev cargo run -q -p pigeon-cli -- send --help
```

The seed and the message reach the program on standard input, for example:

```sh
printf '%s\n%s\n%s' "$PASSWORD" "$SEED" 'hello' | ./dev cargo run -q -p pigeon-cli -- send --profile alice.db --node "$NODE" --to bob.card
```

`./dev` runs each command in its own container, so a client started that way
only reaches a node it can dial from inside that container (see
[running a node](node.md)). The two-client run that the project tests lives in
`e2e/` and starts the nodes and the clients on one Docker network.

## `create-identity`

Makes a new account, shows its recovery seed once, asks you to type one group of
it back, creates the profile of this device, and publishes the account on a
node.

| Flag | Required | Default | What it does |
| --- | --- | --- | --- |
| `--profile <path>` | yes | none | The profile that keeps this device (see [The profile](#the-profile)). It must not exist yet: the command stops before it shows a seed if the key file or the database file is there. |
| `--password-file <path>` | no | the first line of standard input | Read the profile password from the first line of this file instead of from standard input. |
| `--node <multiaddr>` | yes | none | The node that takes the identity: an address ending in `/p2p/<peer-id>`, as the node prints it on its `LISTEN` lines. |
| `--network <hex>` | yes | none | A network the account enters, written as the hexadecimal of its id (1 to 255 bytes). Repeat the flag to list several. The node takes a new account only if it lists a network that the node serves. |
| `--one-time-prekeys <n>` | no | `100` | How many one-time prekeys to publish. One batch holds at most 100. |

What happens, in this order:

1. The command reads the password (the first line of standard input, or of
   `--password-file`) and checks that the profile can be created: no profile at
   that path, and a password that can be set. Otherwise it stops here, before any
   seed exists.
2. The command makes a seed and writes it to standard output as 16 numbered
   groups of four characters, four groups a line. This is the only time the
   seed is shown. Nothing keeps it: write it on paper at once. Anyone who has the
   seed controls the account, and nobody can recover it for you.
3. It asks for one group, by its number, on standard error, and reads your
   answer from one line of standard input. Case, spaces and dashes do not matter.
   A wrong answer discards that seed and the command starts again with a new one.
4. It creates the profile, which takes about a second (Argon2id), and binds it to
   the new account. The device key and the registration id in the published
   records are the ones the profile keeps.
5. It signs the account's records and publishes them on the node, in the order
   the node accepts them: the identity record (public key and networks), the
   device list (this device), the device bundle (signed prekey, post-quantum
   prekey) and the batch of one-time prekeys. It then reads the identity record
   and the device list back and checks that the node serves exactly what it was
   given. The ids of the one-time prekeys are written to the profile before they
   are sent.
6. It prints one line on standard output, `account-id <64 hexadecimal digits>`,
   and exits 0.

```sh
./dev cargo run -q -p pigeon-cli -- create-identity --profile alice.db --node "$NODE" --network 7075626c6963
```

Standard input is the terminal (or whatever supplies the answer): the password
line comes first unless `--password-file` supplies it, then the question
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
| `--profile <path>` | yes | none | The profile database of this device; created with its key file when none exists (see [The profile](#the-profile)). |
| `--password-file <path>` | no | standard input | Read the profile password from the first line of this file instead of from standard input. |
| `--node <multiaddr>` | yes | none | The node that keeps your mailbox: an address ending in `/p2p/<peer-id>`, as the node prints it on its `LISTEN` lines. |
| `--card-out <path>` | yes | none | Where to write your contact card once the inbox is ready. The card is public data: give it to the sender. |
| `--timeout-secs <n>` | no | `60` | Seconds to wait for a message before failing. |
| `--expect-stdin` | no | off | Treat the rest of standard input as the expected message. Prints `payload matches` and exits 0 when the received message is equal; fails otherwise. The message itself is never printed. |

Without `--expect-stdin` the decrypted message is written to standard output
exactly as received, with no added newline. Standard input still has to carry
the password line (unless `--password-file` is given) and the seed line.

The inbox registers with the device authentication key of the profile, the one
the device's `DeviceList` entry carries, so every run of this profile presents
the same key to the node.

```sh
printf '%s\n%s\n' "$PASSWORD" "$SEED" | ./dev cargo run -q -p pigeon-cli -- receive --profile bob.db --node "$NODE" --card-out bob.card --timeout-secs 90
```

The line `contact card written` appears on standard error once the card exists;
send only after that.

## `send`

Encrypts the message from standard input for the owner of a contact card and
stores it in that contact's mailbox.

| Flag | Required | Default | What it does |
| --- | --- | --- | --- |
| `--profile <path>` | yes | none | The profile database of this device; created with its key file when none exists (see [The profile](#the-profile)). |
| `--password-file <path>` | no | standard input | Read the profile password from the first line of this file instead of from standard input. |
| `--node <multiaddr>` | yes | none | The node that keeps this device's own mailbox: an address ending in `/p2p/<peer-id>`. `send` registers an inbox there so the contact can answer. |
| `--to <path>` | yes | none | The contact card of the recipient, written by the recipient's `--card-out`. The message is written to the node that the card names. |
| `--card-out <path>` | no | none | Where to write this device's own contact card, so the recipient can write back. |

```sh
printf '%s\n%s\n%s' "$PASSWORD" "$SEED" 'hello' | ./dev cargo run -q -p pigeon-cli -- send --profile alice.db --node "$NODE" --to bob.card --card-out alice.card
```

## Exit codes

| Code | When |
| --- | --- |
| `0` | The command succeeded; `--help` and `--version` also exit 0. |
| `1` | The command failed: a core-dump guard or `SSLKEYLOGFILE` refusal at start, unreadable standard input (too large, or no newline after the password or the seed), an unreadable password file, a wrong or unusable password, a damaged profile, a profile that belongs to another account than the seed, a profile that already exists (`create-identity`), a bad seed, an unreadable or invalid card, a node that cannot be reached or refuses (for example one that does not accept new mailboxes or new identities), a node that does not serve back what `create-identity` published, standard input that ends before the seed group is typed, a timeout, a payload that differs under `--expect-stdin`, or a failure to write standard output. The reason is one line on standard error, starting with `pigeon-cli:`; it never contains the password, the seed or the message. |
| `2` | The arguments are wrong (a missing required flag, an unknown flag or command). The usage is printed on standard error. |

## What is not implemented yet

- `create-identity` does not keep the private halves of the prekeys it
  publishes: they are gone when the command exits, so nobody can open a session
  with the published one-time prekeys yet. The profile keeps the device key
  (the one in the published `DeviceList`), the registration id, the account it
  belongs to and the ids of the published prekeys, but not those private keys
  yet.
- If the node refuses the records after the profile was created, the profile
  stays and belongs to the new account. Run `create-identity` again with a new
  profile path; there is no command yet to publish an existing profile.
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
- `send` and `receive` keep a profile, but it holds only the registration id and
  the device authentication key. The seed is the only identity, and it has to be
  supplied on every run.
- The password is read from standard input or a file, never from a prompt
  without echo.
- The node must accept new mailboxes (`--allow-new-mailboxes` with
  `--max-mailboxes`), because `send` and `receive` register an inbox.
- There is no configuration file and no bot runner yet.
