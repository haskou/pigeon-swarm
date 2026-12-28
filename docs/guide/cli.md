<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# The command line client

`pigeon-cli` is the headless client of Pigeon Swarm. Today it has twenty-seven
commands. `create-identity` makes a new account and publishes it on a node.
`recover` brings an existing account to a new device from its recovery seed, and
with `--finish`, `--give-up` or `--resume` settles a recovery that stopped half way.
`answer-change` answers a change of your devices that the client reported (see
[Own-device notices](#own-device-notices)).
`unlock` opens a profile with its password (and the factor of the system key
store) and says how its key is protected; `change-password` changes the local
password of a profile (see [`unlock`](#unlock) and
[`change-password`](#change-password)).
`add-contact` adds the contact that a contact card or a full username names and
prints the safety number to compare with it (see [`add-contact`](#add-contact)); `verify` records
that you compared it, and `reconfirm` accepts a contact whose identity changed
(see [`verify`](#verify) and [`reconfirm`](#reconfirm)).
`accept-invitation` keeps the admission token of a public invitation, so the first
registration of your mailbox at a node that asks for one can carry it (see
[`accept-invitation`](#accept-invitation)).
`end-network` ends the use of one network on this device and `use-network` uses it
again (see [`end-network`](#end-network) and [`use-network`](#use-network)).
`list-networks` says which networks of your account a node serves and `join-network`
adds a private one (see [`list-networks`](#list-networks) and
[`join-network`](#join-network)).
`delete-history` deletes the local chat history with a contact and
`history-retention` keeps only its newest rows (see
[The local history](#the-local-history), [`delete-history`](#delete-history) and
[`history-retention`](#history-retention)).
`devices` lists the devices of your account and `revoke-device` revokes one of them
(see [`devices`](#devices) and [`revoke-device`](#revoke-device)).
`contact-devices` shows how many devices a contact removed or added since you last
marked that as seen (see
[`contact-devices`](#contact-devices)).
`link-device` links a new device to your account and `approve-link` sends the
account to it from a device you already have (see [`link-device`](#link-device)
and [`approve-link`](#approve-link)).
`forget-key-store-attempts` forgets the key store set-ups of a profile path that
its key store can no longer answer for, after a typed `yes` (see
[`forget-key-store-attempts`](#forget-key-store-attempts)).
`node-id` connects to a node by name and port and prints its node ID, to compare and
to paste into `--peer` of `pigeon-node` (see [`node-id`](#node-id)).
`resend` sends again the copies that no node took (see [`resend`](#resend)).
`resend-first-publication` sends again the first records of an identity that no node confirmed (see [`resend-first-publication`](#resend-first-publication)).
`send` and `receive` prove one thing end to end: a message encrypted on one
machine reaches another machine through a node's mailbox and is decrypted
there. They keep a profile on disk, protected by a password (see
[The profile](#the-profile)). It is not a chat client yet.

This page lists every command and flag that exists. A test in `crates/cli`
compares it with the real command line and fails when a command or a flag is
missing here or documented here without existing.

**Platforms.** The command line client runs on Linux. The target gate also admits
macOS, and the owner-only checks of the files it reads (the macOS text below) have
been proven on a real Mac, but the client itself has not been proven from a Mac and
no macOS build is supported or released. The platform release closes that.

To do a task from start to end, with the screens you get, read the
[walk-throughs](#walk-throughs): create an account, unlock, change the password,
link a device, revoke a device, recover an account and verify a contact.

## How it works

- The seed and the message live in memory for one run. The seed never reaches
  the arguments or the environment, and the only place it is written is the
  profile, sealed under the profile's root key (see [The profile](#the-profile)).
  The password never reaches the disk.
- For `send` and `receive`, standard input is, in this order: the password line
  (unless `--password-file` supplies the password), and the rest, which is the
  message (`send`) or the message that `receive` expects (`--expect-stdin`).
  They read no seed: a second line that looks like a seed is part of the
  message. `create-identity` makes its own seed and reads no seed line: its
  standard input is the password line (unless `--password-file` supplies the
  password), then the one group you retype (see below). `recover` is the only
  command that reads a seed: the password line (unless `--password-file`
  supplies the password), then the seed line. `verify` and `reconfirm` read the
  password line (unless `--password-file` supplies the password), then one line
  with the safety number; the number is never an argument or an environment
  variable.
- Standard input is limited to 300 KiB. Longer input is refused. The text of one message is at most
  60 000 bytes; `send` refuses a longer one before it asks a node.
- Standard input is read straight from the descriptor, one byte at a time, not
  through the buffer of the Rust standard library, so no copy of the password
  or of the answer is left in a buffer that nothing wipes. The program wipes its
  own buffers, and the password line as soon as the profile is open. What it
  cannot reach: the pipe or terminal buffers of the operating system, and the
  scrollback or recording of your terminal program.
- `send` and `receive` read standard input to the end, so they are for scripts
  and pipes. If standard input is a terminal, a password on it is refused
  (`standard input is a terminal, so the password would be shown as it is
  typed`): use `--password-file`, or pipe the lines in.
- For `send` and `receive` the password is read before the command runs, so
  they always need it, even when they only check something.
- Logs go to standard error. Set `RUST_LOG` to change the levels (the default is
  `info`). The libsignal crates stay capped at `warn` whatever `RUST_LOG` says,
  because they log identifiers at `info`. Neither the password, the seed nor the
  message is ever logged. At `debug` and `trace` the network libraries write the
  addresses they dial, also those that a node name resolved to: read such a log
  before you give it to anyone.
- Before it does anything else the process disables core dumps and refuses to
  start when the environment variable `SSLKEYLOGFILE` is set (even for
  `--help`), so TLS session secrets cannot reach a file. It also refuses to
  start when its cryptographic self-test gives a wrong answer.

## Global options

| Flag | What it does |
| --- | --- |
| `--help` | Prints the usage of the program, or of a command (`send --help`), and exits 0. |
| `--version` | Prints the program version and exits 0. |
| `--allow-internal-addresses` | Dials RFC 1918, unique local (ULA) and CGNAT addresses that a contact card, a linking code, an invitation or a device record names, for a network that is private by construction. Off unless set; the variable `PIGEON_ALLOW_INTERNAL_ADDRESSES=true` sets it too. Loopback, link-local, multicast, the unspecified address, port 0 and IPv4-mapped addresses stay refused, and a node you type on the command line is dialled as typed. |

## The profile

`create-identity`, `recover`, `send` and `receive` keep the state of this device
in a profile, so that it is the same device on every run (spec section 3.2).
`create-identity` and `recover` create it; `send` and `receive` only open it. A
profile is two files:

- the database, at the path you give to `--profile`: an encrypted `SQLCipher`
  file that holds the device's registration id and device authentication key,
  the mailbox key and write key of each mailbox it made (one per network),
  sealed under the root key, the id of the account it belongs to and, sealed
  under the root key, the account's recovery seed (that is why the password
  alone opens it), the ids of the one-time prekeys the device has published (it
  never draws one of them again), and the private halves of the prekeys it
  published, sealed under the root key;
- the key file, next to it, named `<profile>.rootkey` (for `--profile
  alice.db` that is `alice.db.rootkey`): the database key, locked by the
  password. It holds no secret in the clear.

The key file also says how the root key is protected (ADR 0008 section 2.3).
When the system key store answers (on Linux the Secret Service of the desktop
session, the login keyring), a new profile is made on tier T1: its key is locked
by the password and by a random value kept in that store, under the name that
`<profile>.locator-10` holds, and `create-identity` prints `This device has no
hardware key store. Your key is protected by your system login only.` Without a
key store (no session bus, as in a container) the profile is on tier T2, the
password alone, and `create-identity` and every command that opens it print `No
hardware or system key store protects this account. Your data depends on your
password alone. Use a long password.` on standard error. A key store that is
there but cannot answer (a locked keyring) stops `create-identity` before the
seed is shown, `recover` before the seed is read, and any command at an open,
with `The key store is not available right now; unlock it and try again`:
nothing is written and nothing is changed. With `--password-only`,
`create-identity` and `recover` print `If the key store still does not answer,
your password alone will protect this account. Use a long password.` before they
read the password and, only when the key store is there but cannot answer, make
the profile on tier T2 instead of stopping; a key store that answers is still
used, so the flag never lowers a profile on a machine whose store works. On macOS a key store that refuses this build says so: open the
profile with the build that made it. The line is `The key store refused this build;
a profile opens with the build that made it, so keep its files as they are`. A missing
item or locator is key loss, with `The device key is unavailable; restore from
your seed`. No failure deletes or rewrites a file or an item of the store.

`--profile` is required: the CLI has no default location. `create-identity` and
`recover` make the profile at a path that has none and set its password to the
one you supply. `send` and `receive` open a profile that exists and need the
same password; a path without a profile is refused (`no profile was found`) and
nothing is created. A wrong password stops the command before it touches the
network, with the error `the password or the device key is wrong`. The same
error appears if the key file was edited.
The password is stretched with Argon2id (256 MiB of memory at least, about one
second) and the parameters are raised on open when the machine allows it
(spec §3.3.5). There is no password recovery: a lost password loses the profile.
A `create-identity` or `recover` that stopped half way (killed, a crash, a power
loss) leaves no profile, or the key file beside the unfinished database
`<profile>.creating`. The next `create-identity` or `recover` with the same
`--profile` removes those files under the profile lock and makes a new profile;
nothing has to be deleted by hand. `send` and `receive` never remove them.

If the database file was moved away or deleted but its key file is still there
(and no `<profile>.creating` beside it), every command stops with an error and
removes nothing: that key file is the only one that opens the moved database. To
move a profile, move every file whose name starts with the profile file name
(`alice.db`, `alice.db.rootkey`, `alice.db.locator-10`, `alice.db.t1-attempts`
and any other `alice.db.*`) together. To start a new profile at that path
instead, delete those files by hand first.

Where the password comes from:

- By default, the first line of standard input. The line end is not part of the
  password. For `send` and `receive` this is for pipes and scripts: on a
  terminal it is refused (see above). `create-identity` and `recover` are the
  commands with a prompt: on a terminal they ask for the password twice, without
  echo, and stop with `the two passwords are not the same` if they differ; from
  a pipe or a file they read one line, as a script would send it.
- With `--password-file <path>`, the first line of that file; standard input then
  starts with the message (`send`, `receive`), the seed line (`recover`) or the
  answer to the seed question (`create-identity`). The file must be readable and writable only by its
  owner (mode `600` on Unix): a file that the group or others can read
  is refused with `the password file <path> can be read by other users` before
  it is read. The check is on the open file, so on Linux a descriptor the caller
  opens works too, for example `--password-file /dev/fd/3` with `3<<<"$PASSWORD"`
  in the shell. On macOS a pipe reports group bits and is refused, so use a file
  of mode `600`, or standard input. Windows builds refuse to start for now; on macOS a
  file whose access list (extended ACL) may give access to others, or cannot be
  read, is refused, and the message names the file and which of the two it is:
  use a file in a private folder of your own, or ask the administrator of the
  computer. Do not remove the access list of a folder or file that others
  share: it can hold rules that protect them. The password is never taken from an argument or from the
  environment, because both are visible to other programs.

A password is 1 to 1024 bytes of UTF-8 text. A new profile also refuses a
password with a character that Unicode 17 does not assign. The password is
normalized (NFKC) before use, so the same text typed in another form still
opens the profile.

The profile keeps the recovery seed of its account, sealed under its root key,
so `send` and `receive` need the password and nothing else, and a run cannot be
pointed at another account: the account is the one the profile is bound to. A
new profile also mixes the seed into its root key. A profile without a record
that every profile holds (its sealed seed, its account binding or its device id)
is damaged; the command stops with `cannot open the profile: the profile is
damaged: a record every profile holds is missing` and nothing is written. Make a
new profile with `recover` from the seed.

### Key store set-ups that never finished

A new profile on tier T1 is made in steps. Before the key store is asked to store
the key, the name of its item is written to the file `<profile>.t1-attempts`, so
that an item whose answer came too late is still named by a record. A step that
did not finish leaves its name there, and the next open, creation or removal at
that path asks the key store to remove the item and drops the name only when the
key store proves it gone. At most 8 names are kept. A key store that is gone for
good (another session, another machine, a keyring that was deleted) never proves
anything, so its names stay: a full list makes a new T1 set-up fail with the
retry line, and a profile with a listed name cannot be removed from the program.

`forget-key-store-attempts` (see [below](#forget-key-store-attempts)) forgets the
names that were made in an earlier start of the computer and whose key store is not
there (no session bus, or no Secret Service) or answers that it lacks the item; a
key store that is there but too slow to answer, locked or refusing keeps them. It
first asks the key store to remove each item, so a key store that still answers
removes its own and the report counts that entry as gone from the key store. An item
that a forgotten set-up stored in a key store this device cannot reach stays where
it is, and so does the item of a name that the command keeps, which
stays listed. Those items are deleted by hand:

To delete a leftover item by hand, open the key store that holds it with that
store's own tool (for the GNOME login keyring, Seahorse). Each Pigeon Swarm item
has an `account` attribute, its name: 144 lowercase hex digits. The name of a
profile's own key is in its file `<profile>.locator-10`, after `pigeon-swarm-t1:`
(`grep -aoE 'pigeon-swarm-t1:[0-9a-f]{144}' <profile>.locator-10`); the names
still listed are in `<profile>.t1-attempts` the same way. Note them before you
run `forget-key-store-attempts`: the names it forgets leave that file. Delete the
item labelled `Pigeon Swarm device key` with `service=pigeon-swarm` and that
`account` value, then the item labelled `Pigeon Swarm key witness` with
`service=pigeon-swarm-witness` and the same `account` value. Never delete an item
whose name is in the `.locator-10` file of a profile you keep: that is the key of
that profile, and without it the profile opens only by a recovery from the seed.
Leave the item labelled `Pigeon Swarm store mark` (`service=pigeon-swarm-store`):
it holds no secret and Pigeon never deletes it. If you give up the profile path
for good, delete its items first and its files after.

### Swap and hibernation

While a command has the profile unlocked, its keys (the seed, the root key and
others) sit in locked memory pages, which the operating system does not write to
swap or, on Linux, into a core dump. Two things can still reach the disk: message
text, session state, the password and seed lines as typed and a pasted linking code
are in ordinary pages, which may go to swap, and a
hibernation image holds every page, locked ones included. Someone who steals the
disk can then read them from the written pages without the password, unless swap
and the image are encrypted.

If the system refuses to lock the pages (a low `ulimit -l`), the command still
works and prints this line once:

    pigeon: secret memory could not be locked on this host; secrets may reach swap

Raise the locked-memory limit (`ulimit -l`, or `LimitMEMLOCK=` for a systemd
service). 8 MiB, the Linux default, covers ordinary use; the peak, with every
limit of the client reached at once, is 10 676 KiB.

To keep that out of reach:

- turn on full-disk encryption, with encrypted swap, or
- use zram, or no disk swap at all, and
- do not hibernate to an unencrypted disk.

## Running it through `./dev`

There is no Rust on the host, so build and run through `./dev` (see
[the developer guide](../dev.md)). Arguments for the program go after `--`:

```sh
./dev cargo run -q -p pigeon-cli -- --help
./dev cargo run -q -p pigeon-cli -- send --help
```

The password and the message reach the program on standard input, for example:

```sh
printf '%s\n%s' "$PASSWORD" 'hello' | ./dev cargo run -q -p pigeon-cli -- send --profile alice.db --node "$NODE" --network 7075626c6963 --to bob.card
```

`./dev` runs each command in its own container, so a client started that way
only reaches a node it can dial from inside that container (see
[running a node](node.md)). The two-client run that the project tests lives in
`e2e/` and starts the nodes and the clients on one Docker network.

## Walk-throughs

Seven tasks, each with the commands to run and the screens you get. The flag
tables further down are the reference; this part is the order to do things in.

### Before you start

- The commands are written as `pigeon-cli ...`. From a checkout, run them as
  `./dev cargo run -q -p pigeon-cli -- ...` (see [Running it through
  `./dev`](#running-it-through-dev)); read [Running `create-identity` in a
  container](#running-create-identity-in-a-container) before you create an
  account that way.
- You need a node that takes new accounts and mailboxes, and its address. Start
  one as [Running a node](node.md) says, for example:

  ```sh
  pigeon-node --operator-key-file /etc/pigeon/operator-key operator-key create
  pigeon-node --data-dir /srv/pigeon-node --listen /ip4/0.0.0.0/tcp/4001 \
    --operator-key-file /etc/pigeon/operator-key \
    --allow-new-identities --max-identities 4 \
    --mailbox-admission open --max-mailboxes 16
  ```

  The node prints `LISTEN <address>` lines. Copy one into `NODE`:
  `NODE=/ip4/127.0.0.1/tcp/4001/p2p/12D3KooW...`. The network `7075626c6963` is
  the text `public` in hexadecimal.
- Some commands never read the password from a terminal (see [Unlock a
  profile](#unlock-a-profile-flow-f04)). The walk-throughs use a password file
  for the commands that can take one. It is plain text on your disk: keep it
  private and delete it when you no longer need it.

  ```sh
  (umask 077; read -rs PASSWORD && printf '%s\n' "$PASSWORD" > alice-password.txt)
  ```
- Screens show what you would see on a terminal. A line in angle brackets, such
  as `<you type yes>`, is not output: it is what you do there. What you type
  without echo shows as nothing. The program also writes log lines (they start
  with a time and `INFO`) and, on a machine without a system key store, the line
  `No hardware or system key store protects this account. ...` (see
  [The profile](#the-profile)). Both go to standard error and are left out, except where a walk-through is about
  them.
- Account numbers, fingerprints and safety numbers are public values. A recovery
  seed is not: the screens show its groups as `xxxx-x`, and you never paste a
  real one into a chat, a ticket or a log.

### Create an account (flow F01)

On a terminal of your own machine, not in a container:

```text
$ pigeon-cli create-identity --profile alice.db --node "$NODE" --network 7075626c6963
Profile password:
Repeat the password:
Your recovery seed follows. This screen shows it once. The profile keeps a sealed copy that only the unlocked profile can read. The paper copy is the one that survives losing this device.
Write it on paper now, every group with the check letter after its dash. Anyone who has it controls the account, and nobody can recover it for you.
The check letters let `recover` name a group you copied wrong.
 1 xxxx-x   2 xxxx-x   3 xxxx-x   4 xxxx-x
 5 xxxx-x   6 xxxx-x   7 xxxx-x   8 xxxx-x
 9 xxxx-x  10 xxxx-x  11 xxxx-x  12 xxxx-x
13 xxxx-x  14 xxxx-x  15 xxxx-x  16 xxxx-x
Type group 12 of the seed (the block numbered 12 above, with or without its check letter) and press Enter:
<you type the groups of block 12, from your paper>
Confirmed.
This device has no hardware key store. Your key is protected by your system login only.
account-id d0f99b36009ab2df3171dbb9d36701006f25bd695d1189fc7dc4bb9f07ce5099
```

1. Type the password twice. It opens the profile of this device. There is no
   password recovery; the seed brings the account to a new profile.
2. Write the 16 groups on paper, each with its check letter. The screen shows
   the seed once and no command shows it again. The profile still keeps a sealed
   copy for its own use (see [The profile](#the-profile)), so whoever can open
   the profile holds the seed.
3. Type the group the program asks for, from the paper. A wrong answer discards
   that seed and shows a new one: write the new one down.
4. Keep the `account-id` line. The profile is the file `alice.db` and the key
   file `alice.db.rootkey` beside it.

The group the program asks for changes at every run.

Where it gets awkward:

- **The node must be set up first.** A node that does not take new accounts
  refuses with `RegistrationClosed`, and with `NetworkNotListed` when you named
  another network than `public` (`pigeon-cli: the node refused the directory
  request: NetworkNotListed`). What you do: restart the node with
  `--allow-new-identities` and `--max-identities`, or name the network
  `7075626c6963`. A node that already holds
  `--max-identities` accounts refuses with `AccountLimitReached`: its owner
  raises the number, or you make a new account at another node.
- **The profile is made before the node answers.** When the node refuses, the
  profile `alice.db` stays and belongs to the new account. What you do: when the
  node takes accounts again, send the same records with
  [`resend-first-publication`](#resend-first-publication); or run
  `create-identity` again with a new `--profile` path, which makes another account.
- **The seed goes to the terminal only.** Piped or redirected output is refused.
  A terminal inside a container is not refused, but Docker keeps what it shows
  as a log. What you do: run it on a terminal of your machine; a script passes
  `--allow-non-terminal-seed-output` and then keeps the seed safe itself.
- **Password and answer are typed without echo.** A password the profile cannot
  take is refused before a seed is shown (see [The profile](#the-profile)). What
  you do: choose another password.

### Unlock a profile (flow F04)

`unlock` opens a profile and says how its key is protected. It reads the
password from a pipe or a file, never from the terminal:

```text
$ pigeon-cli unlock --profile alice.db --password-file alice-password.txt
profile unlocked: key protection os-keychain
```

`os-keychain` means the key needs your password and the item that the system
key store (on Linux the Secret Service of your session) keeps for this profile.
A profile made without a key store says `password-only`, and then the line
`No hardware or system key store protects this account. Your data depends on your
password alone. Use a long password.` appears too.

What goes wrong, and what you do:

```text
pigeon-cli: cannot open the profile: the password or the device key is wrong
```

- **Wrong password, or the item in the key store was replaced.** The two look
  the same. What you do: try the password again. If it keeps failing with the
  right password, recover the account from your seed on a new `--profile` path
  (see [Recover an account on a new device](#recover-an-account-on-a-new-device-flow-f08a)).

```text
pigeon-cli: cannot open the profile: the key store is not available right now
pigeon-cli: The key store is not available right now; unlock it and try again
```

- **The key store cannot answer** (a locked keyring, no session bus). Nothing
  is changed and the profile does not fall back to the password alone. What you
  do: unlock the keyring, or log in to the desktop session, and run the command
  again.

```text
pigeon-cli: cannot open the profile: the key store is not available right now
pigeon-cli: The key store refused this build; a profile opens with the build that made it, so keep its files as they are
```

- **The key store refuses this build** (macOS). Another build stored the key, and
  the system gives it to that build only. Nothing is changed. What you do: open
  the profile with the build that made it, and keep its files together.
- **No terminal prompt.** `unlock`, `send`, `receive`, `add-contact`, `verify`,
  `reconfirm` and `answer-change` refuse a password on a terminal. What you do:
  use `--password-file`, or pipe the password:
  `printf '%s\n' "$PASSWORD" | pigeon-cli unlock --profile alice.db`.

### Change the password (flow F05)

`change-password` asks for the current password, then the new one twice:

```text
$ pigeon-cli change-password --profile alice.db
Profile password:
New password:
Repeat the new password:
password changed
```

It contacts no node. The profile is the same profile; the old password is
refused from now on:

```text
$ pigeon-cli unlock --profile alice.db --password-file old-password.txt
pigeon-cli: cannot open the profile: the password or the device key is wrong
```

To script it, `--password-file` holds the current password and
`--new-password-file` the new one.

Where it gets awkward:

- **An empty new password** is refused (`pigeon-cli: the password was not changed;
  the old password is still the one to use: the password is empty`). What you do:
  type a new one.
- **The change does not reach old copies of the key file.** What you do: if you
  keep backups of `alice.db.rootkey`, read [`change-password`](#change-password),
  which says what stays open and what this build cannot do.

### Link a second device (flow F06)

Two commands on two machines, at the same time. The new device runs
`link-device`, the device that already has the account runs `approve-link`. Both
use the same node.

On the new device:

```text
$ pigeon-cli link-device --profile phone.db --node "$NODE" --password-file phone-password.txt
Linking code (valid for 2 minutes, for one device):
PSW1<the rest of the code, one line>
Check code: 1V6P 7D9K HAAJ YXQA
On your existing device run pigeon-cli approve-link and paste this code. Send only if the check code it shows is the same in all four groups.
Linking sends this account's recovery seed to the new device. The seed is the whole account: never give it to anyone, and only a new account takes it back.
Waiting for the existing device. Press Ctrl-C to cancel and withdraw the code.
```

On the existing device, paste the code (it is on standard output of the new
device; copy it by a channel you control):

```text
$ pigeon-cli approve-link --profile alice.db --node "$NODE" --network 7075626c6963 --password-file alice-password.txt
Never paste a code someone sent you: paste only the code that your own new device shows now.
Paste the linking code from the new device and press Enter:
<you paste the code>
Send your account to this device?
Check code: 1V6P 7D9K HAAJ YXQA
Compare all four groups with the check code on the new device.
Linking sends this account's recovery seed to the new device. The seed is the whole account: never give it to anyone, and only a new account takes it back.
Type yes if the new device shows the same check code:
<you type yes, only if the four groups match>
Password to send your account:
<you type the password, without echo>
Account sent to the new device.
The new device shows the account number once it has received the account.
Account number: HN2H KJSH R9G9 7YYV
Compare all four groups with the account number on the new device.
Type yes if they are the same:
```

The new device now shows the account number:

```text
An existing device sent its account to this device.
Account number: HN2H KJSH R9G9 7YYV
Compare all four groups with the account number on the existing device.
Type yes if they are the same:
```

Compare the two account numbers. Type `yes` on both devices only if all four
groups match. Each device then ends with its own result. The existing device:

```text
<you type yes, only if the four groups match>
device 2 linked: fingerprint ZECZ-6ZVW-KK28-5TY9, device list version 2
The new device shows this fingerprint on its own row of pigeon-cli devices.
```

The new device:

```text
<you type yes, only if the four groups match>
linked: this device is device 2 of the account, fingerprint ZECZ-6ZVW-KK28-5TY9
```

`devices` on either device now lists two active devices (see the next
walk-through).

Where it gets awkward:

- **A pasted code, no QR.** The command line shows no QR code and reads none.
  What you do: copy the code line from one machine to the other yourself, before
  it expires (the first line of the screen says for how long). If it runs out,
  run `link-device` again for a new code.
- **Two comparisons, not one.** First the check code (before anything is sent),
  then the account number (after the seed was sent). They are different values
  with different labels. What you do: compare each against the same label on the
  other device, in all four groups, and answer `yes` only on a match. A `no`, or
  no answer, wipes what the new device received; the seed was already sent, so
  if the other device is not yours, make a new account.
- **The profile appears at the end.** The new device writes `phone.db` only after
  the account lists it, and `--profile` must not exist yet. What you do: on a
  failed or cancelled link, start again with the same path, unless the message
  says that the account lists this device or that this device is linked. If it
  says that its profile could not be written, revoke that device from the
  existing device (`revoke-device`) first. If it says that its keys were not
  published, revoke it and link again with a new `--profile` path. If it says
  that the profile was not opened, open it again with the same path and
  password; its keys were not published either, so nobody can start a new
  conversation with that device until you revoke it and link again with a new
  `--profile` path.
- **The password is asked again.** The existing device asks for the password
  again before it sends, even with `--password-file`. What you do: type it on
  the terminal.
- **Both devices name the same node.** The new device keeps its invitation
  there, and `approve-link` also needs `--network`, the network of its own
  mailbox. What you do: give `approve-link` the node address that `link-device`
  got.

### Revoke a device (flow F07)

List the devices, then revoke one by its id:

```text
$ pigeon-cli devices --profile alice.db --password-file alice-password.txt
device 2  fingerprint 8SCG-F5H3-YCZY-XBCH  active
device 1  fingerprint NWVS-90G4-WMY4-ZHEC  active  (this device)
```

Check the fingerprint on the `devices` screen of the device you mean to revoke,
then:

```text
$ pigeon-cli revoke-device --profile alice.db --node "$NODE" --device 2 --password-file alice-password.txt
Revoke this device of the account?
  device 2  fingerprint 8SCG-F5H3-YCZY-XBCH  active
Check this fingerprint on the Devices row of the device you mean (pigeon-cli devices). The key of a revoked device can never be used for this account again; a device that holds the recovery seed can come back with a new key: then follow SE-01 (seed exposure: make a new account).
Revoking does not stop that device at once: a contact that has not seen the new device list yet still accepts its messages, and messages accepted before stay. The new device list goes to the node of this command in each network of the account that this device knows, and the command names each network that did not take it: until a node there does, that device can still read there who is in the network, and contacts there can still send it messages. Another node that served this account before can still show the device until nodes copy lists between each other. To update a node now, run pigeon-cli publish-device-list --profile <PROFILE> --node <NODE> --network <NETWORK>, once for each node and network.
Type yes to revoke device 2:
<you type yes>
Password to confirm the revocation:
<you type the password, without echo>
device 2 revoked: list version 3
```

`devices` now shows the key as revoked, and one line for the mailbox of your
account that is changing its write key:

```text
device 2  fingerprint 8SCG-F5H3-YCZY-XBCH  revoked
device 1  fingerprint NWVS-90G4-WMY4-ZHEC  active  (this device)
mailbox rotation not finished in network 7075626c6963: it continues at the next receive
```

The rotation is finished by `receive` (see [`devices`](#devices)); run it as you
usually do.

When a network of your account did not take the new list, for example because the
node does not serve it, the command names it:

```text
The device is removed. These networks do not know it yet: 66616d696c79. Until they do, it can still read there who is in the network, and contacts there can still send it messages.
revocation not known in network 66616d696c79: waiting: pigeon-cli receive with --network 66616d696c79 tries again
```

`devices` shows the second line until a node of that network has the list. When you
ended the use of that network on this device (see [`end-network`](#end-network)),
`receive` opens no inbox there, and the line names the command that still works:

```text
revocation not known in network 66616d696c79: this device no longer uses it: run pigeon-cli publish-device-list --profile <PROFILE> --node <NODE> --network 66616d696c79
```

On the revoked device, every command that opens the profile now prints a notice,
and `devices` lists the device as `removed`:

```text
pigeon-cli: own-device notice (change 1)
  this device was removed from the account
    device 2, fingerprint 8SCG-F5H3-YCZY-XBCH, list version 3
  This device sends nothing for the account and keeps its data. You can delete this profile and link again from a remaining device.
  If you did not make this change, someone else holds the recovery seed: follow SE-01 (seed exposure: make a new account).
  Answer it with: pigeon-cli answer-change --profile <PROFILE> --change 1 --answer <mine|not-mine>
device 2  fingerprint 8SCG-F5H3-YCZY-XBCH  removed  (this device)
device 1  fingerprint NWVS-90G4-WMY4-ZHEC  active
```

Where it gets awkward:

- **Notices and the typed `yes` are part of the flow.** A device that did not
  make a change to your device list prints a notice at every command until you
  answer it. What you do: run `answer-change --change <n> --answer mine` when you
  made the change yourself, or `not-mine` when you did not (see
  [Own-device notices](#own-device-notices)). With `not-mine` the program says
  that someone else holds your recovery seed and points to the guidance SE-01
  (make a new account).
- **A revocation that no node confirmed.** The command fails and says the list
  is kept on this device:

  ```text
  pigeon-cli: the revocation of device 2 is kept on this device and no node confirmed it: devices shows it revoked here, and nodes and contacts learn it only when a list that revokes it reaches them; run pigeon-cli publish-device-list --profile <PROFILE> --node <NODE> --network <NETWORK> to publish it.
  ```

  What you do: run [`publish-device-list`](#publish-device-list) with a node that
  answers; it asks for the password twice (to open the profile, and again to
  publish). If the message says nothing was kept, run `revoke-device` again.
- **The answer must be exactly `yes`.** Anything else, or the end of input,
  stops with nothing signed. What you do: type `yes` and nothing else.
- **The device you revoke is not stopped at once.** A contact that has not seen
  the new list still accepts its messages. What you do: nothing; contacts learn
  the revocation when the new list reaches them.

### Recover an account on a new device (flow F08a)

You have the paper seed and no device. `recover` finds the account on a node and
makes a profile on this device. On a terminal:

```text
$ pigeon-cli recover --profile phone.db --node "$NODE"
Profile password:
Repeat the password:
Recovery seed:
<you type the 16 groups with their check letters, without the numbers, no echo>
Account found on the node: d0f99b36009ab2df3171dbb9d36701006f25bd695d1189fc7dc4bb9f07ce5099
If this is not your account, stop now (Ctrl-C): nothing has been made yet.
Making the profile of this device takes about a second.
account-id d0f99b36009ab2df3171dbb9d36701006f25bd695d1189fc7dc4bb9f07ce5099
device-id 2
```

Compare the account line with the `account-id` that `create-identity` printed. If
it is not yours, press Ctrl-C before anything is made.

Where it gets awkward:

- **The account is shown, not confirmed.** The command does not wait for a
  `yes`, so a script is not stopped. What you do: read the account line when it
  appears and press Ctrl-C at once if it is not yours.
- **A typo is named when it can be.** With the check letters, a wrong group stops
  the command before any node is asked:

  ```text
  pigeon-cli: the recovery seed was refused before any node was asked and nothing was created; a seed is 64 characters, or 80 with the check letters that `create-identity` shows, so compare it with the paper copy and type it again: the check letter does not match in the seed groups 7 (counted from 1)
  ```

  Without them, a typo is a different seed, and the node answers:

  ```text
  pigeon-cli: the node holds no identity for this seed; nothing was created
  ```

  What you do: type the seed again from the paper, with the check letters.
- **A recovery that stopped half way.** If the node refuses after the profile was
  made, the profile stays and is not confirmed:

  ```text
  pigeon-cli: the list the node serves revokes this device's key, or another device took the device id this device chose; the profile at phone.db is kept: leave the file where it is and, with the same --profile and --node, the password and the seed, settle it with `recover --finish` (list this device and publish its keys) or `recover --give-up` (revoke this device and remove the profile) while the node does not show this device listed, or with `recover --resume` (publish its bundle and keys; signs no device list) once it does
  ```

  What you do: leave the file where it is and run `recover` again with the same
  `--profile` and `--node`, and one of three flags, with the password and the
  seed typed as before. `--finish` lists the device and publishes its keys;
  `--give-up` revokes the key and removes the profile; `--resume` only publishes
  the bundle and the keys once the node lists the device. A plain `recover` on
  that path is refused (see [A recovery that stopped half way](#a-recovery-that-stopped-half-way)).

  ```text
  $ pigeon-cli recover --give-up --profile phone.db --node "$NODE"
  Profile password:
  Recovery seed:
  <you type the password and the seed, without echo>
  Account found on the node: d0f99b36009ab2df3171dbb9d36701006f25bd695d1189fc7dc4bb9f07ce5099
  Giving up the unconfirmed profile of this device on it.
  This device was given up: a list the node serves revokes this device's key. The profile was removed.
  account-id d0f99b36009ab2df3171dbb9d36701006f25bd695d1189fc7dc4bb9f07ce5099
  profile-removed key-revoked
  ```

  A profile that is already confirmed is refused by `--finish` and points to
  `--resume`. If this device was removed from the account before its restore
  ended, `--resume` says so and sends nothing. Run `recover --give-up` then: it
  shows what the profile holds and, with `--accept-data-loss`, deletes it. It
  does so only when the node serves a device list that revokes this device's
  key. A node with an older list cannot show that; try another node of the
  account. Your account, your other devices and your recovery seed stay as they
  are, and a plain `recover` on the same path then makes a new device.
- **A publication stuck beyond the re-sign window** has its own path, with a
  warning of what is lost and `--accept-data-loss`: see
  [A publication stuck beyond the re-sign window](#a-publication-stuck-beyond-the-re-sign-window).

### Verify a contact (flow F09)

You and your contact each write a card, swap the cards, add each other, compare
the safety number over a call, and tell the program that it matched. The screens
are yours (`bob.db`); your contact is Alice.

1. Write your card. `receive` writes it once the inbox is ready, then waits for a
   message; with a short timeout it ends when nothing comes:

   ```text
   $ pigeon-cli receive --profile bob.db --node "$NODE" --network 7075626c6963 --card-out bob.card --timeout-secs 5 --password-file bob-password.txt
   2026-11-22T19:23:02.594361Z  INFO pigeon_cli::commands::messaging: inbox registered, contact card written, waiting for a message
   pigeon-cli: no message arrived in time
   ```

   The card exists once the line `contact card written` has appeared. The exit
   code 1 here is only the timeout.
2. Give `bob.card` to Alice and take hers, `alice.card`, as a file.
3. Add the contact:

   ```text
   $ pigeon-cli add-contact --profile bob.db --card alice.card --password-file bob-password.txt
   contact added: unverified
   safety number: 00733 10873 12358 27888 64885 92522 54650 23625 18584 04649 22118 77878
   ```

   Alice runs the same on her side (with `bob.card`) and sees the same 60 digits.
   With her full username in place of the card, the command prints the same
   number (see [`add-contact`](#add-contact)).
4. Call your contact and read the number aloud, both ways. Only when all 60
   digits match, tell the program. The number goes on standard input, never in
   an argument:

   ```text
   $ printf '%s\n' '00733 10873 12358 27888 64885 92522 54650 23625 18584 04649 22118 77878' | pigeon-cli verify --profile bob.db --card alice.card --password-file bob-password.txt
   contact verified: account 0dad3b03dc19d2ede24aaa09391ff5931f93f8b55a5511ce011fe2568536bbb5
   ```

A number that differs records nothing:

```text
pigeon-cli: the typed number is not the safety number of this contact
```

If the identity of a contact you verified changes, `send` stops:

```text
$ printf '%s' 'hello' | pigeon-cli send --profile bob.db --node "$NODE" --network 7075626c6963 --to alice.card --password-file bob-password.txt
pigeon-cli: the identity of this verified contact changed; reconfirm its safety number to send
```

Compare the number with your contact again, over a channel you trust, and ask
whether they changed their keys. If the number matches, accept it:

```text
$ printf '%s\n' '00733 10873 12358 27888 64885 92522 54650 23625 18584 04649 22118 77878' | pigeon-cli reconfirm --profile bob.db --card alice.card --password-file bob-password.txt
contact reconfirmed: account 0dad3b03dc19d2ede24aaa09391ff5931f93f8b55a5511ce011fe2568536bbb5
the identity key material of this contact changed and its safety number did not: the number you compared is the one shown before
```

`send` works again. `verify` on a contact marked changed is refused
(`pigeon-cli: the identity of this contact changed; reconfirm it instead of
verifying it`), and `reconfirm` on one that is not marked is refused too
(`pigeon-cli: the identity of this contact is not marked as changed`).

Where it gets awkward:

- **The number is read from standard input only.** No argument and no
  environment variable carries it, and a terminal is refused, so it cannot be
  seen as you type. What you do: pipe it in, as above; put the password in a
  file (`--password-file`) so that the pipe holds the number alone.
- **The card is written by `receive`.** There is no command that only writes a
  card, so the run waits and ends on the timeout. What you do: use a short
  `--timeout-secs`, or leave `receive` running to get messages.
- **A changed contact you never verified is not blocked when you accepted it
  before the change.** The message goes through, and one line goes to standard
  error only:

  ```text
  warning: the identity of this contact changed and its safety number was never verified; compare the number with the contact over a channel you trust, then run `reconfirm`
  ```

  What you do: act on that line. It is not on standard output, so a script that
  reads only that stream does not see it.
- **An account whose identity changed before you accepted it is refused.**
  `send` and `add-contact` exit with code 1, send nothing and add nobody:

  ```text
  pigeon-cli: the identity of this account changed before you accepted it; compare its safety number with the person over a channel you trust, then reconfirm it and try again
  ```

  What you do: get the number from the person over a channel you trust, run
  `reconfirm` with it and the card, then run the same command again.
- **The card is only a claim.** `add-contact` stores the contact only when the
  records of the account verify; a card that does not verify, or your own card,
  stores nothing. What you do: ask for a fresh card.

## `create-identity`

Makes a new account, shows its recovery seed once, asks you to type one group of
it back, creates the profile of this device, and publishes the account on a
node.

The account is published in the public network. A private network that you list here gets
nothing from this command: its owner must add the account first.

| Flag | Required | Default | What it does |
| --- | --- | --- | --- |
| `--profile <path>` | yes | none | The profile that keeps this device (see [The profile](#the-profile)). It must not exist yet: the command stops before it shows a seed if the key file or the database file is there. |
| `--password-file <path>` | no | the first line of standard input | Read the profile password from the first line of this file instead of from standard input. |
| `--node <multiaddr>` | yes | none | The node that takes the identity: an address ending in `/p2p/<peer-id>`, as the node prints it on its `LISTEN` lines. |
| `--network <hex>` | yes | none | A network the account enters, written as the hexadecimal of its id (1 to 255 bytes). Repeat the flag to list several. The node takes a new account only if it lists the public network (`7075626c6963`). |
| `--one-time-prekeys <n>` | no | `100` | How many one-time prekeys to publish. One batch holds at most 100. |
| `--allow-non-terminal-seed-output` | no | off | Let the seed go to a standard output that is not a terminal (a pipe, a file, a log collector). Without it the command refuses before it reads anything (see below). A test or a script that captures the seed passes it on purpose. |
| `--password-only` | no | off | When the system key store is there but cannot answer now (a locked keyring), make the profile with the password alone (tier T2) instead of stopping. A warning that says so is printed before the password is read. A key store that answers is still used (see [The profile](#the-profile)). |

What happens, in this order:

0. The command checks where its standard output goes. When it is not a terminal
   (a pipe, a file, a socket) and `--allow-non-terminal-seed-output` is not
   given, it stops with `standard output is not a terminal, so the recovery seed
   would be written to a file or a pipe` and exit code 1. Nothing is read from
   standard input, no seed exists and no profile is made. Redirected output
   keeps the seed in a file, a pipe buffer or a log that this program cannot
   wipe, so the refusal is the default and the flag is a decision of the caller.
1. The command reads the password (asked twice and not shown when standard
   input is a terminal; one line of standard input when it is a pipe; or the
   first line of `--password-file`) and checks that the profile can be created: no profile at
   that path, and a password that can be set. Otherwise it stops here, before any
   seed exists.
2. The command makes a seed and writes it to standard output as 16 numbered
   groups, four groups a line. Each group is its four seed characters, a dash
   and one check letter (`3 abcd-p`). This is the only time the seed is shown.
   The profile keeps a sealed copy for its own use, but no command shows it
   again: write it on paper at once, every group with its check letter. Anyone
   who has the seed controls the account, and nobody can recover it for you.
3. It asks for one group, by its number, on standard error, and reads your
   answer from one line of standard input: the four characters of the group, or
   those and its check letter. On a terminal the answer is not shown as you type
   it; from a pipe it is read as it is. Case, spaces and dashes do not matter.
   A wrong answer discards that seed and the command starts again with a new one.
4. It creates the profile, which takes about a second (Argon2id), and binds it to
   the new account. The device key and the registration id in the published
   records are the ones the profile keeps.
5. It signs the account's records and publishes them on the node, in the order
   the node accepts them: the identity record (public key and networks), the
   device list (this device), the device bundle (signed prekey, post-quantum
   prekey) and the batch of one-time prekeys. It then reads the identity record
   and the device list back and checks that the node serves exactly what it was
   given. The signed records and the ids and private halves of the prekeys are
   written to the profile in one step before anything is sent: if the profile
   cannot keep them, nothing is published, and if the send fails afterwards
   everything stays in the profile. The node that was reached before the records
   were signed is the one they are signed for. A send that failed after the
   records were signed is finished with
   [`resend-first-publication`](#resend-first-publication), which signs nothing:
   the message of the failure says so, names the command with the same
   `--profile` and keeps the cause; do not make another identity. A failure
   before the records were kept names no such command: none of the records was
   kept and none was sent. The profile stays at its path, so make the identity
   with `create-identity` on another `--profile` path.
6. It prints one line on standard output, `account-id <64 hexadecimal digits>`,
   and exits 0.

```sh
./dev cargo run -q -p pigeon-cli -- create-identity --profile alice.db --node "$NODE" --network 7075626c6963
```

Do not run this example through the container as it stands: a terminal inside a
container counts as a log, and the seed would stay in it. Read
[Running `create-identity` in a container](#running-create-identity-in-a-container)
first.

Standard input is the terminal (or whatever supplies the answer): the password
comes first unless `--password-file` supplies it, then the question
is on standard error and the seed is the only thing on standard output until
the last line, so a script reads the groups from standard output and the number
asked from standard error. Standard output holds the seed: do not send it to a
file, a log or a shared terminal. A script that must read the groups from
standard output passes `--allow-non-terminal-seed-output`, and then owns the
place the seed lands in.

### Typing without echo

The password and the answer are read with the echo of the terminal turned off,
and put back when the line ends, when you cancel with `Ctrl-C` (the program
reads it as a key at the prompt; it does not stop the process), and when the
read fails. The program does the line editing itself: Backspace and Delete erase
a character, `Ctrl-U` the whole line, `Ctrl-D` ends an empty line as end of
input. Anything typed before the prompt appeared is discarded.

Not covered: if the process is killed without a chance to run (`kill -9`, a
termination signal sent from outside, a power cut) while it waits at a prompt,
the terminal stays without echo. The shell usually restores it before the next
prompt; `stty sane` does it by hand. On Windows a terminal cannot be read
without echo yet (the safe API for it is not in the project), so a line that
would be typed at a Windows console is refused instead of shown. `create-identity`
stops on a Windows console before it reads a password or shows a seed (exit code
1, the message says the console cannot be read without echo), and keeps stopping
until hidden console input lands: nobody can pipe in an answer to a seed that was
not shown yet, and `--password-file` supplies the password only, not the answer.
`recover` stops the same way: on a Windows console it refuses before it asks for
the password or the seed (exit code 1, `standard input is a terminal that this
platform cannot read without echo`), because it would have to show what is
typed, and it keeps refusing until hidden console input lands, also with
`--password-file` (the seed would still be typed). Pipe its standard input in
instead. The commands that read a password take their input from a pipe or, for
the password, from `--password-file`.

The node must be set to accept new identities and to serve the network you name
(see [running a node](node.md)), and it must have room for one more. Otherwise
the node refuses with `RegistrationClosed`, `NetworkNotListed` or
`AccountLimitReached` and the command exits 1.

## Running `create-identity` in a container

A terminal inside a container counts as a log. Docker keeps what a container
writes to a terminal in its logging driver, by default a plain file on the
Docker host that `docker logs` reads, so a seed shown in a container terminal
stays there, unwiped, after the run (and in backups of the Docker host's disk).
The refusal of a standard output that is not a terminal cannot see this: the
container's terminal looks like a terminal to the program.

Run `create-identity` on a terminal of the host, or in a container whose log
driver is `none`. With the project's development container, set the driver for
that run:

```sh
DEV_DOCKER_ARGS="--log-driver none" ./dev cargo run -q -p pigeon-cli -- create-identity --profile alice.db --node "$NODE" --network 7075626c6963
```

Do not run it in a container whose driver keeps the output.

## `recover`

Brings an existing account to this device from its recovery seed: finds the
account on a node, shows it, makes the profile of this device, lists the device
in a new `DeviceList` and publishes its bundle and one-time prekeys. This is the
only command that reads a seed, and the profile it makes keeps the seed sealed in
itself, so every later `send` and `receive` needs the password alone.

The command works in the public network only. A node of a private network does not know the
new device and refuses it until it has the new device list: another device of the account
that the node knows publishes it there with [`publish-device-list`](#publish-device-list),
or the owner of the network adds the account again with the new list.

| Flag | Required | Default | What it does |
| --- | --- | --- | --- |
| `--profile <path>` | yes | none | The profile that keeps this device (see [The profile](#the-profile)). A plain recovery makes it, so it must not exist yet: the command stops before it reads the seed if the key file or the database file is there. With `--finish`, `--give-up` or `--resume` it is the profile that an earlier recovery left. |
| `--password-file <path>` | no | the first line of standard input | Read the profile password from the first line of this file instead of from standard input. |
| `--node <multiaddr>` | yes | none | A node that holds the account's records: an address ending in `/p2p/<peer-id>`. The new device list and the bundle are published there. |
| `--one-time-prekeys <n>` | no | `100` | How many one-time prekeys to publish. One batch holds at most 100. `--give-up` publishes none, and `--resume` ignores it when it sends again a batch an earlier attempt signed. |
| `--finish` | no | off | Settle the unconfirmed profile that an earlier recovery left at `--profile`: the device is listed and its keys are published (see below). Cannot be combined with `--give-up` or `--resume`. |
| `--give-up` | no | off | Give up the profile that an earlier recovery left at `--profile`: the device's key is revoked and the profile is removed (see below). A profile whose publication is stuck beyond the re-sign window, or whose device was removed from the account, is shown first and removed only with `--accept-data-loss`. Cannot be combined with `--finish` or `--resume`. |
| `--accept-data-loss` | no | off | Only with `--give-up`: accept that the profile that was shown (its publication is stuck beyond the re-sign window, or its device was removed from the account) is removed with the data it holds. Without it the command prints what would be removed and stops with nothing signed or sent. |
| `--resume` | no | off | Publish the bundle and the one-time prekeys of the profile that an earlier recovery left at `--profile`, once the node lists this device; signs no device list (see below). Cannot be combined with `--finish` or `--give-up`. |
| `--password-only` | no | off | As for `create-identity`: when the system key store is there but cannot answer now, make the profile with the password alone (tier T2) instead of stopping. Cannot be combined with `--finish`, `--give-up` or `--resume`, which make no profile. |

What happens, in this order:

1. The command checks that standard input can be read without echo (a terminal
   on a platform that cannot is refused here, before anything is asked), then
   reads the password (asked twice and not shown on a terminal; one line of
   standard input from a pipe; or the first line of `--password-file`) and
   checks that the profile can be created, as `create-identity` does.
2. It reads the seed from the next line of standard input, without echo on a
   terminal. Type or paste the 64 characters of the seed, or the 80 characters
   with the check letters that `create-identity` printed after each group (the
   form to use when you have the paper copy); case, spaces and dashes do not
   matter. The numbers that `create-identity` prints before the groups are not
   part of the seed; remove them. A count between 64 and 80 is refused, because
   it is a seed with some letters missing, not either form.
   With the 80 characters the command checks every group's letter first. When
   some do not match it stops, before any node is asked and with nothing made,
   and names the groups to retype, counted from 1 as `create-identity` numbers
   them: `the check letter does not match in the seed groups 3, 12 (counted from
   1)`. A single wrong character in a group names that group; two groups
   copied into each other's place name both. The letters are worked out from the
   typed text alone; the command never compares anything with a stored seed.
   A typo in the 64-character form has no letters to check: it is a valid seed
   of another account, which no node knows (the next step).
3. It derives the account from the seed and fetches the account's records from
   the node, verifying them under the keys of the seed. A seed that no node
   knows (a typo derives another account) stops here with `NoIdentity`, and no
   profile is made. A node that holds the account's identity record but not its
   device list stops here too, with `this node holds the identity but not its
   device list; try another node`: nothing is made and nothing is published.
4. It shows the account on standard error, before anything is made:
   `Account found on the node: <64 hexadecimal digits>`. If that is not your
   account, stop the command now (Ctrl-C): nothing has been made yet.
5. It creates the profile and takes the lowest free device id of the account's
   list, signs `DeviceList` version +1 that keeps every entry and lists this
   device, publishes it, then the bundle and the one-time prekeys.
6. It prints two lines on standard output, `account-id <64 hexadecimal digits>`
   and `device-id <n>`, and exits 0.

```sh
printf '%s\n%s\n' "$PASSWORD" "$SEED" | ./dev cargo run -q -p pigeon-cli -- recover --profile bob-phone.db --node "$NODE"
```

The seed is never an argument, never in the environment and never in the log.

### A recovery that stopped half way

A recovery that stopped before the device's `DeviceList` was kept, for example by a
power loss, sent nothing. `send`, `receive` and the other commands refuse that
profile. Run `recover --finish` or `recover --give-up` on it: once the list the node
serves shows that this device is not in it, the profile is removed, and you run a
plain `recover` again on the same path.

Once the device's `DeviceList` is kept in the profile, a node may already hold it.
If the recovery then stops (the node refuses the list, does not answer, does not
serve it back, or refuses the bundle), the profile stays on disk. While the node
has not shown the listing it is **unconfirmed**. The command says so, names the
file and the reason, and tells you to leave the file where it is:
it is never removed by hand, because its key may already be listed and only a
list that revokes the key removes it safely. A second plain `recover` on that
path is refused (`a profile already exists at ...`), and so are `send`,
`receive` and `answer-change` on it. Three flags settle the profile; each takes the
same `--profile` and `--node`, reads the password and then the seed from standard
input like a plain recovery, and exits 1 without changing anything when the
password is wrong:

- `--finish` fetches the list the node serves and, on what it shows, lists this
  device again above the kept version if the node does not hold the listing, then
  publishes the bundle and the one-time prekeys. It prints `account-id <hex>` and
  `device-list-version <n>` on standard output and exits 0. If the node's list
  shows this device's key revoked, the profile is removed, the command exits 1 and
  says so: run a plain `recover` again on the same path to make a new device.
- `--give-up` signs and publishes a list that revokes this device's key, and
  removes the profile only after a list the node serves shows the key revoked. It
  prints `account-id <hex>` and `profile-removed key-revoked` (or
  `profile-removed nothing-was-sent` when nothing of the recovery ever left the
  device) and exits 0. The path is free for a plain `recover` again.
- `--resume` ends a recovery whose list the node shows and whose bundle or
  one-time prekeys are missing. It signs and publishes no device list. When an
  earlier attempt had already signed the bundle and the batch, it sends exactly
  those bytes again (the profile keeps them in a record of its own, so the node
  answers the repeat as already applied) and `--one-time-prekeys` is ignored;
  otherwise it signs and publishes them for the first time. It prints
  `account-id <hex>` and `device-list-version <n>` on standard output and exits 0.
  It is refused, with the profile kept and nothing sent, when the profile was not
  made by a recovery, when the node's list does not name this device as the only
  active holder of its id, when the profile published its keys already, when the
  publication in progress was signed for another node and that node first
  refused less than 24 hours ago (the batch is signed for one node only: run
  `--resume` against that node, or against this one again at the time the
  refusal names), and when the node answers the repeat with a refusal. A bundle
  that a node answers as `STALE` with a floor beyond the re-sign window is ended
  by `--give-up` (see below).
- A publication pending for a node that never comes back moves. The first
  `--resume` against another node is refused with nothing sent, and the profile
  keeps the time of that first refusal; a later refusal never moves it, and
  setting the clock back only makes the wait longer. From 24 hours after it,
  `--resume` against another node of the account checks that this device is not
  removed and that the node's list names it, then signs a fresh batch of new
  one-time prekeys for that node (the bundle is sent as it was signed) and
  publishes it. The private keys of a batch that a fresh one replaced are kept
  30 days after the fresh batch is published, so a first message that used one
  of them can still be read, and are wiped after that, once every inbox of the
  profile was read to the end, or about 30 days later whatever was read; a key
  once wiped is never published again. After such a publication `--resume`
  prints, on standard error, `the keys are published at <node>; the private keys
  of the batch they replace are kept until <time> (Unix seconds) and wiped after
  that, once the waiting messages were read, or about 30 days later`.

### A publication stuck beyond the re-sign window

A profile restored from a backup, or one whose key went on in another copy, can
keep a bundle that a node answers as `STALE` with a floor more than 1 024 above
the highest number this profile signed. No signature of this profile can answer
that, so `--resume` (and `--finish`) refuse it with `the node ... refused the
publication`, naming `recover --give-up`. Nothing is signed or removed by that
refusal: the number a node reports is not signed, so one wrong node could
otherwise make you lose a profile. Run `--give-up` on the profile, with the same
`--profile` and `--node`:

1. Without `--accept-data-loss` it prints, on standard error, what giving the
   profile up removes: the whole profile and everything stored in it, messages
   included. It names the device and its fingerprint, and the number of stored
   contacts, accepted correspondents, write grants, contacts with a stored
   session and registered mailboxes. A recovery from the seed rebuilds the
   account, not these. It also says that a key that published after the backup
   is revoked too, in every copy. The command then exits 1 and signs and sends
   nothing.
2. With `--accept-data-loss` it reads the profile again and refuses (exit 1,
   nothing signed) when it holds more than was shown. Then it sends the kept
   publication again at the node it was signed for. If that node takes it, or the
   floor is inside the window, nothing is revoked, the profile is kept and the
   command prints `publication-resumed`. Only the same beyond-window answer goes
   on: the device's key is revoked, and the profile is removed only after a list
   that a node serves shows the key revoked. Standard output gets
   `account-id <hex>` and `profile-removed key-revoked`.
3. Run a plain `recover` on the same path: it makes a new profile with a fresh
   key. The old key stays revoked, in every copy.

If the answer to the revocation was lost, run the same command again: it keeps the
revocation it signed and removes the profile once a node serves it. If the revocation
never reached a node, the command says the node serves no list that revokes the key
and keeps the profile: revoke this device's key from another device of the account (or
recover on another path and revoke it there), then run the same command again.

A profile whose listing is confirmed already is refused by `--finish`, and by
`--give-up` too unless its publication is stuck or the node serves a list that
revokes this device's key (`the listing of this profile is confirmed already`,
which points to `--resume`), and kept. When a recovery stops because the list
the node serves revokes this device's key, or another device took the device id
this device chose, the message says exactly that and points to `--finish` (which
removes the profile in that case) and `--give-up`; run a plain `recover` again
only after one of them removed the profile.

## `answer-change`

Answers one own-device change that the profile reported, with `mine` ("I did this
on another of my devices") or `not-mine`. The answer is local: nothing is signed,
revoked or sent, and the account does not change. It is the only way to end a
notice (see [Own-device notices](#own-device-notices)).

| Flag | Required | Default | What it does |
| --- | --- | --- | --- |
| `--profile <path>` | yes | none | The profile database of this device; it must exist (made by `create-identity` or `recover`) and opens with the password alone (see [The profile](#the-profile)). |
| `--password-file <path>` | no | standard input | Read the profile password from the first line of this file instead of from standard input. |
| `--change <n>` | yes | none | The change id the notice printed: `own-device notice (change N)`. One change per call. |
| `--answer <word>` | yes | none | `mine` if you made the change on another of your devices; `not-mine` if you did not. No other word is accepted. |

Standard input carries the password line (unless `--password-file` is given) and
nothing else. The pending notices are printed on standard error first, the one
being answered included. Standard output gets `change N answered: mine` (or
`not-mine`); for `not-mine` it also repeats that someone else holds the recovery
seed and points to the guidance SE-01. A change that does not exist, or that was
answered already, is refused with exit code 1 and changes nothing.

For `not-mine`, standard output then names, for each notice of the change that
names a device, what can be done about that device: the `revoke-device` command
line with the device id and the fingerprint to check on its question (while that
key holds the id), that the device is on standby or revoked already, or that this
device cannot revoke another one now. A notice that names no device points to
`devices`. The answer never revokes by itself, and it reads no password beyond
the one that opens the profile.

```sh
printf '%s\n' "$PASSWORD" | ./dev cargo run -q -p pigeon-cli -- answer-change --profile alice.db --change 3 --answer mine
```

## `unlock`

Unlocks the profile and says how its key is protected (flow F04). It opens the
profile exactly as `send` does, so what unlocks it is what the key file asks for:
on a profile of tier T2 the password; on a profile of tier T1 the password and
the random value that the system key store keeps for this profile (see
[The profile](#the-profile)). The command reads the kind of the key file and
asks the key store only for a T1 profile: a profile cannot be opened by a lower
means than the one it was made with. It contacts no node and creates no profile. Like
every command that opens a profile, the open can still write: it raises the stored
password-hash cost to the current one (the key file is rewritten under the same password
and root key) and, on a profile of tier T1, removes the leftover key store entries of
earlier failed set-ups. A failed unlock changes no file and no item.

| Flag | Required | Default | What it does |
| --- | --- | --- | --- |
| `--profile <path>` | yes | none | The profile database of this device; it must exist (made by `create-identity` or `recover`). |
| `--password-file <path>` | no | standard input | Read the profile password from the first line of this file instead of from standard input. |

Standard input carries the password line (unless `--password-file` is given) and
nothing else. On success standard output gets one line, `profile unlocked: key
protection os-keychain` for a T1 profile or `profile unlocked: key protection
password-only` for a T2 profile (a T2 profile also prints the T2 text on standard
error, as at every open), and the exit code is 0. The pending own-device notices
are printed on standard error first, as at every unlock.

A wrong password and a wrong factor (the item of the key store was replaced) end
the same way, with exit code 1 and `the password or the device key is wrong`,
because the two are not told apart. A key store that cannot answer now (a locked
keyring) ends with `The key store is not available right now; unlock it and try
again`, and one that lost the item with `The device key is unavailable; restore
from your seed`. On macOS a key store that refuses this build says so: open the
profile with the build that made it. No failure changes a file or an item of the key store.

```sh
printf '%s\n' "$PASSWORD" | ./dev cargo run -q -p pigeon-cli -- unlock --profile alice.db
```

## `change-password`

Changes the local password of a profile (flow F05). It asks for the current
password, opens the profile with it (and, on tier T1, with the factor of the
system key store) and replaces the wrap of the root key in the key file with one
under the new password. The root key does not change, so the database, its key
and the item and locator of the key store stay as they are: after the change the
profile is the same profile, and the old password no longer opens the key file
that is now on disk. It contacts no node. The new password follows the rules of a new profile (1 to 1024 bytes of
UTF-8 text, no unassigned character).

| Flag | Required | Default | What it does |
| --- | --- | --- | --- |
| `--profile <path>` | yes | none | The profile database of this device; it must exist. |
| `--password-file <path>` | no | standard input | Read the current password from the first line of this file instead of from standard input. |
| `--new-password-file <path>` | no | standard input | Read the new password from the first line of this file instead of from standard input. Owner-only, like `--password-file`. |

Standard input carries, in this order, the current password line (unless
`--password-file` is given) and the new password line (unless
`--new-password-file` is given). On a terminal both are asked without echo and the
new one twice, and the command stops with `the two passwords are not the same` if
they differ. On success standard output gets `password changed`. A wrong current
password or factor, a new password that cannot be set, a key store that cannot
answer, and a key file that cannot be written all end with exit code 1. In all
these cases the password was not changed and the old one is still the one to use.
Two cases are different. When the command says that the change could not be
confirmed, exactly one of the two passwords opens the profile: try the new one
first, then the old one, before you restore from your seed. This happens when the
new key file is in place but its folder could not be synced, or when the key file
could not be read back. When `password changed` could not be written to standard
output, the command also ends with 1, but the password was changed: use the new one.

A password change does not revoke an old copy of the key file. A copy made before
the change (a backup, a synchronised folder) is still wrapped under the old
password, and the root key and the database key are the same ones, so that copy
and the old password still unwrap them and open the database file of the profile,
a copy of it made before or after the change alike. On a tier T1 profile the
opening also needs the factor of the system key store, which the change does not
touch. If an old key-file copy and the old password may both have leaked,
changing the password does not close that exposure: this build has no change of
the root key and no rekey of the database. That change is planned for a later
release: an option of the password change, for a suspected compromise, that
replaces the root key and the database key and re-encrypts the database; after it
an old key-file copy and the old password no longer open the database, only a
copy of the database made before the change.

```sh
printf '%s\n%s\n' "$OLD_PASSWORD" "$NEW_PASSWORD" | ./dev cargo run -q -p pigeon-cli -- change-password --profile alice.db
```

## Own-device notices

When the list of devices of your account changes and this device did not make
the change (a device was added, a device was removed, this device was removed or
replaced), the client records a notice in the profile. Every command that opens
the profile (`send`, `receive`, `answer-change`) prints every pending notice on
**standard error**, as the first thing after the profile opens and before any
network request, and again before the command writes its own output and when it
ends. Standard output is never used for a notice, so a script that reads it is
not disturbed.

A notice names the device it is about by its device id and its whole short
fingerprint (`XXXX-XXXX-XXXX-XXXX`), the text each device shows on its own row of
the Devices list. It always says: if you did not make this change, someone else
holds the recovery seed, and points to the guidance SE-01 (make a new account).

A notice has no expiry and no dismiss: it is printed again by every command until
you answer its change with `answer-change`. A device that was removed signs and
sends nothing for the account and keeps its data; delete its profile and link
again from a remaining device.

## `receive`

Registers an inbox on a node, writes your contact card, waits for one message,
and prints it.

| Flag | Required | Default | What it does |
| --- | --- | --- | --- |
| `--profile <path>` | yes | none | The profile database of this device; it must exist (made by `create-identity` or `recover`) and opens with the password alone (see [The profile](#the-profile)). |
| `--password-file <path>` | no | standard input | Read the profile password from the first line of this file instead of from standard input. |
| `--node <multiaddr>` | yes | none | A reachable node: an address ending in `/p2p/<peer-id>`, as the node prints it on its `LISTEN` lines. Repeat the flag for several. The first keeps your mailbox (class U); the next different one holds your bundle and one-time prekeys and your intro queue (class N), so that no single node sees both (see below). |
| `--network <hex>` | yes | none | The network of your mailbox, as the hexadecimal of its id (1 to 255 bytes). The profile keeps one mailbox, with keys of its own, per network. Every connection of the command is in this network and in no other one. In a private network the command proves your account to the node, whose owner must have added it; a node that does not serve the network answers as if nothing were there. The public network is `7075626c6963`. |
| `--card-out <path>` | yes | none | Where to write your contact card once the inbox is ready. The card is public data: give it to the sender. |
| `--timeout-secs <n>` | no | `60` | Seconds to wait for a message before failing. |
| `--expect-stdin` | no | off | Treat the rest of standard input as the expected message. Prints `payload matches` and exits 0 when the received message is equal; fails otherwise. The message itself is never printed. |
| `--expect-sender <path>` | no | none | The contact card of the account the message must come from. Before the wait, the device list of that account is fetched from the card's node, so this run can confirm the sender. A message from another account, or whose sender is not confirmed, fails with nothing written to standard output. |

Without `--expect-stdin` the decrypted message is written to standard output
exactly as received, with no added newline. When standard output is a terminal,
every control character other than line feed and tab (and every byte that is
not valid UTF-8) is shown as visible escaped text such as `\u{1b}` or `\xff`,
so a message cannot rewrite the sender line, and after the message the same
sender line is written again to standard error on a line of its own, so the last
line on screen is always the true one; a pipe or a file gets the exact bytes and
no second line. Standard input still has to carry the password line (unless
`--password-file` is given); it carries no seed.

The sender is reported on standard error, never on standard output, so
standard output holds the message (or `payload matches`) and nothing else. The
sender is the device whose session opened the message, never the clear header of
the blob: a blob whose header names a contact but that was sealed on another
session does not open, and nothing is written for it. When a list fetch of this
run confirmed the sender, the line is `sender: account <hex> device <id>`, with
the account as lowercase hexadecimal. A run confirms the senders whose device
list it fetched: the list of the account of `--expect-sender`, and the list of
each accepted contact whose message the run opens, fetched on the node that holds your bundle and intro queue (class N, the second
`--node`). Each run of `receive` opens the profile again and keeps nothing from
an earlier run, so a sender is confirmed only by a list
fetched in this run: a contact for whom the node has no usable list stays
unconfirmed, and so does a message request, whatever this run fetched. A message of a
device that the fetched list no longer names is refused.

While the node does not answer the fetch of that list, the message is not opened: it
waits at the node, the run asks for the list again every 15 to 30 seconds, and the
message is written with its sender once the list arrives. A run that reaches its
`--timeout-secs` first fails with the error of the fetch, and the next run of `receive`
reads the message again: nothing is lost. In a run that waits longer than 10 minutes
the message is then written with no sender.

When that account removed or added devices that you have not seen yet, one more line for
each kind on standard error says how many, for example `contact-device notice: account
<hex>: 2 devices removed` or `contact-device notice: account <hex>: 1 device added`, with
the command that marks it as seen
([`contact-devices`](#contact-devices)). Printing a line does not end it: it comes
again with the next message of that account. If the stored changes cannot be read, a
warning line says so and the message is still shown. A message whose sender is not
confirmed gets no such line, because it would name an account that only the message
claims.

A message whose sender no list fetch of this run confirmed is still written to
standard output as above, after the line `sender not confirmed: no device list of
the sender was fetched in this run` on standard error. It is not kept in the history
and its sender is never told that it arrived, so the sender may send it once more. After a restore the
sending device can be one the contact revoked, so treat such a message as coming
from an unknown sender. With `--expect-sender` it fails instead.

A message of an account you did not accept is kept with its message request, in
the encrypted profile, until you accept or delete the request. `receive` then
writes every message that waits with that request to standard output, oldest
first, with a line feed between two of them, after two lines on standard error:
the line above and `message request: account <hex>`. So a message that an earlier
run was stopped before it printed is still there at the next message of the same
account. Printing them accepts nothing, and the sender is not told that they were
delivered. With `--expect-sender` the command fails instead and writes none of
them, also when the request is of the account of the card: each message names its
account, but the device that sent it may have been revoked since. They stay with
the request. Add the contact first with [`add-contact`](#add-contact), which
checks every waiting message against the device list, and `receive
--expect-sender` confirms its later messages. `--expect-stdin` compares the newest
one, and fails for a request that did not keep a message, because the missing one
may be the one that arrived. A
request holds at most 61 messages and 64 KiB; a message that no longer fits is
not kept, its sender is never told that it was delivered, and `receive` says so
on standard error.

A stranger's first message is kept as a message request. The profile keeps at
most 64 requests: at that number the request first seen longest ago is evicted
with everything stored for it, and an evicted account that writes again is a new
request. A first message that would pass the byte bound of a request, or its
live base keys (64 for a request, 254 for an accepted correspondent or the own
account), is refused for good and nothing of it is stored.

The inbox is a mailbox with a mailbox key and a write key of its own, made on
the first run for the network you name and kept sealed in the profile. It is not
registered with the device authentication key, so the node cannot link the
mailbox to the device or the account (ADR 0021). The next run of the same
profile and network finds the mailbox and registers nothing again. If the node
refuses the registration, for example because it kept a record of a removed
mailbox, the command registers the next version with a new write key.

`receive` registers the mailbox and reads it on a class U connection to the first
`--node`, and reads the intro queue on a class N connection to the next
different `--node`; with one node it does both. The card it writes names the
mailbox node first and the intro node after it. `receive` writes the card only
when the intro node serves the intro queue of this device (it answers the read of
it; nothing is removed and no one-time prekey is used).

While it runs, `receive` also checks the device list that the network of `--network`
serves for your account. When that network does not know a revocation yet, the check sends
the list again, and standard error shows the networks that are left at the end (see
[`revoke-device`](#revoke-device)).

```sh
printf '%s\n' "$PASSWORD" | ./dev cargo run -q -p pigeon-cli -- receive --profile bob.db --node "$NODE" --network 7075626c6963 --card-out bob.card --timeout-secs 90
```

The line `contact card written` appears on standard error once the card exists;
send only after that.

While it runs, `receive` also carries out the rotation of your mailbox that a
revoked device started, when it is due (see [`devices`](#devices)). If the node
does not accept the new write key, or if the messages to your contacts are not all
delivered, the rotation is tried again after 60 seconds, then after longer
waits, and `receive` writes each change of that state on standard error:
`mailbox rotation pending in network <network>: <cause>, failed attempts: <n>;
trying again` when a rotation becomes pending or its cause or count changes, and
`mailbox rotation no longer pending in network <network>` when nothing of it
waits any more. The network is the hexadecimal of its id. A run with nothing
pending writes no such line. The lines name no key and no mailbox id.

## `send`

Encrypts the message from standard input for the owner of a contact card and
stores it in that contact's mailbox.

| Flag | Required | Default | What it does |
| --- | --- | --- | --- |
| `--profile <path>` | yes | none | The profile database of this device; it must exist (made by `create-identity` or `recover`) and opens with the password alone (see [The profile](#the-profile)). |
| `--password-file <path>` | no | standard input | Read the profile password from the first line of this file instead of from standard input. |
| `--node <multiaddr>` | yes | none | A reachable node: an address ending in `/p2p/<peer-id>`. Repeat the flag for several. The first keeps this device's own mailbox (class U): `send` registers an inbox there so the contact can answer; the next different one takes the class N requests. `send` takes the own mailbox node from outside the card of the recipient when another node is reachable, so that no node sees this device's mailbox and the recipient's account together (spec §4.5.12). |
| `--network <hex>` | yes | none | The network of this device's own mailbox, as the hexadecimal of its id (1 to 255 bytes). The message and every request of the command stay in it. |
| `--to <path>` | yes | none | The contact card of the recipient, written by the recipient's `--card-out`. The card names the account and the nodes where it is reached; the message goes to those nodes. |
| `--card-out <path>` | no | none | Where to write this device's own contact card, so the recipient can write back. |

`send` writes your own card (`--card-out`), registers your inbox, and then sends
the message to every active device of the account on the card. A device whose
grant this device holds gets the message in the mailbox it granted (spec
§4.5.5); every other device gets it in its intro queue (spec §4.5.8). When a
device could not be reached, `send` exits with code 1 and the reason `the
message was not taken by a node for every device of the recipient`. A node
taking a copy is all `send` knows: only the acknowledgement of a device (see
[`receive`](#receive)) means that the device has the message. The card of the
recipient names its mailbox node first (the only node `send` writes a `Put` to,
because the recipient issued the card; ADR 0021 section 2.16)
and its intro nodes after it (where `send` asks for the directory, the bundle and
the intro queue). The log of `send` (standard error) says, for each device, the
route it took: `route="put"`, `route="intro"`, `route="queued"` (no node took the
copy yet: it stays in the profile and `resend` sends it again),
`route="unreachable"` or `route="failed"`.

When the identity of the recipient is marked changed (see
[`reconfirm`](#reconfirm)), `send` refuses a contact you verified: nothing is
sent and the reason says to reconfirm its safety number. It also refuses an
account you had not accepted before the change (you never sent to it, answered
it or added it), verified or not: the exit code is 1, the reason says to compare
the safety number and reconfirm it, nothing is sent or kept, and no warning line
follows. A contact you accepted before and never
verified still gets the message, and `send` writes one warning line to standard
error, never to standard output: `warning: the identity of this contact changed
and its safety number was never verified; ...`. The same line follows a send
that fails, when the profile holds the contact as changed and unverified; if
the profile cannot read the contact's trust state then, the line says so
instead, and the send's own error and exit code stay as they are.

A text for a contact you accepted before (you sent to it, answered it or added
it), whose keys no node of the card could give, is kept in the profile and not sent: `send` exits with code 1 and the
reason `the message was not taken by a node for every device of the recipient`,
the text is shown as queued, and a later `resend` or `send` to the same card
seals it once a node answers. For any other account, for example the writer of a
message request, nothing is kept: `send` exits with code 1 and the reason of the
failed fetch.

When the account of the card is the writer of a message request, `send` accepts
the request and its messages go to the local history. A message from a device that
the account has since removed is deleted, and `send` says how many were with one
line on standard error, `note: messages in the message request of this contact
were deleted, because they came from a device the contact has since removed:
<number>`, also when it then fails to send the text.

When the list of devices that a node serves for the recipient has no active
device (every device was revoked), `send` exits with code 1 and the reason `the
recipient has no active device`. The list it fetched is kept, so the
revocation is learned, and nothing else is written: no history row, no copy, no
kept text.

Two kinds of exit 1 tell a script what to do. With the reason `the message was
not taken by a node for every device of the recipient` the message is in the
profile: at least one copy is committed (queued, kept, taken by a node or
ended) and the log says what each device got. Run `resend`, and never run
`send` again with the same text, which would reach a device that took its copy
twice. A copy that could not be committed after an earlier one (the
conversation was deleted in between) is logged as `failed` for its device and
has no row; the delete ended the committed copies, so nothing is sent twice.
With any other reason (a cap of the outbox, no active device, a history that is
full, a transport failure with the identity of the contact marked changed, an
unreadable card) nothing was committed and `send` may be run again.

Every text `send` accepts is also written to the local history of the contact
(see [The local history](#the-local-history)). When it would pass a bound of the
history, `send` refuses it before the contact is resolved, a key is fetched or a
text is sealed: nothing is sent, sealed or kept, the exit code is 1 and the
reason is `the chat history of the conversation is full` or `the chat history is
full`, followed by the command that makes room (`delete-history`, and for a full
history also `history-retention`). Send again after making room.

```sh
printf '%s\n%s' "$PASSWORD" 'hello' | ./dev cargo run -q -p pigeon-cli -- send --profile alice.db --node "$NODE" --network 7075626c6963 --to bob.card --card-out alice.card
```

## `resend`

Sends again the copies that no node took for the account of a contact card.
When no node takes a copy of a message `send` made (for example the mailbox node
of the recipient is down), the copy stays queued in the profile and `send` exits
with code 1. `resend` tries those copies again, in the order they were queued,
and `send` to the same card does it before it sends the new message.

| Flag | Required | Default | What it does |
| --- | --- | --- | --- |
| `--profile <path>` | yes | none | The profile database of this device; it must exist (made by `create-identity` or `recover`) and opens with the password alone (see [The profile](#the-profile)). |
| `--password-file <path>` | no | standard input | Read the profile password from the first line of this file instead of from standard input. |
| `--node <multiaddr>` | yes | none | A reachable node, as for `send`: an address ending in `/p2p/<peer-id>`. Repeat the flag for several. The first keeps this device's own mailbox; the next different one takes the class N requests. |
| `--network <hex>` | yes | none | The network the copies were sent in, as the hexadecimal of its id (1 to 255 bytes). |
| `--to <path>` | yes | none | The contact card of the recipient. It names the account whose copies are sent again and the nodes to ask; a card of an account this profile holds no contact of has no copy, and no node is asked. |

A text that `send` kept because no node gave the keys of the contact is sealed by
this command too, once a node answers. A copy needs no room in the history: its
text was written when `send` accepted it.

Standard input carries the password line (unless `--password-file` is given)
and nothing else. The log (standard error) says in counts how many copies a node
took (`sent`), how many are still queued (`still_queued`), how many ended as
failed (`failed`) and how many were dropped because their device key was revoked
or the contact is gone (`dropped`); it names no account, device or message. The
log also says what is left, read from the rows of the profile after the run:
`to_send` is the number of copies and kept texts still to send and `awaiting_ack`
the number of copies a node took that no device acknowledged yet. A copy of an
address that waits after a failed attempt counts in `to_send` and not in
`still_queued`, because the run did not try it. The command exits with code 1
while a copy or a kept text is left to send, with the reason `a copy or a kept
text is left to send; it stays in the profile and can be sent again`, and with
code 0 when none is; a copy that only awaits an acknowledgement does not fail
it. A text that a closed send gate holds (the identity of the contact is marked
changed and you verified it: reconfirm it) and a copy bound to another network
stay left, whatever the time of the next attempt. A new run of the command after the profile is reopened reads the same
numbers from the rows alone.

A copy that a node took and no device acknowledged in time is sealed again once,
or ends as failed, only after your own mailbox was read to empty, because the
acknowledgement may wait there. The new copy never goes on the session of the first
one: while that session is still the current one, it starts a new session, so it also
reaches a person who deleted the contact or the message request. A queued copy that
`resend` tries again keeps its session and its bytes. A copy that was sealed again and
that no node took yet is also sent only after such a read. `resend` looks into that mailbox
but opens nothing in it, so no message is lost. While something in it is unread,
or the mailbox node does not answer, the copy stays as it is:
`waiting_for_inbox` in the log counts these copies, and standard error has the
line

```text
note: the acknowledgement of a sent message may wait in the inbox; run `receive` until it finds no message, then `resend` again
```

`receive` ends after one message, so repeat it until it ends at its time limit
with no message, then run `resend`. A copy waits for
the mailbox of its own network and for no other one, whether it went to the mailbox of
the contact or through an intro node. The same line appears when the mailbox node
does not answer; `receive` does not help there. It also appears for a copy of another
network than the one of the command: run `receive` and `resend` with that `--network`.
The exit code does not change.

```sh
printf '%s\n' "$PASSWORD" | ./dev cargo run -q -p pigeon-cli -- resend --profile alice.db --node "$NODE" --network 7075626c6963 --to bob.card
```

## `add-contact`

Adds the contact that a contact card or a full username names, stores it (a new
contact as **unverified**), and prints its trust state and the safety number to
compare with that person.

| Flag | Required | Default | What it does |
| --- | --- | --- | --- |
| `--profile <path>` | yes | none | The profile database of this device; it must exist (made by `create-identity` or `recover`) and opens with the password alone (see [The profile](#the-profile)). |
| `--password-file <path>` | no | standard input | Read the profile password from the first line of this file instead of from standard input. |
| `--card <path>` | this or `--username` | none | The contact card of the contact, as `receive` of the contact writes it. At most one card's worth of the file is read. |
| `--username <name#tag>` | this or `--card` | none | The full username of the contact, for example `alice#0123-4567-89AB-CDEF`: the name, `#` and the 16 characters of the tag. Quote it, because a shell can read `#` as a comment. It needs `--node`. |
| `--node <multiaddr>` | with `--username` | none | The node to look the username up at: a multiaddr ending in `/p2p/<peer-id>`. It is refused with `--card`, because a card names its own nodes. |
| `--network <hex>` | no | `7075626c6963` | The network to ask the nodes in, as the hexadecimal of its id (1 to 255 bytes); without the flag, the public one. The command asks in this network and in no other one. In a private network it proves your account to each node that it asks, so whoever runs that node learns who adds the contact. |

A card is what the person hands you; a full username is looked up at a node. The
name alone does not say who the person is: anyone can take the name `alice`, with
another tag. So compare the safety number in both cases, and get the username, tag
included, from the person and not from someone else. [`verify`](#verify) and
[`reconfirm`](#reconfirm) take a card, so ask the person for one before you compare.

With `--username` the command asks `--node` for the account that holds the
username, then asks the same node for the records of that account and checks
them as for a card. Each way a lookup fails has a text of its own; the exit code
is 1 and nobody is added:

| What happened | Text on standard error |
| --- | --- |
| The node names no account with this username: nobody holds it there, the account withdrew it, or you are not in the network you named (a node does not tell you that the network is there) | `no account holds this username at the node; nobody was added. Check the name, the tag and the network, or ask the person for a contact card` |
| The node answered with a refusal, for example because it cannot read its records | `the node refused the lookup of the username; nobody was added`, then the refusal |
| The node cannot be reached or does not answer | `cannot reach the node to look up the username; nobody was added`, then the cause |
| More than one account holds the username | `more than one account holds this username; nobody was added. Ask the person for a contact card` |

Any other failure of the lookup has the text of its cause, for example `the node
answered with an unexpected message`.

Text that is no full username, such as a name without its tag, is a wrong
argument: the exit code is 2, no profile is opened and no node is asked.

The card is only a claim: its account id is not trusted because the card says
so. `add-contact` asks every intro node of the card that answers (at most four;
the first node of a card with two or more nodes keeps the mailbox and is not
asked) for the `IdentityDoc` and the `DeviceList` of the claimed account. It
stores the contact only when the account is the hash of the identity key of the
verified `IdentityDoc` and both records verify, signatures included, on at least
one node (a node whose records do not verify is skipped); a revocation
that only one of the nodes serves is kept. A card whose records do not verify, a
card of your own account and a card none of whose nodes answers store nothing and
print no number. The contact and its entry in the accepted correspondents (the
accounts you may send a write grant to, ADR 0021 section 2.5) are written in two
steps, the contact first: a failure in between leaves a contact that is not
accepted, and adding it again completes it. An account whose identity is marked
changed and that you had not accepted before is refused: the exit code is 1, the
reason says to compare its safety number and [`reconfirm`](#reconfirm) it, and it
is not accepted; when the mark is already in the profile, no node is asked. After
`reconfirm`, `add-contact` goes on. Adding a contact you already hold (for
example one whose first message arrived) keeps its records and its pinned
post-quantum key. The username of an add by username is kept as a label of the
contact. The nodes of a card that served the records are kept with the contact
too: another card replaces them, an add by username removes them, and the first
card of a contact you added by username gives it nodes. When an add changes the
kept nodes of a contact you already had, one of these lines on standard error says
so; a new contact has no such line:

```text
note: the nodes of the earlier card of this contact are no longer kept with it; add that card again to bring them back
note: the nodes of this card replaced the nodes of the earlier card of this contact; add the earlier card again to bring them back
note: this contact had no nodes of a card; the nodes of this card are now kept with it, and it is looked for through them
```

The messages that waited in its message request go to the local history; when one
was deleted because it came from a device the account has since removed, one line
on standard error says how many, as for [`send`](#send).

On success standard output has two lines:

```text
contact added: unverified
safety number: 12345 67890 12345 67890 12345 67890 12345 67890 12345 67890 12345 67890
```

The first line is the trust state the profile holds for the contact:
`unverified`, `verified`, `unverified, identity changed` or `verified, identity
changed`. A new contact is `unverified`; a contact you add again keeps the
state it had. The number is 60 digits in 12 groups of 5, the same on both
sides. Compare it with the contact over a channel you trust, such as a call,
then run [`verify`](#verify); the contact stays unverified until you do. The
number is computed once, after the contact is stored; it costs about a million
SHA-512 bytes, so the only other commands that compute one are `verify` and
`reconfirm`, once per run, from the keys the profile holds. `add-contact` sends
nothing to the contact: it fetches no prekey bundle and uses no one-time
prekey, writes to no mailbox and sends no grant (the grant goes with your next
`send`). The log says only `contact added`: no address, account id or card
byte.

```sh
printf '%s\n' "$PASSWORD" | ./dev cargo run -q -p pigeon-cli -- add-contact --profile alice.db --card bob.card
printf '%s\n' "$PASSWORD" | ./dev cargo run -q -p pigeon-cli -- add-contact --profile alice.db --username 'bob#0123-4567-89AB-CDEF' --node "$NODE"
```

## `accept-invitation`

Keeps the admission token of a public invitation in the profile. A node that
registers mailboxes only for holders of a token (ADR 0021 section 2.3.1) hands
the operator an invitation; this command reads it and keeps its token for the
network and the node that issued it. The first registration of your mailbox at
that node then carries the token, once, and the profile deletes it when the node
accepts it or answers that its registration is closed. An invitation that has
expired is deleted unused. The command contacts no node and registers nothing.

| Flag | Required | Default | What it does |
| --- | --- | --- | --- |
| `--profile <path>` | yes | none | The profile database of this device; it must exist (made by `create-identity` or `recover`) and opens with the password alone (see [The profile](#the-profile)). |
| `--password-file <path>` | no | standard input | Read the profile password from the first line of this file instead of from standard input. |
| `--network <hex>` | yes | none | The network the invitation is for, as the hexadecimal of its id (1 to 255 bytes). |

The invitation is the last argument, `<PATH>`: the path of a file that holds
its text, or `-` to read it from standard input. The text holds the token, so it
is never an argument: a command line in which any argument, a flag value
included, contains `PIGEON://INVITE/` in any letter case is refused before it is
parsed, before the profile or any file is looked at, and no error repeats the
value. A path that does not name a readable file is refused without
repeating it too, so an invitation pasted without its prefix is not shown back.
With `-` and no `--password-file`, standard input is the password line and then
the invitation; with `--password-file`, all of standard input is the invitation.
At most 921 bytes are read, a line end included; a longer input is refused
without waiting for its end. The file is not checked for its mode: delete it
after the command says the invitation was accepted, because it still holds the
token. An invitation without a token, one that is expired and one that is not a
valid invitation are refused, and nothing is kept.

On success standard output has one line, `invitation accepted`, and for a file a
second one, `the file still holds the token: delete it`. The log says only
`invitation accepted`: no token, text, path or issuer address. The command keeps
one token per network and issuing node; accepting a second invitation of the
same pair replaces the first.

```sh
printf '%s\n' "$PASSWORD" | ./dev cargo run -q -p pigeon-cli -- accept-invitation --profile alice.db --network 7075626c6963 invitation.txt
```

## `end-network`

Ends the use of one network on this device: from then on this device reads and sends no message
there. No node is asked and no contact is told.

| Flag | Required | Default | What it does |
| --- | --- | --- | --- |
| `--profile <path>` | yes | none | The profile database of this device; it must exist (made by `create-identity` or `recover`) and opens with the password alone (see [The profile](#the-profile)). |
| `--password-file <path>` | no | standard input | Read the profile password from the first line of this file instead of from standard input. |
| `--network <hex>` | yes | none | The network whose use ends, as the hexadecimal of its id (1 to 255 bytes). |
| `--even-if-revocation-waits` | no | off | End it also while a removed device may still have access to the network. |

Standard input carries the password line (unless `--password-file` is given) and
nothing else. The texts for that network that were never sent are deleted, and the
copies that wait for a node or for an acknowledgement end. The contacts, the history
and every other network of this device stay. Standard output says what ended:

```text
network 66616d696c79: this device no longer uses it
unsent texts deleted: 0
copies of messages ended: 2
No node and no contact was told. Contacts may still write to this device there, and it does not read it. Other devices of this account are not changed.
```

When it was the last network, one more line says `This device now uses no network and
receives no messages.` A network that this device does not use is said to be so
(`this device does not use it; nothing was changed`), with exit code 0.

The command is refused with exit code 1, and changes nothing, while a device that you
removed may still have access to the network because no node there has taken the device
list yet (see [`revoke-device`](#revoke-device)). Run
[`publish-device-list`](#publish-device-list) with a node of that network first, or
repeat the command with `--even-if-revocation-waits`: the last line then says that the
removed device may still have access, and `devices` keeps showing it until
`publish-device-list` reached a node of that network. When the record of the networks
that wait cannot be read, the message says that it is not known whether a revocation
has reached the network. Run `publish-device-list` first and then repeat the command
with `--even-if-revocation-waits`.

`send`, `resend` and `receive` with that network stop from then on with `this device no
longer uses network <hex>. Run use-network to use it again.`

```sh
printf '%s\n' "$PASSWORD" | ./dev cargo run -q -p pigeon-cli -- end-network --profile alice.db --network 66616d696c79
```

## `use-network`

Uses a network again whose use [`end-network`](#end-network) ended on this device.
The same mailbox comes back with a new write permission; nothing that the end deleted
or ended comes back. No node is asked.

| Flag | Required | Default | What it does |
| --- | --- | --- | --- |
| `--profile <path>` | yes | none | The profile database of this device; it must exist (made by `create-identity` or `recover`) and opens with the password alone (see [The profile](#the-profile)). |
| `--password-file <path>` | no | standard input | Read the profile password from the first line of this file instead of from standard input. |
| `--network <hex>` | yes | none | The network to use again, as the hexadecimal of its id (1 to 255 bytes). |

Standard input carries the password line (unless `--password-file` is given) and
nothing else. Standard output says `network <hex>: this device uses it again. Run
receive to open its mailbox. Contacts are told after that.` Run [`receive`](#receive)
with that network next: it reads what contacts wrote meanwhile, as far as the node kept
it and this device still has the keys for it. A network whose use was not ended is said
to be so (`its use was not ended on this device; nothing was changed`), with exit code
0. A device that was removed from the account is refused.

```sh
printf '%s\n' "$PASSWORD" | ./dev cargo run -q -p pigeon-cli -- use-network --profile alice.db --network 66616d696c79
```

## `verify`

Records that you compared the safety number of a contact with that person and
that it matched. The number is typed on standard input, never given as an
argument.

| Flag | Required | Default | What it does |
| --- | --- | --- | --- |
| `--profile <path>` | yes | none | The profile database of this device; it must exist (made by `create-identity` or `recover`) and opens with the password alone (see [The profile](#the-profile)). |
| `--password-file <path>` | no | standard input | Read the profile password from the first line of this file instead of from standard input. |
| `--card <path>` | yes | none | The contact card of the contact. Only the account it names is read; the contact must be one the profile holds (added with `add-contact`, or a sender whose first message it stored). No node is asked. |

Standard input is the password line (unless `--password-file` is given), then
one line with the number: the 60 digits, with or without the spaces between the
groups. One line end, LF or CRLF, may follow it, and nothing else: a second
line, a line over 256 bytes or bytes that are not text are refused. Standard
input must be a pipe or a file: a terminal is refused, because it would show
the number as it is typed. The number is never printed and never logged, and a
refusal does not repeat it.

The contact is looked up first: a card of an account the profile holds no
contact of is refused with `add it first with add-contact`, before the number
line is read. The number is computed from the identity keys the profile holds
for you and for the contact, never from the card, and compared with what you
typed. If it differs, nothing is recorded and the command exits with code 1.
If it matches, standard output says `contact verified: account <hex>`, with the
account of the contact as lowercase hexadecimal, so a card of another contact
shows.

A verified contact stays verified when its identity changes: the change is
marked, and `send` then refuses to send to it until you run
[`reconfirm`](#reconfirm). `verify` of a contact marked changed is refused and
names `reconfirm`.

```sh
printf '%s\n%s\n' "$PASSWORD" "$NUMBER" | ./dev cargo run -q -p pigeon-cli -- verify --profile alice.db --card bob.card
```

## `reconfirm`

Accepts the changed identity of a contact once you compared the safety number
again. Only for a contact whose identity is marked changed.

| Flag | Required | Default | What it does |
| --- | --- | --- | --- |
| `--profile <path>` | yes | none | The profile database of this device; it must exist (made by `create-identity` or `recover`) and opens with the password alone (see [The profile](#the-profile)). |
| `--password-file <path>` | no | standard input | Read the profile password from the first line of this file instead of from standard input. |
| `--card <path>` | yes | none | The contact card of the contact, read as for `verify`. |

Standard input is read as for `verify`. An identity is marked changed when a
record signed by the contact's identity key carries another post-quantum key
than the one the profile pinned. The safety number covers the identity key and
not that post-quantum key, so it does not change: the number you compare is the
one shown before. Compare it with the contact over a channel you trust and ask
whether they changed their keys. If the number matches, the contact is
verified, the mark is cleared and the changed key is accepted, so the same key
is not marked again; standard output says `contact reconfirmed: account <hex>`
and that the identity key material changed and the safety number did not. A
number that differs keeps the mark and records nothing. `reconfirm` of a
contact that is not marked changed is refused. The contact does not have to be
one you accepted: this is how you go on after `send` or `add-contact` refused an
account whose identity changed before you accepted it.

```sh
printf '%s\n%s\n' "$PASSWORD" "$NUMBER" | ./dev cargo run -q -p pigeon-cli -- reconfirm --profile alice.db --card bob.card
```

## The local history

Every text that `send` accepts and every text that `receive` hands out is also
written to the local history of the profile: one conversation per contact, kept
on this device inside the encrypted profile and nowhere else. The command line
has no command that shows it; it is bounded, and two commands bound it further
([`delete-history`](#delete-history) and [`history-retention`](#history-retention)).

The history is bounded in charged bytes, not in rows: a row is charged the length
of its stored value plus 1 024 bytes. One conversation may hold 32 MiB and the
whole history 64 MiB. A bound never deletes anything to make room. A `send` that
would pass a bound is refused (see [`send`](#send)); a text that `receive`
hands out when the history is full is shown once, not stored, and logged without
its text. A message received twice, or a copy sealed again under a fresh seal, is
shown once, by its message id.

To make room, `delete-history` deletes the whole conversation with one contact
and frees all of its room, in the whole history too. `history-retention` deletes
the oldest rows of every conversation and keeps the newest ones, so it frees room
only in a conversation that holds more rows than its count: a conversation that
fills its bound with fewer rows than the count (a few very long texts) gets no
room from it.

## `delete-history`

Deletes the whole local chat history with one contact: its messages, and the
queued copies that carry their texts. Nothing is sent and no node is asked. The
contact, its trust state and the other conversations stay, and so does the
retention setting. It cannot be undone.

| Flag | Required | Default | What it does |
| --- | --- | --- | --- |
| `--profile <path>` | yes | none | The profile database of this device; it must exist (made by `create-identity` or `recover`) and opens with the password alone (see [The profile](#the-profile)). |
| `--password-file <path>` | no | standard input | Read the profile password from the first line of this file instead of from standard input. |
| `--to <path>` | yes | none | The contact card of the contact whose conversation is deleted. Only the account it names is read, and the contact must be one the profile holds, as for `verify`; a card of an account the profile holds no contact of is refused and nothing is deleted. |

Standard input carries the password line (unless `--password-file` is given)
and nothing else. On success standard output says `history deleted: account
<hex>`, with the account as lowercase hexadecimal; a conversation that was empty
is deleted all the same. The command exits with code 1 for a card that cannot be
read or whose account is no contact of the profile, and for a profile that cannot
be opened.

```sh
printf '%s\n' "$PASSWORD" | ./dev cargo run -q -p pigeon-cli -- delete-history --profile alice.db --to bob.card
```

## `history-retention`

Keeps only the newest rows of every conversation, or keeps all of them again.
Retention is off until you turn it on. Nothing is sent and no node is asked.

| Flag | Required | Default | What it does |
| --- | --- | --- | --- |
| `--profile <path>` | yes | none | The profile database of this device; it must exist (made by `create-identity` or `recover`) and opens with the password alone (see [The profile](#the-profile)). |
| `--password-file <path>` | no | standard input | Read the profile password from the first line of this file instead of from standard input. |
| `--keep <rows>` | one of `--keep`, `--off` | none | Keep the newest `<rows>` rows of each conversation, from 100 to 100000. A count outside that range is refused with exit code 2; it is never rounded. |
| `--off` | one of `--keep`, `--off` | none | Keep every row again. Rows that were deleted do not come back. |

Standard input carries the password line (unless `--password-file` is given)
and nothing else. Standard output says `history retention: the newest <rows>
rows of each conversation are kept` or `history retention: off, every row is
kept`. Turning retention on, or lowering the count, deletes the older rows before
the command returns; a higher count and `--off` delete nothing. Afterwards the
older rows are deleted again while `receive` runs, after its first round and then
once a day. A conversation with a copy that may still go out is left alone until that
copy is settled, and the rows from the oldest text that no acknowledgement answered
yet stay too.

```sh
printf '%s\n' "$PASSWORD" | ./dev cargo run -q -p pigeon-cli -- history-retention --profile alice.db --keep 5000
```

## `devices`

Lists the devices of your account, one line per device key (flow F07). It reads
the device list this profile holds and the keys it was shown as revoked; it
contacts no node and signs nothing.

| Flag | Required | Default | What it does |
| --- | --- | --- | --- |
| `--profile <path>` | yes | none | The profile database of this device; it must exist (made by `create-identity` or `recover`) and opens with the password alone (see [The profile](#the-profile)). |
| `--password-file <path>` | no | standard input | Read the profile password from the first line of this file instead of from standard input. |

Standard input carries the password line (unless `--password-file` is given); on
a terminal the password is typed without echo. Standard output gets one line per
key: `device <id>  fingerprint <XXXX-XXXX-XXXX-XXXX>  <state>`, with
`  (this device)` after the state on the row of this device. The state is
`active` (the key that holds the id), `standby` (listed, but a larger key holds
the id), `revoked`, or `removed` (this device's own key is revoked). The
fingerprint is the one form in which a key is shown: compare it on the other
device, never type it back. Keys that only a list you were shown revokes appear
as `revoked`.

After the rows, one line per network in which the rotation of your mailbox is
not finished: `mailbox rotation not finished in network <network>: it continues
at the next receive`, with the network as the hexadecimal of its id, the
form in which `receive` takes the network. Revoking a device starts that rotation (a new write key
for your mailbox, at a time drawn between one and 48 hours later), and
`receive` is the command that runs it; `devices` only reads the profile, so
listing starts nothing and moves no deadline. The line names the network and
nothing else: no key, no mailbox id, no time. A profile with no unfinished
rotation prints no such line, and neither does a device that was removed from
the account, which rotates nothing.

Then one line per network of your account that does not know the newest revocation of a
device yet, `revocation not known in network <network>:`, with the command that goes on
there (see [`revoke-device`](#revoke-device)). Until a node of that network has the list,
the revoked device can still read there who is in the network, and contacts there can
still send it messages.

```sh
printf '%s\n' "$PASSWORD" | ./dev cargo run -q -p pigeon-cli -- devices --profile alice.db
```

## `contact-devices`

Shows how many devices a contact removed from its account and how many it added since
you last marked that line as seen, and marks one line as seen. Messages of a removed
device are no longer accepted from the moment the line exists. What you send to the
contact is encrypted to an added device too. The line does not say who added it: a new
phone and somebody who holds the recovery seed of the contact look the same. The devices
in the first list of a contact that this device sees are not counted. The command asks
no node and sends nothing: the contact does not learn that you looked.

| Flag | Required | Default | What it does |
| --- | --- | --- | --- |
| `--profile <path>` | yes | none | The profile database of this device; it must exist (made by `create-identity` or `recover`) and opens with the password alone (see [The profile](#the-profile)). |
| `--password-file <path>` | no | standard input | Read the profile password from the first line of this file instead of from standard input. |
| `--account <hex>` | yes | none | The account id of the contact, 64 hexadecimal digits, as [`receive`](#receive) prints it. An account the profile holds no contact of is refused. |
| `--got-it <kind>` | no | none | You saw the line of this kind: end it. `removed` or `added`. Needs `--count`. |
| `--count <n>` | no | none | The number the line was printed with. Needs `--got-it`. |

Without `--got-it`, standard output gets at most one line for each kind, or `no device
change to see`:

```text
contact-device notice: account <hex>: 2 devices removed. To mark it as seen: pigeon-cli contact-devices --profile <PROFILE> --account <hex> --got-it removed --count 2
contact-device notice: account <hex>: 1 device added. To mark it as seen: pigeon-cli contact-devices --profile <PROFILE> --account <hex> --got-it added --count 1
```

With `--got-it removed --count 2` that line ends, standard output says `seen: 2 devices
removed`, and the line of the added devices stays. The number must be the one the line
has now. When another device was removed, or added, after you read the line of that
kind, the command fails with exit code 1, says the number of now and changes nothing, so
a change that came after the line you read does not end with it. Give the number of the
line you just read: after you end a line, a later one can have the same number. It fails
in the same way when there is no line.

```sh
printf '%s\n' "$PASSWORD" | ./dev cargo run -q -p pigeon-cli -- contact-devices --profile bob.db --account "$ACCOUNT"
```

## `revoke-device`

Revokes one device of your account by its id (flow F07). It asks first, then for
the password again, and only then signs and publishes the new device list. Use
it when a device is lost, or when `answer-change` with `not-mine` shows a device
you do not know.

| Flag | Required | Default | What it does |
| --- | --- | --- | --- |
| `--profile <path>` | yes | none | The profile database of this device; it must exist (made by `create-identity` or `recover`) and opens with the password alone (see [The profile](#the-profile)). |
| `--password-file <path>` | no | standard input | Read the password that opens the profile from the first line of this file. It only opens the profile: it never confirms a revocation. |
| `--node <address>` | yes | none | A node that holds the account's records: a multiaddr ending in `/p2p/<peer-id>`. The new device list is published there. |
| `--device <id>` | yes | none | The device id, 1 to 127, of the row `devices` shows. The id alone names the device; there is no fingerprint or key argument. |

Standard input is, in this order: the password line that opens the profile
(unless `--password-file` is given), the answer, and the password again. On a
terminal the passwords are typed without echo, and a terminal that cannot hide
what is typed is refused. Before anything is asked, the id is checked against the
lists this device holds: an id with no active key, a standby device naming an
id that is not its own, and a removed device are refused with exit code 1 and
nothing signed. Then standard error shows the question: the row (id, the full
fingerprint, and `(this device)` on this device's own row) and any other key
that would take the id. Check that fingerprint on the `devices` row of the device
you mean. The question says what a revocation does not do: a contact that has not
seen the new device list yet still accepts the messages of the revoked device, and
until a node of a network takes the new device list, that device can still read there
who is in the network, and contacts there can still send it messages. Another node that
served this account before can still show the device until nodes copy lists between each
other. To update a node now, run
[`publish-device-list`](#publish-device-list), once for each node and network. The
answer must be exactly `yes` (at most 64 bytes); anything else, the end of input
included, stops with exit code 1, nothing signed and no password read. The
password of the revocation is read after the answer and is never an argument or
a variable of the environment; a wrong one signs nothing. A key store that cannot
answer when the password is checked, or that lost the key, signs nothing either and
is never told as a wrong password: the retry or restore line of
[The profile](#the-profile) follows.

Standard output says `device <id> revoked: list version <v>`, or `device <id> was
already revoked: list version <v>` when the node already served a list that revokes
it and nothing is left to sign: no key of an unfinished linking waits for its
revocation, the served list holds every device this device knows, and the list
this device kept is the served one or older. Otherwise the command signs the
list that joins them and says `device <id> revoked`.

The new list goes to the node of `--node` once in each network of your account: the
public one and those of your identity document. The command reads the newest document at that
node first, because another device of yours may have joined a network. When the node does not
give it, the device is revoked in the networks that this device knows, and standard error says
that the networks of the account could not be checked. Run [`receive`](#receive) in the public
network later: it reads the document. When you ended the use of the public network on this
device, run [`use-network`](#use-network) for it first. Standard error names each network that
did not take it, as the hexadecimal of its id, and what goes on there:

- `waiting`: [`receive`](#receive) with that network sends the list again while it runs. No
  other command tries it again by itself, and nothing is signed for it. When `receive`
  cannot open an inbox in that network, run [`publish-device-list`](#publish-device-list)
  for it.
- `needs your password`: the network needs a newly signed list. Run
  [`publish-device-list`](#publish-device-list) for that network. When the line stays, run
  it once for every network of the account: the revocation can be in the list of another
  network. After a restart a network whose node refused the list shows as `waiting` until
  the next `receive` there.
- `this device no longer uses it`: the use of the network ended on this device (see
  [`end-network`](#end-network)), so `receive` opens no inbox there. Run
  [`publish-device-list`](#publish-device-list) with a node of that network. After
  [`use-network`](#use-network) the network shows as `waiting` again.
- `waiting for another device of the account`: this device is on standby and
  sends nothing. Open another device of your account, which learns the
  revocation and tells the network.

The names stay in the profile, also after a restart: `devices`, `receive` and
`publish-device-list` show them until a node of the network has the list. When you revoke
this device, it sends nothing afterwards: open another device of your account, which
learns the revocation and tells the networks that were named.

Revoking this device's own id removes this device: its row then reads
`removed`, it signs and sends nothing for the account and keeps its data, and
standard error says so. If the node cannot be reached, nothing was signed. If the
publication fails after the password was accepted, the message says whether the
revocation is kept on this device. When it is kept, `devices` shows the key
revoked, and nodes and contacts learn it only when a list that revokes it
reaches them: for another device, run
[`publish-device-list`](#publish-device-list) to publish it; for this device's
own key, this device now signs and sends nothing for the account, so revoke the
device from another device of the account, or, when no other device is active,
recover the account on another device with the recovery seed and revoke it
there. When nothing was kept, the message says so and `revoke-device` is run
again. The next list that another command of this device signs behind the
password also carries the kept revocation.

```sh
printf '%s\nyes\n%s\n' "$PASSWORD" "$PASSWORD" | ./dev cargo run -q -p pigeon-cli -- revoke-device --profile alice.db --node "$NODE" --device 2
```

## `resend-first-publication`

Sends again the first records that `create-identity` signed and kept and that no
node confirmed. Use it when `create-identity` ended after it had signed the
records (the node could not be reached for the send, did not answer or refused a
record) and when another command stops with a message that names it. A profile in
that state is one whose records are signed and kept but that no node confirmed,
so the commands that talk to a node (`send`, `resend`, `receive`, `add-contact`,
`approve-link`, `revoke-device`, `publish-device-list`, `list-networks`,
`join-network`) refuse it before any
connection, with exit code 1 and nothing sent. The commands that only read or
change the profile (`unlock`, `change-password`, `devices`, `answer-change`,
`delete-history`, `history-retention`, `verify`, `reconfirm`, `accept-invitation`,
`contact-devices`, `end-network`, `use-network`) open it, and print one line on
standard error that says the first records are not
confirmed and names `resend-first-publication`. A profile that never kept its
first records (`create-identity` stopped before that, for example because the
node could not be reached, so, as far as this profile knows, no node holds this
account) is treated the same way: the commands that talk to a node refuse it,
and the others open it and print a line, and the message says to make an
identity with `create-identity` on another `--profile` path.

| Flag | Required | Default | What it does |
| --- | --- | --- | --- |
| `--profile <path>` | yes | none | The profile database of this device; it must exist and opens with the password alone (see [The profile](#the-profile)). |
| `--password-file <path>` | no | standard input | Read the password that opens the profile from the first line of this file. It only opens the profile. |
| `--node <address>` | no | the address of the first publication | Another address of the node the first records are signed for: a multiaddr ending in `/p2p/<peer-id>` of that node. Another node is refused. |

Standard input is the password line that opens the profile (unless
`--password-file` is given), as for `send`. The command signs nothing, reads no
seed and asks for no second password: the same signed bytes that were kept go to
the node they are signed for, on one connection, and only after the profile has
checked that they are its own, that the private keys of the one-time prekeys
are still held and that the address names the node of the records. A node that
answers another peer id, an address of another node and kept records that do not
match the profile are refused with exit code 1 before any request. Whatever the
node answers, nothing is signed again: the profile stays unconfirmed and the
command can be run again. A profile whose first records a node confirmed
already, and a profile that never signed them, get a message of their own, exit
code 1 and no request.

Standard output says `account-id <hex>` once the node served the records back
and the profile is confirmed.

```sh
printf '%s\n' "$PASSWORD" | ./dev cargo run -q -p pigeon-cli -- resend-first-publication --profile alice.db
```

## `publish-device-list`

Publishes the device list kept on this device when no node serves it yet (flow
F07). Use it when `revoke-device` says that a revocation is kept on this device
and that no node confirmed it. It revokes no device that this device has not
revoked already, except the key of an unfinished linking, so it asks no question;
the password is the gate. When the node already serves the kept list, and no key
of an unfinished linking waits for its revocation, it signs nothing.

Use it also after a revocation that went well, for every other node that served your
account before: `revoke-device` gives the new device list to the node of its own command,
in each network of the account that this device knows, and another node can still show the
revoked device until nodes copy lists between each other. Run `publish-device-list` once for each node and
network to update a node now. A line `revocation not known in network <hex>` ends for the
network of the command when its node took the list or already serves one with every
revocation; standard error then shows the lines of the other networks that are left.

| Flag | Required | Default | What it does |
| --- | --- | --- | --- |
| `--profile <path>` | yes | none | The profile database of this device; it must exist (made by `create-identity` or `recover`) and opens with the password alone (see [The profile](#the-profile)). |
| `--password-file <path>` | no | standard input | Read the password that opens the profile from the first line of this file. It only opens the profile: it never confirms the publication. |
| `--node <address>` | yes | none | A node that holds the account's records: a multiaddr ending in `/p2p/<peer-id>`. The device list is published there. |
| `--network <hex>` | yes | none | The network to publish in, as the hexadecimal of its id: the list goes to no other one. In a private network the command first proves your account to the node. The public network is `7075626c6963`. |

Standard input is, in this order: the password line that opens the profile
(unless `--password-file` is given), and the password again. On a terminal the
passwords are typed without echo, and a terminal that cannot hide what is typed
is refused. A removed device and a standby device are refused with exit code 1
before any password is read, as far as this device knows: a removed device signs
and sends nothing for the account. A device that only the node's list puts on
standby or removes is refused after the password, with nothing signed. Standard
error then says what the command does, and the password is
read after it, fresh, and is never an argument or a variable of the
environment; a wrong one signs nothing, and so does a key store that cannot answer
when the password is checked, or that lost the key, which is never told as a wrong
password. The command fetches the list the node
serves and joins it with the list kept on this device. When they differ, when
the key of an unfinished linking still waits for its revocation, or when the
node serves an older list than the kept one or another list of the same version,
it signs the join above every version it has seen and publishes it, with every
revocation made here and every device the lists hold.

Standard output says `device list published: list version <v>`, or `the node
already serves the device list kept here: list version <v>; nothing was signed`.
If the node cannot be reached, nothing was signed. If the publication fails
after the password was accepted, the message says whether the list is kept on
this device: when it is, run the command again; when nothing was kept, run it
again as well.

```sh
printf '%s\n%s\n' "$PASSWORD" "$PASSWORD" | ./dev cargo run -q -p pigeon-cli -- publish-device-list --profile alice.db --node "$NODE" --network 7075626c6963
```

## `node-id`

Connects to a node typed as a name and a port and prints the node ID that the
handshake of the connection proved. It is for the operator of a node who knows
where another node is but not its ID, and has to give `pigeon-node` a
peer address, which must end in that ID (the node setting `PIGEON_PEERS` and its flag are in
[the node guide](node.md#finding-the-id-of-another-node)).

```sh
pigeon-cli node-id node.example.org:2049
```

The one argument is `<name>:<port>`: the name is ASCII letters, digits, hyphens
and dots (at most 253 characters), or an IPv4 address; the port is 1 to 65535;
nothing else is accepted, so a look-alike name written with another alphabet, an
address with a path, a scheme or an ID, and a bare name are refused with exit
code 2 and the reason on standard error, before any network is touched. A name
that resolves to an address no node can be at (the unspecified address, a
multicast address, the IPv4 broadcast address) is refused too. The command has
no option of its own: it opens no profile and reads no password.

It looks the name up and connects under the connection time limit of the client.
The ID it prints is the one that the authenticated handshake of that connection
proved, and nothing else gives it. On success it prints three lines on standard
output and exits 0:

- `address <multiaddr>`: the address that connected, `/ip4/<address>/tcp/<port>/p2p/<ID>` (or
  `/ip6/...`), the form that a node peer takes. For a name it is the IP address that the
  name resolved to at that moment, never the name: a node dials IP addresses only. If
  the node moves, run the command again;
- `short-id <characters>`: the last 16 characters of the ID, to compare;
- a line that says: Compare the short ID with the owner of the node over a
  channel you trust before pasting the address into the peer setting of your node, and that nothing
  was saved and no peer was added.

The command never writes the ID into a file and never adds a peer: only you, by
pasting the address into the settings of your node, do. A name proves nothing on
its own, so whoever answers the lookup (a café network, a hijacked domain) is
reached as the node. If you paste what you did not compare, you list that
machine as your peer. A node that cannot be reached, or that fails the handshake,
exits 1 with the cause.

## `list-networks`

Lists the networks of your account and says which of them one node serves to you.

| Flag | Required | Default | What it does |
| --- | --- | --- | --- |
| `--profile <path>` | yes | none | The profile database of this device; it must exist (made by `create-identity` or `recover`) and opens with the password alone (see [The profile](#the-profile)). |
| `--password-file <path>` | no | standard input | Read the password that opens the profile from the first line of this file. |
| `--node <address>` | yes | none | The node to ask: a multiaddr ending in `/p2p/<peer-id>`. The command proves your account to it, so that node learns your account id. |

Standard output has one line for each network of the account:

- `network=<hex> status=available`: the node serves this network to your account.
- `network=<hex> status=not-available-from-this-node reach=<address>[,<address>...]`: it does
  not. `reach=` names the nodes of that network that this device knows, from the invitations
  you accepted and from `join-network`, the newest first. It is left out when this device
  knows no other node.
- `network=<hex> status=not-known`: the node did not answer, or it said that its list is not
  complete. The network may be there: ask again later.

The networks and the addresses come from this device, never from the node. A network that only
the node names is not shown. A network whose use you ended on this device (see
[`end-network`](#end-network)) is listed like any other: the line says what the node serves to
your account, not what this device uses. A node says nothing about a private network that does
not list you as a member, so `not-available-from-this-node` does not tell you whether the node
serves that network to others. A node that cannot be reached is no error: every line then says
`not-known`, and the command exits 0.

```sh
printf '%s\n' "$PASSWORD" | ./dev cargo run -q -p pigeon-cli -- list-networks --profile alice.db --node "$NODE"
```

## `join-network`

Adds a private network to your account and makes the file with which the owner of a node of
that network lets you in.

| Flag | Required | Default | What it does |
| --- | --- | --- | --- |
| `--profile <path>` | yes | none | The profile database of this device; it must exist (made by `create-identity` or `recover`) and opens with the password alone (see [The profile](#the-profile)). |
| `--password-file <path>` | no | standard input | Read the password that opens the profile from the first line of this file. |
| `--node <address>` | yes | none | A node of the network to join: a multiaddr ending in `/p2p/<peer-id>`. The command connects to it to check that the address is right, tells it nothing when your account has another node, and keeps it as a way to reach the network. |
| `--network <hex>` | yes | none | The network to join, as the hexadecimal of its id. The public network is refused: every account is in it. |
| `--member-file <path>` | yes | none | Where to write the file for the owner of the node. It holds public data only. A file that is there is replaced; a file of the profile is refused. |

The command signs the next identity document of your account, with the network in it, and
publishes it at the node of your account in the public network. **The name of the private
network is public from then on**: anyone who can fetch your identity document reads it there.
Then the command writes the document and your device list to `--member-file` and prints
three lines: `account-id <hex>`, `device-list-version <number>` and `active-devices <number>`.

Give the file to the owner of the node, who runs `pigeon-node network-member add` with it
([the node guide](node.md#the-members-of-a-private-network)). Send the three lines over another
way that you both trust: `network-member add` prints the same numbers, and the owner compares
them. The file does not say who made it, and an older file of yours would let a device in
that you revoked. Until the owner added you,
`list-networks` says `not-available-from-this-node` for that network. When you ended the use of
that network on this device, the command makes the file and this device still does not use the
network: run [`use-network`](#use-network).

Run the command again as it was when it fails, or when you need a new file, for example after
you linked or revoked a device. It signs a document only when the newest one does not list the
network yet. When another device of the account published at the same moment, the node refuses
the document as older; run the command again. Another device of your account knows the network
once it has read the new document from the node of your account. The nodes of your other
private networks keep the older document until their owners add a new file. When the command
says that the device list of this device is not the newest, finish the revocation first
(`devices` shows what is left), then join again. A device that was removed from the account signs
nothing.

```sh
printf '%s\n' "$PASSWORD" | ./dev cargo run -q -p pigeon-cli -- join-network --profile alice.db --node "$NODE" --network 0a1b --member-file alice.member
```

## `link-device`

Links this device to an account you already have (flow F06): run it on the new
device, then [`approve-link`](#approve-link) on a device of the account. The new
device shows a linking code and its check code, the existing device shows the
check code it computed from what it fetched, you compare the two, and then both
devices show the account number and you compare it once more. The profile is
written only once the account lists this device.

Linking runs through the public network only.

| Flag | Required | Default | What it does |
| --- | --- | --- | --- |
| `--profile <path>` | yes | none | The profile database this device makes once the account lists it; it must not exist yet. Nothing is written before the listing. |
| `--password-file <path>` | no | standard input | Read the password of the new profile from the first line of this file instead of from standard input. The file must be readable and writable only by its owner (mode `600` on Unix); Windows builds refuse to start for now; on macOS a file whose access list (extended ACL) may give access to others, or cannot be read, is refused: use a file in a private folder of your own, or ask the administrator of this computer. |
| `--node <address>` | yes | none | The node that keeps the invitation and this device's mailbox, and takes the reply to the existing device: a multiaddr ending in `/p2p/<peer-id>`. Give `approve-link` the same node. |
| `--password-only` | no | off | As for `create-identity`: when the system key store is there but cannot answer now, make the profile with the password alone instead of stopping. |

Standard input is, in this order: the password of the new profile (unless
`--password-file` is given; on a terminal it is asked twice, without echo), and
later the answer to the account number. The path and the password are checked
before anything is published. Then standard error says `Linking code (valid for
2 minutes, for one device):`, standard output gets the code (one line that
starts with `PSW1`), and standard error shows `Check code: XXXX XXXX XXXX XXXX`,
where to paste the code, the warning that linking sends the account's recovery
seed to this device, and `Press Ctrl-C to cancel and withdraw the code`. If the
node loses the invitation, a new code and check code are shown. A code that
nobody uses ends after its 2 minutes and one minute of grace.

When an existing device sent its account, standard error shows `Account number:
XXXX XXXX XXXX XXXX` and asks you to compare all four groups with the account
number on the existing device. Type `yes` only if they are the same: any other
answer, the end of input included, tells the existing device that the numbers
differ, wipes everything received and writes nothing. Without an answer within
10 minutes the same happens. After the yes the device waits up to 12 minutes
for the existing device to list it; then it writes its profile, publishes its
keys and prints `linked: this device is device <id> of the account, fingerprint
XXXX-XXXX-XXXX-XXXX` on standard output. The fingerprint is for later
recognition, on the `devices` row of this device; nobody types it. When some write
grants of the account did not fit the transfer, standard error says how many:
this version does not send them, and this device reaches each of those contacts
by a first message, whose answer gives the grant again.

Ctrl-C while the code is shown withdraws it at the node; later, it wipes
everything received. Either way nothing is written and the command exits 1.
The last line says whether the code still works:

- The node confirmed the withdraw: `cancelled: nothing was received; the code no
  longer works (at the latest when its 2 minutes end)`.
- The node did not confirm it (it was gone or did not answer): `cancelled:
  nothing was received; the node did not confirm that the code was withdrawn, so
  it may still work until its 2 minutes end`. Any other end of the code phase
  that the node did not confirm (a failed read of the invitation, a closed
  standard output) opens with `the node did not confirm that the code was
  withdrawn, so it may still work until its 2 minutes end`, without the words
  `cancelled: nothing was received;`, and the cause of that end follows it.

What you do when the code may still work: do not approve it on any device and
give it to nobody until its 2 minutes are over; then it works no more, and you
run `link-device` again for a new code.

On a terminal, with the password of the new profile in an owner-only file:

```sh
./dev cargo run -q -p pigeon-cli -- link-device --profile phone.db --node "$NODE" --password-file phone-password.txt
```

Type `yes` only once the two `Account number:` lines match; a script writes it
only after it compared them, never ahead of the question.

## `approve-link`

Sends your account to a new device that runs [`link-device`](#link-device), on a
device of the account (flow F06). It reads the code, shows the check code, asks
for the password, sends the account (recovery seed included), then asks you to
compare the account number and lists the new device in a new device list.

The new device list is published in the public network only. For a private network, run
[`publish-device-list`](#publish-device-list) with a node of it.

| Flag | Required | Default | What it does |
| --- | --- | --- | --- |
| `--profile <path>` | yes | none | The profile database of this device; it must exist (made by `create-identity` or `recover`) and opens with the password alone (see [The profile](#the-profile)). |
| `--password-file <path>` | no | standard input | Read the password that opens the profile from the first line of this file. The file must be readable and writable only by its owner (mode `600` on Unix); Windows builds refuse to start for now; on macOS a file whose access list (extended ACL) may give access to others, or cannot be read, is refused: use a file in a private folder of your own, or ask the administrator of this computer. It only opens the profile: it never confirms the send. |
| `--node <address>` | yes | none | The node that keeps this device's own mailbox, where the new device replies, and takes the new device list: a multiaddr ending in `/p2p/<peer-id>`. The node the new device was given. |
| `--network <hex>` | yes | none | The network of this device's own mailbox, as the hexadecimal of its id (1 to 255 bytes). Its write grant goes to the new device, which replies into it. Linking runs through the public network only for now, so give `7075626c6963`: with another one the command stops before it reads the code, and nothing is sent. |

Standard input is, in this order: the password that opens the profile (unless
`--password-file` is given), the linking code, the answer to the check code,
the password again, and the answer to the account number. On a terminal the
passwords are typed without echo, and a terminal that cannot hide what is typed
is refused. The code is one line of at most 1 024 bytes; a code that is not
valid, has expired or was withdrawn is refused with exit code 1, nothing sent
and no password read, and the message never repeats any of it. Before the code
is read, standard error says: `Never paste a code someone sent you: paste only
the code that your own new device shows now.`

Then standard error asks `Send your account to this device?` with `Check code:
XXXX XXXX XXXX XXXX`, the check code of what the node served for that code, and
the warning that the recovery seed goes with the account. Type `yes` only if the
new device shows the same check code in all four groups; anything else stops
with exit code 1, nothing sent and no password read. The password is read after
that answer, fresh, and never from `--password-file` or from an argument or the
environment; a wrong one sends nothing. Only then is the account sent. Standard
error says `Account sent to the new device.`, how many contacts were not carried
(accept each of them again on the new device) and how many write grants did not
fit (this version does not send them; the new device reaches each of those
contacts by a first message, whose answer gives the grant again).

Then standard error shows `Account number: XXXX XXXX XXXX XXXX`, this account's
number, to compare with the new device: type `yes` only if they are the same.
After the yes the command waits for the new device's answer and lists it, and
standard output says `device <id> linked: fingerprint XXXX-XXXX-XXXX-XXXX,
device list version <v>`. The new device shows the same fingerprint on its own
`devices` row. A linking that ends after the send (another answer, no answer
within 10 minutes of the send, the new device saying the numbers differ, or
Ctrl-C) lists nothing, and the message says that the recovery seed was already
sent: if that device is not yours, follow SE-01 and make a new account. While it
waits, this command reads this device's own mailbox for the reply of the new
device only: an ordinary message that arrives then stays at the node, unread and
unconfirmed, and the next `receive` shows it. A node returns at most 64 blobs,
or about 1 MiB, of the oldest ones, and only a confirm moves on to the next
page. If that read comes back full and none of its blobs is the reply, the
command stops at once, nothing removed or lost, with a line that says to run
`receive` and then link again.

On a terminal, with the opening password in an owner-only file:

```sh
./dev cargo run -q -p pigeon-cli -- approve-link --profile alice.db --node "$NODE" --network 7075626c6963 --password-file alice-password.txt
```

Paste the code, then type `yes` only once the check code matches the one the new
device shows, then the password that confirms the send, then `yes` only once the
account numbers match. A script writes each `yes` only after it compared the
lines on both devices, never ahead of the question.

## `forget-key-store-attempts`

Forgets the key store set-up attempts of a profile path whose key store can no
longer answer for them (spec section 3.15.7, "Remove anyway"). Use it when a
profile cannot be removed, or a new set-up fails, because the list
`<profile>.t1-attempts` is full of names that a key store that is gone for good
can never remove (see [Key store set-ups that never finished](#key-store-set-ups-that-never-finished)).

| Flag | Required | Default | What it does |
| --- | --- | --- | --- |
| `--profile <path>` | yes | none | The profile database path whose set-up attempts are forgotten. The path may hold no database any more: no password is read and no profile is opened. |

The command takes its `yes` only from a person at a terminal. A standard input
that is a pipe or a file is refused before anything is read and before any file of
the path is opened or made, whatever it holds; no argument, variable of the
environment or file gives the answer, and the command has no password or node
argument. The order is fixed:

1. The attempts a call could forget now are counted, under the profile lock, which
   is released at once. A path with none prints `key store set-ups: 0 forgotten,
   nothing to forget now` and the manual text below, asks nothing and exits 0.
2. Standard error shows the question: the path, the count (`Up to N can be
   forgotten now`, advisory) and what forgetting does and does not do. It holds no
   name. The answer must be exactly `yes` (at most 64 bytes, as for
   `revoke-device`); anything else, the end of input included, stops with exit
   code 1 and nothing forgotten.
3. After the `yes` the list is judged again under the lock, and the key store is
   asked once for each entry the rule allows, within 10 seconds each and for at
   most 8 entries. Only an attempt of an earlier start of the computer that no
   locator names, whose key store answered that it has no such item or that no key
   store is there (no session bus, or no Secret Service), is forgotten. An attempt of
   this start of the computer, one of a start that cannot be told, a superseded
   name, the name a `.locator-10` file holds, and one whose key store is there but
   refused or did not answer in time, are kept: that store may still hold the item,
   and the next run asks it again.
4. Standard output says `key store set-ups: <n> forgotten, <n> gone from the key
   store, <n> kept`: forgotten without an answer of the key store, confirmed gone
   by it, and kept. Standard error gets one line for every reason with a nonzero
   count (`pigeon-cli: <n> kept: <reason>`) and, when something was forgotten or
   kept, the manual text that says how to delete the item by hand. The report
   holds counts only, never a name, and no line says that an item was deleted:
   the command cannot see the items of a key store that is gone.

Exit codes: 0 after a call that returned its report, entries kept included, and
after `nothing to forget now`; 1 for a standard input that is not a terminal, an
answer that is not `yes`, a profile lock that another handle holds, and a list
that cannot be read or written (nothing was forgotten in each); 2 for wrong
arguments.

```sh
./dev cargo run -q -p pigeon-cli -- forget-key-store-attempts --profile alice.db
```

A path that held nothing prints `nothing to forget now` and leaves an empty
`alice.db.lock` beside it, which holds no data.

## Exit codes

| Code | When |
| --- | --- |
| `0` | The command succeeded (for `link-device` and `approve-link`: the new device is listed); `--help` and `--version` also exit 0. |
| `1` | The command failed: a refusal at start (a target that the gate refuses, which is every one except Linux and macOS, the core-dump guard, `SSLKEYLOGFILE` or a failed cryptographic self-test), unreadable standard input (too large, or no newline after the password or, for `recover`, the seed), an unreadable password file, a password file that others can read, a password on a terminal for `send`, `resend`, `receive` or `unlock`, two entries of a new password that differ, a cancelled prompt, a wrong or unusable password, a damaged profile, a path without a profile (`send`, `resend`, `receive`, `unlock`, `change-password`, `delete-history`, `history-retention`), a profile that already exists (`create-identity`, `recover`), a recovery that stops after its profile was made (the profile stays, unconfirmed, is not to be removed and is settled with `recover --finish` or `recover --give-up`), a `recover --finish` that removed the profile because the node's list revokes the device's key, a terminal that cannot be read without echo (`recover`, Windows console), a bad seed, a network id that is not 1 to 255 bytes, a message that did not reach every device of the recipient, a copy still queued after `resend`, an unreadable or invalid card, a card whose nodes do not answer or serve records that do not verify, a card of this account, or a username that no account holds, that the node refused to look up or whose node cannot be reached (`add-contact`), a card of an account the profile holds no contact of (`verify`, `reconfirm` and `delete-history`), a safety number that differs, a number line that is not one line of at most 256 bytes of text, a terminal on standard input, or a contact marked changed (`verify`) or not marked changed (`reconfirm`), for `verify` and `reconfirm`; a send that would pass a bound of the chat history (`send`); a verified contact whose identity changed (`send`), a node that cannot be reached or refuses (for example one that does not accept new mailboxes or new identities), a node that does not serve back what `create-identity` published, a profile whose first records no node confirmed or that never signed them (every command that talks to a node stops before any connection and names `resend-first-publication` or `create-identity`), a first send that failed after the records were kept (`create-identity`), first records kept that do not match the profile, an address of another node, a profile that never signed its first records or whose first records a node confirmed already (`resend-first-publication`), standard input that ends before the seed group is typed, a recovery whose seed no node knows or whose seed line is missing, a timeout, a payload that differs under `--expect-stdin`, a sender that is not the account of the card or is not confirmed under `--expect-sender`, or a change id that no notice has or that was answered already (`answer-change`), a network whose use ended on this device (`send`, `resend`, `receive`), a revocation that may not have reached the network (`end-network` without `--even-if-revocation-waits`), a removed device (`use-network`), a key store that cannot answer or lost the key (`unlock`, `change-password`), a new password that cannot be set (`change-password`), a change of the password that could not be confirmed (`change-password`), a device id with no active key, an answer that is not `yes`, a wrong password of the revocation, a key store that cannot answer or lost the key at the password, or a revocation that was not confirmed by a node (`revoke-device`), a removed or standby device, a wrong password, a key store that cannot answer or lost the key at the password, or a device list that was not confirmed by a node (`publish-device-list`), a linking code that is not valid, has expired or was withdrawn, a check code or an account number that was not confirmed, a wrong password of the send, a removed or standby device, a refusal of the new device, a linking that timed out, was cancelled with Ctrl-C or could not be listed, or an own mailbox whose first page of unread messages hides the reply (`link-device`, `approve-link`), a standard input that is not a terminal, an answer that is not `yes`, a set-up list that cannot be read or written (`forget-key-store-attempts`), or a failure to write standard output. The reason is one line on standard error, starting with `pigeon-cli:`; it never contains the password, the seed or the message. |
| `2` | The arguments are wrong (a missing required flag, an unknown flag or command, a value of the wrong form such as a username without its tag). The usage is printed on standard error. |
| abort | The operating-system random generator failed its start-up check (the generator health check of the program, run before the command line is read). The process aborts: on Unix with `SIGABRT`, shell status 134. The only output is the line `the operating-system random generator failed` on standard error, with no `pigeon-cli:` prefix. |

The generator check runs before the command line is parsed, so the abort holds for `--help` and `--version` too.

## What is not implemented yet

- The prekeys of a device are kept up by `receive` only, once per run, after a
  round of reads that gave it no message: it publishes new one-time prekeys
  until the device holds 100 private ones, and it replaces the signed prekey and
  the post-quantum prekey once they are 30 days old and no replaced pair is
  still held. No held key is removed to make room, so a device that holds 100
  adds none. The private keys of a replaced pair are kept for at least 30 days.
  `send` and `resend` do none of this.
- If the node refuses the records after the profile was created, the profile
  stays and belongs to the new account. Run `resend-first-publication` once that
  node takes the account, or `create-identity` with a new profile path for
  another node.
- Linking a device is by the pasted code only (`link-device`, `approve-link`):
  the CLI shows no QR code and reads none. The write grants that did not fit the
  account transfer are not sent by this version. A new device whose keys were
  not published after its profile was written does not send them later by
  itself, and neither `send` nor `receive` sends them: it opens and can send,
  but while the node lacks its keys nobody can start a new conversation with it,
  and `receive` can stop because the node does not serve its intro queue. Revoke
  it from the existing device (`revoke-device`) and link again with a new
  `--profile` path. Publishing a profile (display name and pictures) is not in
  the CLI yet.
- `add-contact` finds a person by the full username or by a contact card, which
  you pass by hand (a file you copy yourself). No command publishes your own
  username or searches a name without its tag.
- `send` writes to the nodes named in the card, and the client has no way to ask
  a node to copy the message elsewhere, and it does not look for the message on
  any node other than the ones in the card.
- One message per run: `receive` waits for a single message and exits. The local
  history is written and bounded (see [The local history](#the-local-history)),
  but no command shows it; there is no conversation view, no group and no
  delivery receipt.
- `unlock`, `send`, `receive`, `add-contact`, `verify`, `reconfirm`,
  `answer-change`, `delete-history` and `history-retention` take the password from a pipe or a file, never from a
  terminal. The other commands that read a password have a prompt.
- `recover` shows the account on standard error before it makes the profile, but
  does not ask you to confirm it (it is scriptable): stop it with Ctrl-C if the
  account is not yours. The safety number belongs to the verification flow
  (`add-contact`, `verify`, `reconfirm`).
- The node must accept new mailboxes (`--mailbox-admission open` with
  `--max-mailboxes`, or `token` and a token you issued), because `send` and `receive` register an inbox.
- There is no configuration file and no bot runner yet.
