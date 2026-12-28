<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# Store oracle (macOS)

`macos.sh` is a test tool that looks at the T1 item of one profile in the macOS login keychain from the side: it counts the
profile's records, reads the stored value, plants a wrong value, puts the right one back, removes the item, and tells
whether the login keychain is locked. It shares no code with `pigeon-platform` or `pigeon-macos` and is never part of a
product build, so a bug in the adapter cannot hide itself in the check. The Windows verbs are in a separate file.

Every call of a macOS tool below is **candidate**: written and checked on Linux against stub tools (`selftest.sh`), and
not yet run on a Mac. The first real run on a Mac records each call here as "verified" or corrects it. One part has a
measurement behind it: the two calls `SecKeychainCopyDefault` and `SecKeychainGetStatus` of `lock-state` gave `locked
status=2` and `unlocked status=7` on macOS 27.3. That measurement used an earlier script without the status checks, so
`lock-state` as written here (OSStatus checks, path check, wrapper) is a candidate until the first real run repeats the
three states measured under `lock-state` below and one planted error: run `lock-state` as a user that has no login keychain, where
`SecKeychainCopyDefault` fails, and it must print `error <code>` and exit 2.

## Where it runs

Only in the dedicated, non-admin build account and only on the throwaway profiles of the run. It never touches a profile
with a real account. It creates no item of its own: `plant` and `restore` change the data of the item that already exists,
`remove` deletes it. It never uses "Always Allow", never edits an item's access list or partition list, never calls
`security set-keychain-settings` or any unlock call, and never puts a password or a value on a command line. The file
`selftest.sh` fails when the live text of `macos.sh` names one of these calls.

## Use

```
macos.sh count <account>
macos.sh read <account>
macos.sh plant <account>        # the value to plant: 64 hex digits on stdin
macos.sh restore <account>
macos.sh remove <account>
macos.sh lock-state
```

`<account>` is the 144 lowercase hex digits of the profile's T1 name (the locator without its `pigeon-swarm-t1:` prefix).
The item is the generic password with service `pigeon-swarm` and that account, in the pinned login keychain
`<home>/Library/Keychains/login.keychain-db`; the home comes from the passwd entry of the effective user, never from
`$HOME`. The store mark (service `pigeon-swarm-store`, account = digits 33 to 104 of the account) and the witness
(service `pigeon-swarm-witness`, same account as the item) are only counted.

Environment:

| Variable | Needed by | Meaning |
| --- | --- | --- |
| `ORACLE_RESULTS` | `plant`, `restore`, `remove` | Absolute path of the run's results directory. The saved value lives in `$ORACLE_RESULTS/oracle-saved/<account>.hex` (directory mode 700, file mode 600). |

The selftest also reads `ORACLE_SELFTEST*` variables; they exist only for `selftest.sh` and are ignored unless
`ORACLE_SELFTEST=1`.

## Verbs, output and exit codes

| Verb | What it does | Stdout on success | Dialog |
| --- | --- | --- | --- |
| `count` | Lists the attributes of the keychain (`security dump-keychain`, no data) and counts the records of the account. | `items <n>`, `marks <n>`, `witnesses <n>`, one per line. | none (candidate) |
| `read` | Reads the item's value. Exactly one item must exist. | The value as 64 lowercase hex digits and a newline. The harness points stdout at a 0600 file. | keychain dialog |
| `plant` | Saves the stored value, then replaces only the data of the item with the 32 bytes from stdin; service, account, label and access list stay. It reads the access and partition entries of the item (`security dump-keychain -a`) before and after, and requires them to be identical, one item, and the pinned label. | `ok` | keychain dialog (twice: the save reads the value first) |
| `restore` | Puts the saved value back (exactly one item must exist), checks the item as `plant` does, deletes the saved file. | `ok` | keychain dialog |
| `remove` | Deletes the item (`security delete-generic-password`), checks that none is left, deletes the saved file. | `ok` | none (candidate) |
| `lock-state` | Asks whether the pinned login keychain is unlocked in the security session of the caller. Reads no item. | `locked status=<n>` or `unlocked status=<n>` | none (candidate) |

Exit codes:

| Code | Meaning |
| --- | --- |
| 0 | Done. |
| 2 | Failed: a tool failed or timed out, a keychain call returned an OSStatus other than "not found", the answer had an unexpected form, a check after a change failed (the item's access or partition entries differ from before), an input was malformed (`plant` value) or a precondition did not hold (a saved value already exists, the value to plant equals the stored one, more than one item). |
| 3 | Nothing to act on: the item does not exist (`read`, `plant`, `restore`, `remove`), or no saved value exists (`restore`). `remove` still deletes the saved file. |
| 64 | Bad invocation: unknown verb, wrong number of arguments, malformed account. Nothing was called. |

On failure stdout is empty, except for `lock-state` (below). The reason goes to stderr and never contains a value, an
answer of a tool that might hold one, or a password.

`lock-state` prints `error <code>` on stdout and exits 2 for every failure, so that a failure is never read as a state:
`<code>` is the OSStatus of the failing call, or `timeout`, `osascript-<exit>`, `answer` (the answer was not the expected
form, or its state word disagrees with bit 0 of its status) or `keychain-path` (the probed keychain is not the pinned login
keychain). The state is `unlocked` when bit 0 of the status (`kSecUnlockStateStatus`) is set. Measured on macOS 27.3: no
logon since boot gave `locked status=2`; after a console logon of the build account `unlocked status=7` through
`launchctl asuser`, and `locked status=2` through plain `sudo -u`. The lock bit belongs to a security session, so the
probe runs by the same route as the commands it qualifies. The probed path goes to stderr (`oracle: keychain <path>`).

Bounds (wall clock, `perl -e 'alarm ...'`): 120 s per verb, which includes the time the person needs to answer a
dialog, and 10 s for `lock-state`. A call that passes its bound exits 2.

## Values and files

- A value is only on stdin (`plant`), on stdout (`read`), or in the saved file below the results directory (mode 600). It is
  never an argument of any process, never on stderr, never in a temporary file outside that directory.
- `osascript` receives the value to write as base64 on its stdin; the conversion between hex and base64 is done by `perl`
  reading its stdin.
- `plant` writes the saved file before it changes the item and refuses when one already exists, so a second `plant`
  cannot overwrite the right value with a wrong one. `restore` and `remove` delete it; a failed `restore` or `remove`
  keeps it.
- A failed `plant` leaves the saved file in place: run `restore` or `remove` before the next `plant`.
- A symbolic link as the saved file or as the `oracle-saved` directory is refused (exit 2) before anything is read, written or
  deleted.

## Calls

| Call | Used by | Status |
| --- | --- | --- |
| `/usr/bin/security dump-keychain <keychain>` (attributes only, no `-d`; fields `class`, `svce`, `acct`, label `0x00000007`) | `count`, and the checks of `read`, `plant`, `restore`, `remove` | candidate: output form and absence of a dialog |
| `/usr/bin/security dump-keychain -a <keychain>` (access control, no data): the indented `access:` block of the item's record, wherever it stands in the record | `plant`, `restore` | candidate: output form, and that the block holds the partition entry |
| `/usr/bin/osascript -l JavaScript <file> read ...`: `SecItemCopyMatching` of a generic password, class, service, account, search list `[pinned keychain]`, synchronizable off, return data, limit one | `read`, `plant` | candidate |
| `/usr/bin/osascript -l JavaScript <file> update ...`: `SecItemUpdate` of the same query with only `kSecValueData`, value on stdin | `plant`, `restore` | candidate: that an update keeps service, account, label, access list and partition list (checked by the access-section comparison and the label read-back) |
| `/usr/bin/security delete-generic-password -s pigeon-swarm -a <account> <keychain>`; exit 44 means "not found" | `remove` | candidate |
| `osascript` JXA: `SecKeychainCopyDefault`, `SecKeychainGetStatus` | `lock-state` | measured on macOS 27.3 in an earlier script; candidate as written here |
| `osascript` JXA: `SecKeychainGetPath`, the OSStatus checks and the wrapper that maps them to `error <code>` and exit 2 | `lock-state` | candidate |

The two dialogs of `read`, `plant` and `restore` come from tools signed by Apple that are outside the item's partition: the
person at the console answers "Allow", never "Always Allow" (that would change the partition list). Because a dialog needs
the GUI session of the build account, these verbs run through `sudo launchctl asuser <uid> sudo -u <build account> -i`
or in Terminal of that console session; `count`, `remove` and `lock-state` need no dialog but give a true answer only
by the route the tests use, since the lock state belongs to a security session. Which route brought the dialog is
recorded by the first real run.

## Self-test

`selftest.sh` runs on Linux without Docker or a Mac: it runs `macos.sh` against two stub tools that answer from files and
log their arguments and stdin. It checks the arguments (unknown verb, malformed account), the output format and exit code of
every verb, the bounds, the pinned names, the saved file's modes, that no value reaches an argument, stdout or stderr
where it must not, and that the live text names none of the refused calls. `selftest.sh --control` plants 34 careless
changes into a copy of `macos.sh`, one at a time (an unknown verb accepted, an OSStatus read as "locked", no alarm, the
value on `argv`, a saved value not deleted, ...), and requires the cases of that bug's group to fail; it exits 1 when every bug was caught (the expected result) and 3 when one
slipped through. What the stubs cannot show (that the Security framework answers these calls as written) is exactly what
the first real run on a Mac decides.
