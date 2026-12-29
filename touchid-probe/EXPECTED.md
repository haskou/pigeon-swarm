<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# Touch ID test: what each row should print

Before you start: the person has said yes to this test on this day, sits in front of the Mac, and the lid is open. Compare
`shasum -a 256 probe.swift run.sh` with the two values that came with the files.

How to run it: `cd` into this folder, so that no message names a home folder. Then `bash run.sh <command>`, one command at a
time, in the order of the tables. For each row with a window:

1. Tell the person the text of the column "The person". Wait for "ready": from then on there are 10 seconds.
2. Run the command. The text in the window names the row; only `p13en` and `p13es` show the text of the real app.
3. Ask the question that the script prints, and write down the answer beside the output.

The window calls the program `first` or `second` (`p13en` and `p13es`: see there).

The script cannot see windows. If the person counts another number than the table says, the row is red, also after
`done, nothing red`. After two windows in `p3`, go on with `p3b`, not with the later rows.

A window that was not announced: the person presses Cancel, you stop and run `clean`. Do not go on to the next row while a red
row is not understood. After a wrong moment (too late, wrong button) `p3`, `p6`, `p7`, `p9`, `p11`, `p13en`, `p13es` and
`p16` can run again. `p8` cannot: ONE touch with an unknown finger in the whole test, also after a new `prepare`.

Every row ends with `== <row>: done, nothing red` or with `RED`. A red row also has a line `RED:` that names the step, or the
script says that the hard stop (45 seconds) or a signal ended the program.

## Rows without a window

| Command | The person | Expected | A red row means |
| --- | --- | --- | --- |
| `prepare` | nothing | two signatures `flags=0x10002(adhoc,runtime)` and one of the bundle; `code hashes of the two programs: not equal`; `keychain items before: N`; `prepared` | the program does not build or sign here; the folder is deleted again, nothing was tested |
| `quiet`, P0 | watches: no window | `ok: Touch ID can be used: no error`, `sensor type 1`, `the Secure Enclave is there` | no sensor, no finger, lid closed or Touch ID locked: solve that first |
| P1 | no window | two keys made; ML-KEM file at most 5120 bytes, P-256 file at most 1024 | STOP: a program without an Apple signature cannot make such keys, or the size limits are wrong |
| P2 | no window | both keys `nobody asked: refused` with a domain and a code | `ANSWERED` = STOP: the finger rule is not enforced. `did not load` = the file cannot be used in silence, the design needs another check |
| P10 | no window | facts only, never red: does a key without `.privateKeyUsage` answer, refuse, or can it not be made | - |
| P12 | no window | both keys `nobody asked: the key answered, equal` | the silent check refuses every key, so P2 proves nothing |

## Rows with a window

| Command | The person | Expected | A red row means |
| --- | --- | --- | --- |
| `p3`, P3 | touches the sensor once, with a finger the Mac knows | ONE window; `the person was accepted`; four uses `equal`, with times | one answer does not open both keys: run `p3b`, then `p3c` if needed. All three red = STOP. If the uses fail with -1004 (`notInteractive`) after `the person was accepted`, the cause can be the switch `interactionNotAllowed`, which the program sets after the yes: then the result is "not decided", not "impossible". Report it, change nothing here |
| P5, in `p3` | nothing more | both keys `new silent context: refused` | `ANSWERED` = STOP: an old answer opens the key again |
| P4, in `p3` | nothing more | both keys refused, `loaded before the end` and `loaded after the end` (here `did not load` is good too) | `ANSWERED` = STOP: a closed context still opens the key. If a signal ended the program after the P-256 line `loaded before the end`, the lines above it still count, the script says that the later rows can run, and the finding is: never load a P-256 file with a closed context |
| `p3b`, only if P3 is red | touches once | as P3, P5 and P4 | the second way does not work |
| `p3c`, only if P3 and P3b are red | touches once | as P3, P5 and P4; the first use of the ML-KEM key has the time of the touch in it | the third way does not work: STOP |
| `p6` | presses Cancel | ONE window; `LAError` -2 (`userCancel`); `same context after the no: refused` or `did not load` | another code: the table of the reasons must change. A second window: a cancel does not end the question |
| `p7` | does nothing, hands away from the sensor | the window closes by itself after 10 s; code -9 (`appCancel`); the reply comes some ms after the stop | the program cannot close its question: the time limit and the stop of the app do not work |
| `p8` | ONE touch with a finger the Mac does not know, then Cancel. Never a second wrong touch | a no with a code, -2 or -1 are likely; `the sensor is not locked`. It counts only if the person says that the unknown finger did touch the sensor | accepted = STOP, wrong finger chosen or no protection. Locked = lock the screen, log in with the password, end the test |
| `p9` | touches once | second program, ONE window; `has the public key of the row P1`; four uses `equal` | STOP: an update of the app would lose the key |
| `p11` | touches once | `status 0`, then as P3 | STOP: the app switches off the Keychain windows, and that also stops Touch ID |
| `p13en` | reads the whole window aloud, then touches | ONE window with "open your account"; note the name: `Pigeon Swarm Test` or `probe-in-bundle`. The script starts the program of the bundle directly; an app opened from the Finder can show another name, so this row does not decide the name of the real app | as P3 |
| `p13es` | reads the whole window aloud, then touches | ONE window with «abrir tu cuenta»; the rest of the sentence has the language of the Mac | as P3 |
| `p16` | does nothing | after 4 s `the program kills itself now`; the window closes; the script says `killed during the question` | the question ended before 4 s: run it again. If the window stays open: press Cancel and write it down, a killed app leaves its question behind |

## Optional rows, only if the person wants them

| Command | The person | Expected | A red row means |
| --- | --- | --- | --- |
| `p14` | adds one finger in System Settings (macOS asks for the password of the Mac), touches with the NEW finger, then removes that finger again | as P3: the keys still work and the new finger opens them | the keys do not live on after a change of the fingers, or the new finger does not open them |
| `p15` | works on an outside screen with an outside keyboard WITHOUT a sensor, closes the lid; presses Cancel if a window comes | facts only, never red: the two codes with a closed lid, -6 or -13 are likely | - |

## The end

| Command | The person | Expected | A red row means |
| --- | --- | --- | --- |
| `clean` | nothing | `the temporary folder is deleted`; `keychain items: N before, N after` | two different numbers: STOP and report it; the test itself writes nothing there. `already gone`: the system had emptied its temporary folder |

Windows: 9 (`p3`, `p6`, `p7`, `p8`, `p9`, `p11`, `p13en`, `p13es`, `p16`). Touches: 5 with a known finger (`p3`, `p9`, `p11`, `p13en`,
`p13es`) and 1 with an unknown one (`p8`). `p3b` and `p3c` add one window and one touch each, `p14` too; `p15` adds at most one window.

If a signal ended the program (not `p16` and not the hard stop), macOS itself can keep a crash report in its folder
`DiagnosticReports`, outside the folder of the test. Tell the person. Do not open, copy or delete it without their word.

`p9` shows that an update of the same app keeps the keys: both programs carry the same identifier and differ in the code hash.

Codes of `com.apple.LocalAuthentication`: -1 authenticationFailed, -2 userCancel, -3 userFallback, -4 systemCancel,
-5 passcodeNotSet, -6 biometryNotAvailable, -7 biometryNotEnrolled, -8 biometryLockout, -9 appCancel, -10 invalidContext,
-12 biometryNotPaired, -13 biometryDisconnected, -1004 notInteractive. Other domains (CryptoTokenKit, CryptoKit, OSStatus) are copied as they
are printed.
