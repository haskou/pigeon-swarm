<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- SPDX-FileCopyrightText: Pigeon Swarm contributors -->

# If your recovery seed may be exposed (card PS-230) — design notes

Status: **designed, not yet reviewed or approved.** Needs security-lead review and the user's
approval before any implementation card uses it. Nothing here is implemented.

User decision 2026-10-24 (spec section 1, "Seed exposure: a guidance screen, not a migration"):
v1 has no account move, because every step signed by the old account is no stronger than the
stolen seed. This card is one guidance screen, replacing the earlier 30-screen move flow (deleted).

Files: `flow_seed_exposure.py` (screen), `strings_seed_exposure.py` (copy, merged at build time),
`build.py`, `seed-exposure.figcraft` and `.script.json`, `renders/`.
Rebuild: `python3 design/client/flows/seed-exposure/build.py`.

## Screens

| Id | Platform | Notes |
| --- | --- | --- |
| SE-01 | desktop | 640 px card, scrolls; footer fixed |
| SE-01-scrolled | desktop | the same, scrolled to the bottom |
| SEM-01 | mobile | scrolls; sticky action bar |
| SEM-01-scrolled | mobile | the same, scrolled to the bottom |

## Content, in reading order

1. Danger notice: only a new account with a new seed protects you; a password change protects only this
   device; removing a device does not stop them either, but the user should still remove any device they lost
   or do not know, because that keeps it out if nobody has unlocked it yet (security-lead review r2, finding 2).
2. Warning notice (over-claim guard): the old account is not stopped. Whoever has the seed keeps it and
   its history and can still message contacts as you.
3. Start a new account, with a "NEW recovery seed" badge (neutral chip, not the amber less-secure style: it marks the remedy). Never restore or link for this.
4. What you lose: contacts must accept and re-verify (they see it as unverified), no history carries over,
   communities are rejoined from scratch.
5. Check each contact yourself: in person, or by phone on a number the user already knows; give them the new
   account number, compare the safety number on both screens, and tell them not to trust the old account any
   more, because a message from it proves nothing.
6. Nodes and networks you run: read-only cards, not buttons (no flow exists behind them; mechanism: card PS-525).
   Each entry is shown only when the account owns a node or administers a network; otherwise the whole section
   is absent. The intro says a new account does not take these over by itself and that, until reclaimed, whoever
   has the seed can still use the old account in these roles. Three entries are drawn, one per case:
   - A node you own: "Reclaim from the node's host" (single-use code from the host, as on first start).
   - A private network with three or more administrators: the other administrators can replace the old account;
     it needs more than half of all administrators, and the new account must first own a node in the network.
   - A private network with one or two administrators: the others cannot reach more than half of the
     administrators without the old account; how to take it back is part of the reclaim design in PS-525, not
     settled, and the text promises nothing ("do not count on it").
   The implementation card depends on PS-525 being Done: the reclaim wording above must be confirmed against it.
7. Actions: Close, and the primary "Create a new account".

## Opening SE-01 from RD-02

Opening SE-01 from the remove dialog (RD-02) removes nothing. Close, and back from SE-01, return to RD-02 with the
dialog still open and the password field cleared (the password is never kept while another screen is shown). The
user can then still remove the device. This matters because removal is the defence for a lost device that nobody
has unlocked (security-lead review r2, finding 2).

## Hand-off (for the implementation card)

- "Create a new account" opens the create-account sequence at **CA-03 (Choose a node)** and continues
  CA-04 onward. It never opens Welcome (CA-01), "I already have an account" (CA-02), restore or link.
- On that path the back action of CA-03 returns to SE-01, not to CA-01/CA-02, and Welcome, restore and link
  are unreachable until the new account exists. The seed is generated fresh by the sequence (CA-07 onward); no
  code path may read the old seed. This is for the client-engineer and security-lead to confirm.
- No notify-contacts, leave-communities or retire step exists anywhere in this design.

## Where it is reached from (each has a visible link, "What to do if your seed may be exposed")

| Screen | File | Placement |
| --- | --- | --- |
| LE-08c numbers differ | `_build/flow_link_device.py` | ghost link under the danger notice |
| LE-10 sending failed | `_build/flow_link_device.py` | ghost link under the warning notice |
| RD-02 remove, confirm with password | `_build/flow_revoke_device.py` | full-width ghost link inside the dialog, under the warning |
| RD-04 removed | `_build/flow_revoke_device.py` | ghost link under the done note |
| CP-02b, CP-03, CP-05 (and mobile twins) | `_build/flow_change_password.py` | existing ghost link; label now "If your seed may be exposed" (shorter than elsewhere: the long label does not fit the mobile dialog) (`cp.new_account_link`, `_build/strings.py`) |
| Security and recovery, "If your account may be exposed" | `_build/flow_security.py` | not drawn yet: the page file is outside the card paths; add the same ghost link under the notice |

The link also shows on RD-02b, RD-02c, RD-02d and RDM-02 (the same dialog). LE-08c, LE-10 and RD-04 have no
mobile variant in the approved flows, so none was added. Link copy keys `seedx.link` and `a11y.seedx_link`
are declared in both flow files (the shared pipeline does not load this folder's strings file).
Rebuilding those two flows also refreshed seven mobile link-device renders that had drifted from the source
before this card (lem-01, lem-02, lem-03, lnm-01, lnm-01-scrolled, lnm-02, overview); no source change of this card
touches them.

## Copy and over-claim check

Plain English, sentence case, no jargon beyond "recovery seed" and "safety number" (both used on the other
screens). Nothing says or implies the user is safe or that the old account is stopped; the second notice says
the opposite. "Only a new account with a new seed protects you" is about the user's own new identity.

**Shared copy, fixed in this rework (review r2, finding 1).** The frozen strings that said "Only a new account stops
that / stops someone who has the seed" now read "Only a new account with a new seed protects you. It does not stop
them using the old one." (`cp.seed_body`: "...It does not stop someone who has the seed using the old one."):
`link.differ_existing.body`, `revoke.warning_body`, `revoke.done_note`, `cp.seed_inline`, `cp.seed_body`,
`sr.devices_note`, `sr.exposed_body`; also the SEC-27, SEC-41 and SEC-50 claim text and the LE-08c summary. The change-password
link now reads "If your seed may be exposed" (`cp.new_account_link`; the accessible name keeps the long form). The link is not yet drawn on Security and
recovery (its page file is outside the card paths).

**Not in this card.** Spec 3.2 step 3 and threat-model 2.6 still quote "only a new account stops someone who has it"
(same imprecision; wording for the producer). What happens to the old account on this device when CA-03 runs
(single or several accounts on one device) is undecided and needs a decision before implementation.

**Open points for PS-525.** The wording of the reclaim entries follows PS-525's criterion and the spec 4.6 majority
rule (more than half of all administrators, the old account counts, the admin must own a node of the network) and must
be confirmed when that ADR amendment lands. The one-or-two administrators entry promises nothing.

## Accessibility (self-check, not the formal review)

Only existing foundation tokens (danger, warning, text, border); no new colours. Meaning is never colour alone:
each notice has an icon and a title. The two notices are not dismissible. Link and button names are set for screen
readers (`a11y.seedx_link`, "[opens SE-01]"). Focus order: heading, then the footer actions; the primary action is
last on desktop and first on mobile, as on every flow. Touch targets use the large button size on mobile.
