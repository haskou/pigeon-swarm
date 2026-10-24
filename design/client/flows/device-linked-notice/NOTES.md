<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- SPDX-FileCopyrightText: Pigeon Swarm contributors -->

# Device linked: notice on the other devices (PS-228)

Design for the acceptance criterion "every existing device shows a notice naming the new device and when it was
linked, with a path to remove it". Built with `python3 build.py` in this folder (same generic pipeline as the
other flows: `design/client/_build/build_flows.build_one`, read-only, no changes to any shared file). Source:
`flow_device_linked.py` (+ the generated `device-linked-notice.figcraft` / `.script.json`); renders in
`renders/` (not committed, like every other flow's renders; `python3 build.py` regenerates them).

## What is shown (9 screens, desktop + mobile, some with a scrolled clone)

- **DL-01 / DLM-01, "linked alert":** the moment another device learns its account's `DeviceList` grew by one,
  this dialog shows over whatever screen is open (shown here over Settings, Devices, since no other screen is
  designed yet). States the device, that it can now send and receive as the account, and when; default focus is
  the safe action ("This was me"), never the destructive one, same rule as every other confirm in this kit.
- **DL-02 / DLM-02, "list with linked notice":** Settings, Devices keeps a persistent warning notice above the
  new device's own card (`devices.title`/`devices.body` heading, then the notice, then the cards), so it is
  still visible on a later visit after the alert was dismissed. The new device's card is the same shape as every
  other device's card (`flow_revoke_device.device_card`, reused read-only) plus a "New" badge; its "Remove"
  button is the one every device's card already has, not a new one.
- **DL-03 / DLM-03, "remove, confirm with presence":** clicking Remove, from either the alert or the list,
  opens the exact confirm-removal dialog `flow_revoke_device` already designed and the user already approved
  (spec 3.2 "Revoking a device": password or presence, the honest warning that removal does not lock out
  someone who already unlocked the device). This card adds no new remove step and no new copy for it.

## Reuse

- Components: `notice` (warning), `card`/`static_card`, `button`, `badge` (chip, "neutral" kind for "New",
  same kind already used for "This device"), `dialog`. No foundation file was touched; everything is the
  PS-223 component set as approved.
- Code: `flow_revoke_device.column`, `.device_card`, `.confirm_extra`, and the `THIS`/`PHONE`/`WEB` device
  tuples are imported and called, not copied, so the list and the confirm dialog stay pixel-identical to the
  already-approved revoke-device flow. Only `new_device_card` (the new device's row, with the extra "New"
  badge) is new code, because `device_card` has no slot for an extra badge.
- Copy: only 5 new keys (`linked.alert_title`, `linked.alert_body`, `linked.list_body`, `linked.dismiss`,
  `linked.badge_new`); everything else (`devices.*`, `revoke.*`, `a11y.remove_device`, `common.tier_password`)
  is the existing table. The new keys are layered onto a copy of `strings.COPY` at run time
  (`flowkit.COPY = COPY`); `design/client/_build/strings.py` itself is never written, since it is outside this
  card's paths (`nogit:design/client/flows/device-linked-notice/`). Sentence case, plain English, every string
  has a key (translatable). Contrast: every colour pair used is an existing, already-measured pair from
  `foundations/renders/contrast.png` (notice warning, badge neutral and password tiers, body/secondary text);
  no new colour was introduced.

## Open points (for the producer / sdk-engineer / security-lead)

1. **Event source (assumption, needs sdk-engineer confirmation).** `crates/sdk` already surfaces a contact's
   `DeviceList` change (`VerifiedDeviceList`, `crates/sdk/src/contacts.rs`). As of this card there is no
   equivalent "your own account's `DeviceList` changed" event for the client to subscribe to; the design
   assumes one will exist (or `ResolvedPeer`/`resolve_peer` extended to the account's own identity) and fires
   once per new entry. If the real event instead fires once per sync pass with the whole list (not a diff), the
   client still needs to diff against what it last showed to avoid re-alerting for an already-acknowledged
   device; that diffing is implementation, not a change to this design. This event does not exist yet and no
   sdk-engineer card has been filed for it. **Gate (security-lead, fix-before-QA on PS-228 review):** the
   future implementation card for PS-228 must NOT go Ready until sdk-engineer has confirmed or built this
   event. The producer must check this before readying that card.
2. **Device name and link time must come from tamper-proof data (open point, security-lead, fix-before-QA on
   PS-228 review; condition on the future implementation card, not something this design card redesigns now).**
   `DeviceEntry` (`crates/proto/src/identity_records/device_fields.rs`) today holds only the auth key, device
   id and state — no name field and no link-time field. The mockups' device name ("Tablet") and "Linked 2
   minutes ago" are placeholders for data that does not exist yet in a tamper-proof form. **Exploit flagged by
   security-lead (SL-PS228):** if the new device is allowed to pick its own display name, an attacker's device
   could name itself "Phone" to match the user's real device, so the alert and list entry look identical to an
   existing, trusted device, and the user taps "This was me" by mistake. **Rule for the future implementation
   card:** the name and time shown must be sourced only from data the new device cannot choose (for example
   signed/attested at link time by the approving device or the server, never self-reported by the new device),
   or, if no such tamper-proof name exists, the screen must omit a user-chosen name and show only a
   tamper-proof identifier (e.g. a short id derived from the device's public key) instead of a free-text name.
3. **Multiple concurrent links.** This design shows one new device. Spec 3.2's merge rule ("additions are
   unioned") allows more than one new device between two times a client reads the list. Not designed here:
   whether the alert and the persistent notice then show one stacked entry per device or one that names a
   count ("2 new devices"). Needs a follow-up card once it is known this can happen in practice (concurrent
   linking is rare but not impossible).
4. **"This was me" does not change the `DeviceList`.** It is a local, per-device acknowledgement only (hides
   the alert and the persistent notice from that device, once the notice is read as having been seen). It is
   not a security control: the device stays in the list either way, as it should (it is legitimate). This
   matches the Devices settings page's own purpose; flagged here only because the exact persistence (is it
   per-device-id and per-linked-device-id, how long) is implementation, not specified by this card.
   **Three rules for the future implementation card (security-lead, fix-before-QA on PS-228 review):**
   - The acknowledgement is local only — it is never synced or sent to other devices. A hostile device must
     not be able to dismiss the notice everywhere.
   - "Do not alert on the approving device" may rest only on the local fact that this device itself signed the
     new `DeviceList`, never on a self-reported field in the record.
   - The alert event fires on any growth of the account's own `DeviceList`, not only from the linking flow
     described here — also seed recovery, CLI, and SDK-driven additions.
5. **Why a dialog, not a toast.** No toast/system-notification component exists in `design/client/foundations`
   (checked: `foundations.figcraft`, `ui.py`). Building one would be new scope outside this card's paths. The
   dialog pattern is already an approved, accessible component (PS-223) and already used for an interrupting,
   security-relevant event (`revoke-device`'s own confirm dialogs), so it was reused as-is rather than inventing
   a new component. If product wants a less interrupting first touch (a corner toast that does not block the
   current screen), that is a foundations addition and a new card.
