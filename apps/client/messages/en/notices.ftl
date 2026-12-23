# SPDX-License-Identifier: AGPL-3.0-only
# The words about a change of the devices of the account.

## What a change is

notices-added-title = A device was added to your account
notices-added-text = An added device can send and receive messages as you.
notices-added-removed-title = A device was added to your account and removed again
notices-added-removed-text = This device saw the change only after the removal. Until the removal, that device could send and receive messages as you.
notices-added-removed-many-title =
    { $count ->
        [one] { $count } device was added to your account and removed again
       *[other] { $count } devices were added to your account and removed again
    }
notices-added-removed-many-text = This device knows only how many there were, not their fingerprints. Until the removal, an added device could send and receive messages as you.
notices-sibling-title = Another device was removed from your account
notices-sibling-text = To use that device with your account again, it has to be linked again.
notices-removed-text = It can no longer send messages or get new ones. The removal deletes nothing on this device.
notices-removed-read = Read the messages on this device
notices-displaced-title = Another device may take this device's place
notices-displaced-text = If it does, this device may no longer be able to send or receive messages for your account. The fingerprint below can be the one of the other device or of this one.
notices-full-title = There are more device changes than this device can list
notices-full-text = The list of changes on this device is full, and at least one change is missing from it. Your account may have a device that is not shown here.

## A change with several parts, and the ones after it

notices-change-title = The devices of your account changed
notices-parts = This change has { $count } parts. Read all of them: your answer is for the whole change.
notices-more =
    { $count ->
        [one] { $count } more change waits after this one
       *[other] { $count } more changes wait after this one
    }

## The fact list

notices-seen = Seen on this device on

## The recovery seed

notices-seed-line = If you did not make this change, someone else has your recovery seed.
notices-help-link = What to do if your seed may be exposed

## The answers

notices-question = Did you make this change?
notices-not-mine = This was not me
notices-mine = I did this on another of my devices
notices-answer-note = You cannot change your answer later. It stays on this device and changes nothing in your account.
notices-later = Decide later
notices-later-note = The notice stays and comes first again at the next unlock.
notices-saving = Saving your answer
notices-not-saved-title = Your answer was not saved
notices-not-saved-text = The notice stays until an answer is saved. Answer again. If this keeps happening, check that this device has free space.
notices-changed = The list of changes is different now. Read this one before you answer.

## The bar of the window

notices-bar =
    { $count ->
        [one] { $count } change to the devices of your account waits for your answer.
       *[other] { $count } changes to the devices of your account wait for your answer.
    }
notices-bar-open = View now
notices-bar-spoken = A change to the devices of your account waits for your answer. The button “View now” is at the top of the window.

## A list that cannot be read

notices-unreadable-title = The changes to your devices cannot be read
notices-unreadable-text = A notice can say that a device was added to your account, or that this device was removed. Pigeon Swarm goes on only after it has read them. If this keeps happening, the data on this device may be damaged.
notices-unreadable-removed-text = There may be other changes to your devices that cannot be shown now.
notices-reading = Reading the notices

## What to do when the seed may be exposed, until the full guide is built

notices-help-saved = Your answer is saved on this device.
notices-help-title = If someone else has your recovery seed
notices-help-new-title = Only a new account with a new seed protects you
notices-help-new-text = Anyone who has your seed can use your account as you. Changing your password or removing a device does not end that.
notices-help-how-title = How to make a new account
notices-help-how-text = Close Pigeon Swarm. Start it again with --profile-dir and the full path of a new folder, choose “Create a new account” and write down the new seed. Do not restore or link your old account: that would use the same seed again. Start it with the same --profile-dir every time. Without it, Pigeon Swarm opens its usual folder, which can hold your old account.
notices-help-old-title = Your old account is not stopped
notices-help-old-text = Whoever has the seed can still write to your contacts as you. Tell your contacts outside Pigeon Swarm, give them your new contact card and compare the safety number with each one.
notices-not-built-help = The full guide for a seed that may be exposed
