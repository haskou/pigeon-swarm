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

## What to do when the seed may be exposed

notices-help-saved = Your answer is saved on this device.
notices-help-title = If your recovery seed may be exposed
notices-help-new-title = Only a new account with a new seed protects you
notices-help-new-text = Anyone who has your recovery seed can use your account as you. Changing your password does not help: it protects only this device. Removing a device does not stop them either.
notices-help-how-title = How to make a new account
notices-help-how-text = Open a terminal, copy this line into it and change the path. Read the points under it before you run it:
notices-help-how-path = Put the full path of a new folder, which starts with /, in the place of the example. Keep the quotes around it, and use no ' in the path. The folder above it must exist. Pigeon Swarm makes the new folder itself: use no folder that has held an account.
notices-help-how-new = Close Pigeon Swarm and run the line. In the window that opens, choose “Create a new account” and write down the new seed. Do not restore or link your old account: that would use the same seed again.
notices-help-how-wrong = If that window asks you to unlock Pigeon Swarm, the folder already holds an account: close the window and use another path. If it says that it could not open the folder, or nothing opens, check the path.
notices-help-how-again = Keep the line with your path, and start Pigeon Swarm with it every time. Without it, also with a double click, Pigeon Swarm opens its usual folder, which can hold your old account. If you see “Create a new account” again, the path is not the same: close the window and check it.
notices-help-old-title = Your old account is not stopped
notices-help-old-text = Whoever has the seed can still use your old account and message your contacts as you. A new account does not change that. It gives you an identity they do not hold.
notices-help-lose-title = What you lose
notices-help-lose-contacts-title = Your contacts
notices-help-lose-contacts-text = Each contact has to accept your new account and verify it again. To them it shows as unverified until they do.
notices-help-lose-username-title = Your username
notices-help-lose-username-text = Your full username stays with your old account, and whoever has the seed can still use it. The one of your new account is different, even if you choose the same name.
notices-help-lose-history-title = Your history
notices-help-lose-history-text = No messages carry over. Your new account starts empty.
notices-help-check-title = Check each contact yourself
notices-help-check-text = Tell your contacts outside Pigeon Swarm, give them your new contact card and compare the safety number with each one. Meet each contact in person, or phone them on a number you already know. Tell them not to trust your old account any more: a message from it proves nothing, because anyone with the old seed can send it as you. Tell them not to write to it either: anyone with the old seed can receive those messages.
